// The local transport accepts only authenticated KDR2 frames from Unbound.
// It owns no DNS listener and never performs direct DNS queries.
package main

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/Korben00/korben-dns-relay/relay"
)

const (
	requestTag         = "KDR2"
	replyTag           = "KDS2"
	nonceLen           = 12
	requestHeader      = 4 + nonceLen
	replyHeader        = 4 + 2*nonceLen
	maxRequest         = requestHeader + 1 + 16 + 1232 + 16
	maxReply           = 65535 - replyHeader - 16
	maxTrusted         = 128
	maxPending         = 256
	firstFrameTimeout  = 10 * time.Second
	idleReadTimeout    = 30 * time.Second
	bodyReadTimeout    = 2 * time.Second
	writeTimeout       = 2 * time.Second
	acceptRetryInitial = 5 * time.Millisecond
	acceptRetryMax     = 1 * time.Second
)

type config struct {
	URL         string `json:"url"`
	BootstrapIP string `json:"bootstrap_ip"`
	Token       string `json:"token"`
	CAFile      string `json:"ca_file"` // Only passed by the isolated test harness.
}

func run(in io.Reader, out io.Writer) error {
	r := bufio.NewReaderSize(in, 4096)
	raw, err := r.ReadSlice('\n')
	if err != nil {
		return err
	}
	var cfg config
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing config")
	}
	parsed, err := url.Parse(cfg.URL)
	if err != nil {
		return err
	}
	opts := relay.ClientOptions{BearerToken: cfg.Token, Timeout: 4 * time.Second}
	if cfg.BootstrapIP != "" {
		opts.BootstrapIP, err = netip.ParseAddr(cfg.BootstrapIP)
	} else {
		_, err = netip.ParseAddr(parsed.Hostname())
	}
	if err != nil {
		return errors.New("a numeric relay bootstrap IP is required")
	}
	if cfg.CAFile != "" {
		f, err := os.Open(cfg.CAFile)
		if err != nil {
			return err
		}
		pem, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		f.Close()
		opts.RootCAs = x509.NewCertPool()
		if err != nil || len(pem) > 1<<20 || !opts.RootCAs.AppendCertsFromPEM(pem) {
			return errors.New("invalid test CA")
		}
	}
	client, err := relay.NewClient(cfg.URL, opts)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return err
	}
	receive, err := frameKey(secret[:], "KDR2 request")
	if err != nil {
		return err
	}
	send, err := frameKey(secret[:], "KDR2 response")
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	if _, err = fmt.Fprintf(out, "PORT %d %s\n", listener.Addr().(*net.TCPAddr).Port, hex.EncodeToString(secret[:])); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = r.ReadByte() // The parent holds the pipe open for the engine lifetime.
		cancel()
		_ = listener.Close()
	}()
	return serve(ctx, listener, receive, send, client.Query)
}

func frameKey(key []byte, label string) (cipher.AEAD, error) {
	hash := hmac.New(sha256.New, key)
	_, _ = hash.Write([]byte(label))
	block, err := aes.NewCipher(hash.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type queryFunc func(context.Context, netip.Addr, bool, []byte) ([]byte, error)

type slotState uint8

const (
	statePending slotState = iota
	stateTrusted
	stateEvicted
	stateClosed
)

type connSlot struct {
	conn  net.Conn
	elem  *list.Element
	state slotState
}

// admission separates unauthenticated connections (bounded FIFO waiting room
// with oldest-first RST eviction) from authenticated Unbound streams (protected
// quota that unauthenticated traffic can never occupy or evict).
type admission struct {
	mu         sync.Mutex
	maxPending int
	maxTrusted int
	pending    list.List
	trusted    int
}

func newAdmission(pendingCap, trustedCap int) *admission {
	if pendingCap < 0 {
		pendingCap = 0
	}
	if trustedCap < 0 {
		trustedCap = 0
	}
	return &admission{maxPending: pendingCap, maxTrusted: trustedCap}
}

func resetConn(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}

func (a *admission) enter(conn net.Conn) *connSlot {
	slot := &connSlot{conn: conn, state: statePending}
	var evicted []net.Conn
	a.mu.Lock()
	slot.elem = a.pending.PushBack(slot)
	for a.pending.Len() > a.maxPending && a.pending.Len() > 0 {
		oldest := a.pending.Front()
		victim := oldest.Value.(*connSlot)
		a.pending.Remove(oldest)
		victim.elem = nil
		victim.state = stateEvicted
		evicted = append(evicted, victim.conn)
	}
	a.mu.Unlock()
	for _, c := range evicted {
		resetConn(c)
	}
	return slot
}

func (a *admission) trust(slot *connSlot) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if slot.state != statePending || a.trusted >= a.maxTrusted {
		return false
	}
	if slot.elem != nil {
		a.pending.Remove(slot.elem)
		slot.elem = nil
	}
	slot.state = stateTrusted
	a.trusted++
	return true
}

func (a *admission) leave(slot *connSlot) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch slot.state {
	case statePending:
		if slot.elem != nil {
			a.pending.Remove(slot.elem)
			slot.elem = nil
		}
		slot.state = stateClosed
	case stateTrusted:
		if a.trusted > 0 {
			a.trusted--
		}
		slot.state = stateClosed
	case stateEvicted:
		slot.state = stateClosed
	}
}

func serve(ctx context.Context, listener net.Listener, receive, send cipher.AEAD, query queryFunc) error {
	return serveWithLimits(ctx, listener, receive, send, query, maxPending, maxTrusted, firstFrameTimeout)
}

func serveWithLimits(
	ctx context.Context,
	listener net.Listener,
	receive, send cipher.AEAD,
	query queryFunc,
	pendingCap, trustedCap int,
	firstTimeout time.Duration,
) error {
	connCtx, cancelConns := context.WithCancel(ctx)
	defer cancelConns()
	adm := newAdmission(pendingCap, trustedCap)
	var retryDelay time.Duration
	for {
		if ctx.Err() != nil {
			return nil
		}
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if isTransientAcceptError(err) {
				if retryDelay == 0 {
					retryDelay = acceptRetryInitial
				} else {
					retryDelay = min(retryDelay*2, acceptRetryMax)
				}
				timer := time.NewTimer(retryDelay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
				continue
			}
			return err
		}
		retryDelay = 0
		slot := adm.enter(conn)
		go func() {
			trusted := false
			// Close after releasing the quota slot so an immediate reconnect by
			// Unbound does not race against the departing slot. Unauthenticated
			// rejections close with RST (no TIME_WAIT accumulation).
			defer func() {
				if trusted {
					_ = conn.Close()
				} else {
					resetConn(conn)
				}
			}()
			defer adm.leave(slot)
			trusted = runConn(connCtx, adm, slot, receive, send, query, firstTimeout)
		}()
	}
}

func runConn(
	ctx context.Context,
	adm *admission,
	slot *connSlot,
	receive, send cipher.AEAD,
	query queryFunc,
	firstTimeout time.Duration,
) bool {
	conn := slot.conn
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var prefix [2]byte
	buf := make([]byte, maxRequest)
	trusted := false
	for ctx.Err() == nil {
		if !trusted {
			// One absolute deadline covers prefix + body of the initial frame.
			if conn.SetReadDeadline(time.Now().Add(firstTimeout)) != nil {
				return trusted
			}
		} else {
			if conn.SetReadDeadline(time.Now().Add(idleReadTimeout)) != nil {
				return trusted
			}
		}
		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			return trusted
		}
		n := int(binary.BigEndian.Uint16(prefix[:]))
		if n < requestHeader+1+4+17+16 || n > maxRequest {
			return trusted
		}
		if trusted {
			if conn.SetReadDeadline(time.Now().Add(bodyReadTimeout)) != nil {
				return trusted
			}
		}
		if _, err := io.ReadFull(conn, buf[:n]); err != nil {
			return trusted
		}
		ip, dns, err := authenticate(buf[:n], receive)
		if err != nil {
			return trusted
		}
		if !trusted {
			if !adm.trust(slot) {
				return trusted
			}
			trusted = true
		}
		reply, err := answer(ctx, buf[4:requestHeader], ip, dns, send, query)
		if err != nil {
			return trusted
		}
		if conn.SetWriteDeadline(time.Now().Add(writeTimeout)) != nil {
			return trusted
		}
		if written, err := conn.Write(reply); err != nil || written != len(reply) {
			return trusted
		}
	}
	return trusted
}

func authenticate(req []byte, receive cipher.AEAD) (netip.Addr, []byte, error) {
	invalid := errors.New("invalid bridge frame")
	if len(req) < requestHeader+1+4+17+16 || len(req) > maxRequest || string(req[:4]) != requestTag {
		return netip.Addr{}, nil, invalid
	}
	p, err := receive.Open(nil, req[4:requestHeader], req[requestHeader:], req[:requestHeader])
	if err != nil || len(p) < 1+4+17 {
		return netip.Addr{}, nil, invalid
	}
	var ip netip.Addr
	var off int
	switch p[0] {
	case 4:
		off = 5
		ip = netip.AddrFrom4([4]byte(p[1:off]))
	case 6:
		off = 17
		if len(p) < off+17 {
			return netip.Addr{}, nil, invalid
		}
		ip = netip.AddrFrom16([16]byte(p[1:off]))
	default:
		return netip.Addr{}, nil, invalid
	}
	return ip, p[off:], nil
}

func answer(ctx context.Context, reqNonce []byte, ip netip.Addr, dns []byte, send cipher.AEAD, query queryFunc) ([]byte, error) {
	invalid := errors.New("invalid bridge frame")
	call, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	replyDNS, err := query(call, ip, false, dns)
	if err != nil {
		return nil, err
	}
	if len(replyDNS) < 17 {
		return nil, invalid
	}
	if replyDNS[2]&2 != 0 {
		replyDNS, err = query(call, ip, true, dns)
		if err != nil {
			return nil, err
		}
	}
	if len(replyDNS) < 17 || len(replyDNS) > maxReply {
		return nil, invalid
	}
	out := make([]byte, 2+replyHeader, 2+replyHeader+len(replyDNS)+16)
	copy(out[2:], replyTag)
	if _, err := rand.Read(out[6 : 6+nonceLen]); err != nil {
		return nil, err
	}
	copy(out[6+nonceLen:], reqNonce)
	out = send.Seal(out, out[6:6+nonceLen], replyDNS, out[2:2+replyHeader])
	binary.BigEndian.PutUint16(out[:2], uint16(len(out)-2))
	return out, nil
}

func handle(ctx context.Context, req []byte, receive, send cipher.AEAD, query queryFunc) ([]byte, error) {
	ip, dns, err := authenticate(req, receive)
	if err != nil {
		return nil, err
	}
	return answer(ctx, req[4:requestHeader], ip, dns, send, query)
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		// Neither settings nor DNS contents are written to stderr.
		os.Exit(1)
	}
}
