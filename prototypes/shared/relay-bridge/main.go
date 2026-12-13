// The local transport accepts only authenticated KDR2 frames from Unbound.
// It owns no DNS listener and never performs direct DNS queries.
package main

import (
	"bufio"
	"bytes"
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
	"time"

	"github.com/Korben00/korben-dns-relay/relay"
)

const (
	requestTag    = "KDR2"
	replyTag      = "KDS2"
	nonceLen      = 12
	requestHeader = 4 + nonceLen
	replyHeader   = 4 + 2*nonceLen
	maxRequest    = requestHeader + 1 + 16 + 1232 + 16
	maxReply      = 65535 - replyHeader - 16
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

func serve(ctx context.Context, listener net.Listener, receive, send cipher.AEAD, query queryFunc) error {
	active := make(chan struct{}, 64)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case active <- struct{}{}:
			go func() {
				defer func() { <-active }()
				defer conn.Close()
				runConn(ctx, conn, receive, send, query)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func runConn(ctx context.Context, conn net.Conn, receive, send cipher.AEAD, query queryFunc) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var prefix [2]byte
	buf := make([]byte, maxRequest)
	for ctx.Err() == nil {
		if conn.SetReadDeadline(time.Now().Add(30*time.Second)) != nil {
			return
		}
		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(prefix[:]))
		if n < requestHeader+1+4+17+16 || n > maxRequest {
			return
		}
		if conn.SetReadDeadline(time.Now().Add(2*time.Second)) != nil {
			return
		}
		if _, err := io.ReadFull(conn, buf[:n]); err != nil {
			return
		}
		reply, err := handle(ctx, buf[:n], receive, send, query)
		if err != nil {
			return
		}
		if conn.SetWriteDeadline(time.Now().Add(2*time.Second)) != nil {
			return
		}
		if n, err := conn.Write(reply); err != nil || n != len(reply) {
			return
		}
	}
}

func handle(ctx context.Context, req []byte, receive, send cipher.AEAD, query queryFunc) ([]byte, error) {
	invalid := errors.New("invalid bridge frame")
	if len(req) < requestHeader+1+4+17+16 || len(req) > maxRequest || string(req[:4]) != requestTag {
		return nil, invalid
	}
	p, err := receive.Open(nil, req[4:requestHeader], req[requestHeader:], req[:requestHeader])
	if err != nil || len(p) < 1+4+17 {
		return nil, invalid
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
			return nil, invalid
		}
		ip = netip.AddrFrom16([16]byte(p[1:off]))
	default:
		return nil, invalid
	}
	dns := p[off:]
	call, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	answer, err := query(call, ip, false, dns)
	if err != nil {
		return nil, err
	}
	if len(answer) < 17 {
		return nil, invalid
	}
	if answer[2]&2 != 0 {
		answer, err = query(call, ip, true, dns)
		if err != nil {
			return nil, err
		}
	}
	if len(answer) < 17 || len(answer) > maxReply {
		return nil, invalid
	}
	out := make([]byte, 2+replyHeader, 2+replyHeader+len(answer)+16)
	copy(out[2:], replyTag)
	if _, err := rand.Read(out[6 : 6+nonceLen]); err != nil {
		return nil, err
	}
	copy(out[6+nonceLen:], req[4:requestHeader])
	out = send.Seal(out, out[6:6+nonceLen], answer, out[2:2+replyHeader])
	binary.BigEndian.PutUint16(out[:2], uint16(len(out)-2))
	return out, nil
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		// Neither settings nor DNS contents are written to stderr.
		os.Exit(1)
	}
}
