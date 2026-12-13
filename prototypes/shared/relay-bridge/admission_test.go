package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func exchangeFrame(t testing.TB, conn net.Conn, request []byte, send cipher.AEAD, expectedWire []byte) error {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	framed := make([]byte, 2+len(request))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(request)))
	copy(framed[2:], request)
	if _, err := conn.Write(framed); err != nil {
		return err
	}
	var prefix [2]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(prefix[:]))
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if len(reply) < replyHeader+16 || string(reply[:4]) != replyTag {
		return errors.New("invalid reply header")
	}
	answer, err := send.Open(nil, reply[4:4+nonceLen], reply[replyHeader:], reply[:replyHeader])
	if err != nil {
		return err
	}
	if len(answer) != len(expectedWire) || answer[2] != 0x84 {
		return errors.New("unexpected DNS answer")
	}
	return nil
}

func startTestBridge(
	t *testing.T,
	pendingCap, trustedCap int,
	firstTimeout time.Duration,
	query queryFunc,
) (string, cipher.AEAD, cipher.AEAD, []byte, []byte, func()) {
	t.Helper()
	recv, send, request, wire := fixture(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveWithLimits(ctx, ln, recv, send, query, pendingCap, trustedCap, firstTimeout)
	}()
	cleanup := func() {
		cancel()
		_ = ln.Close()
		<-done
	}
	return ln.Addr().String(), recv, send, request, wire, cleanup
}

func stubAnswer(_ context.Context, _ netip.Addr, _ bool, q []byte) ([]byte, error) {
	ans := bytes.Clone(q)
	ans[2] = 0x84
	return ans, nil
}

func TestSilentConnectionsDoNotStarveEngine(t *testing.T) {
	addr, _, send, request, wire, stop := startTestBridge(t, maxPending, maxTrusted, firstFrameTimeout, stubAnswer)
	defer stop()

	silent := make([]net.Conn, 0, 80)
	defer func() {
		for _, c := range silent {
			resetConn(c)
		}
	}()
	for range 80 {
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("silent dial failed: %v", err)
		}
		silent = append(silent, c)
	}

	for i := range 20 {
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("engine dial %d failed: %v", i, err)
		}
		err = exchangeFrame(t, c, request, send, wire)
		resetConn(c)
		if err != nil {
			t.Fatalf("engine exchange %d failed while 80 silent connections were open: %v", i, err)
		}
	}
}

func TestAdmissionQuotas(t *testing.T) {
	adm := newAdmission(4, 2)

	// Enter 5 pending connections: the 1st must be evicted when the 5th arrives.
	var slots []*connSlot
	var peers []net.Conn
	defer func() {
		for _, p := range peers {
			_ = p.Close()
		}
		for _, s := range slots {
			adm.leave(s)
			_ = s.conn.Close()
		}
	}()

	for range 5 {
		a, b := net.Pipe()
		peers = append(peers, b)
		slots = append(slots, adm.enter(a))
	}

	// Slot 0 was evicted: its peer sees EOF/closed (not a read timeout) and trust() is refused.
	_ = peers[0].SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var one [1]byte
	_, err := peers[0].Read(one[:])
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("expected evicted slot 0 to be closed, got %v", err)
	}
	if adm.trust(slots[0]) {
		t.Fatal("evicted slot must never be trusted")
	}

	// Promote slots 1 and 2 to trusted (filling maxTrusted=2).
	if !adm.trust(slots[1]) || !adm.trust(slots[2]) {
		t.Fatal("expected slots 1 and 2 to become trusted")
	}
	// Slot 3 cannot exceed maxTrusted.
	if adm.trust(slots[3]) {
		t.Fatal("trusted quota exceeded")
	}

	// Churning pending room must never evict trusted slots 1 and 2.
	for range 8 {
		a, b := net.Pipe()
		peers = append(peers, b)
		slots = append(slots, adm.enter(a))
	}
	adm.mu.Lock()
	trustedNow := adm.trusted
	pendingNow := adm.pending.Len()
	adm.mu.Unlock()
	if trustedNow != 2 || pendingNow != 4 {
		t.Fatalf("unexpected counts after pending churn: trusted=%d pending=%d", trustedNow, pendingNow)
	}

	// leave() must be idempotent.
	adm.leave(slots[1])
	adm.leave(slots[1])
	adm.mu.Lock()
	trustedAfter := adm.trusted
	adm.mu.Unlock()
	if trustedAfter != 1 {
		t.Fatalf("duplicate leave corrupted trusted count: got %d want 1", trustedAfter)
	}
}

func TestUnauthenticatedConnectionsEvictOldestFirst(t *testing.T) {
	const capPending = 6
	addr, _, _, _, _, stop := startTestBridge(t, capPending, 4, firstFrameTimeout, stubAnswer)
	defer stop()

	conns := make([]net.Conn, 0, capPending+4)
	defer func() {
		for _, c := range conns {
			resetConn(c)
		}
	}()
	for range capPending + 4 {
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}

	// First 4 connections must be closed (evicted), never merely timed out.
	var buf [1]byte
	for i := range 4 {
		_ = conns[i].SetReadDeadline(time.Now().Add(1 * time.Second))
		_, err := conns[i].Read(buf[:])
		var ne net.Error
		if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("expected oldest connection %d to be evicted, got %v", i, err)
		}
	}
	// Newest connections remain open (Read hits timeout, not EOF/reset).
	for i := 4; i < len(conns); i++ {
		_ = conns[i].SetReadDeadline(time.Now().Add(40 * time.Millisecond))
		_, err := conns[i].Read(buf[:])
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected newer connection %d to remain open, got %v", i, err)
		}
	}
}

func TestTrustedConnectionSurvivesPendingChurn(t *testing.T) {
	const capPending = 8
	addr, _, send, request, wire, stop := startTestBridge(t, capPending, 4, firstFrameTimeout, stubAnswer)
	defer stop()

	trustedConn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer resetConn(trustedConn)
	if err := exchangeFrame(t, trustedConn, request, send, wire); err != nil {
		t.Fatalf("initial trusted exchange failed: %v", err)
	}

	// Cycle 4 * capPending unauthenticated connections through the waiting room.
	var churn []net.Conn
	defer func() {
		for _, c := range churn {
			resetConn(c)
		}
	}()
	for range 4 * capPending {
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		churn = append(churn, c)
	}
	// Wait until the waiting room has actually evicted earlier churn entries
	// so the second trusted exchange runs after real eviction occurred.
	_ = churn[0].SetReadDeadline(time.Now().Add(1 * time.Second))
	var one [1]byte
	_, err = churn[0].Read(one[:])
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("expected churn[0] to be evicted before trusted exchange, got %v", err)
	}

	// Trusted connection must still serve queries unaffected.
	if err := exchangeFrame(t, trustedConn, request, send, wire); err != nil {
		t.Fatalf("trusted connection disrupted by unauthenticated churn: %v", err)
	}
}

func TestSilentConnectionClosedAfterFirstFrameTimeout(t *testing.T) {
	addr, _, _, _, _, stop := startTestBridge(t, 8, 4, 150*time.Millisecond, stubAnswer)
	defer stop()

	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer resetConn(c)

	// Send only 1 byte of the 2-byte prefix and stall.
	if _, err := c.Write([]byte{0x00}); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
	var b [1]byte
	_, err = c.Read(b[:])
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("expected stalled connection to be closed")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("connection was not closed within firstFrameTimeout (elapsed %v)", elapsed)
	}
}

func TestForgedFirstFrameIsNeverTrusted(t *testing.T) {
	var upstreamCalls atomic.Int64
	counted := func(ctx context.Context, ip netip.Addr, tcp bool, q []byte) ([]byte, error) {
		upstreamCalls.Add(1)
		return stubAnswer(ctx, ip, tcp, q)
	}
	addr, _, send, request, wire, stop := startTestBridge(t, 16, 4, firstFrameTimeout, counted)
	defer stop()

	wrongSecret := bytes.Repeat([]byte{0x55}, 32)
	wrongKey, err := frameKey(wrongSecret, "KDR2 request")
	if err != nil {
		t.Fatal(err)
	}
	head := append([]byte(requestTag), make([]byte, nonceLen)...)
	forged := wrongKey.Seal(bytes.Clone(head), head[4:], append([]byte{4, 198, 41, 0, 4}, wire...), head)

	var dialFailures atomic.Int64
	var wg sync.WaitGroup
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
			if err != nil {
				dialFailures.Add(1)
				return
			}
			defer resetConn(c)
			framed := make([]byte, 2+len(forged))
			binary.BigEndian.PutUint16(framed[:2], uint16(len(forged)))
			copy(framed[2:], forged)
			_, _ = c.Write(framed)
			_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			var b [1]byte
			_, _ = c.Read(b[:])
		}()
	}
	wg.Wait()
	if failed := dialFailures.Load(); failed != 0 {
		t.Fatalf("%d forged dial attempts failed unexpectedly", failed)
	}

	if calls := upstreamCalls.Load(); calls != 0 {
		t.Fatalf("forged frames triggered %d upstream queries", calls)
	}

	// Legitimate exchange still succeeds afterwards.
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer resetConn(c)
	if err := exchangeFrame(t, c, request, send, wire); err != nil {
		t.Fatalf("legitimate exchange failed after forged burst: %v", err)
	}
}

type flakyAcceptListener struct {
	net.Listener
	mu     sync.Mutex
	errors []error
}

func (f *flakyAcceptListener) Accept() (net.Conn, error) {
	f.mu.Lock()
	if len(f.errors) > 0 {
		err := f.errors[0]
		f.errors = f.errors[1:]
		f.mu.Unlock()
		return nil, err
	}
	f.mu.Unlock()
	return f.Listener.Accept()
}

func TestServeRetriesTransientAcceptErrors(t *testing.T) {
	recv, send, request, wire := fixture(t)
	baseLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	flaky := &flakyAcceptListener{
		Listener: baseLn,
		errors:   []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ECONNRESET},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveWithLimits(ctx, flaky, recv, send, stubAnswer, 8, 4, firstFrameTimeout)
	}()
	defer func() {
		cancel()
		_ = baseLn.Close()
		<-done
	}()

	c, err := net.DialTimeout("tcp4", baseLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer resetConn(c)
	if err := exchangeFrame(t, c, request, send, wire); err != nil {
		t.Fatalf("bridge did not recover from transient Accept errors: %v", err)
	}
}
