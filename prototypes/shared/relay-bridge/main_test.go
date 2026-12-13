package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"net/netip"
	"testing"
)

func fixture(t testing.TB) (cipher.AEAD, cipher.AEAD, []byte, []byte) {
	t.Helper()
	secret := make([]byte, 32)
	recv, err := frameKey(secret, "KDR2 request")
	if err != nil {
		t.Fatal(err)
	}
	send, err := frameKey(secret, "KDR2 response")
	if err != nil {
		t.Fatal(err)
	}
	wire := []byte{1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	head := append([]byte(requestTag), make([]byte, nonceLen)...)
	request := recv.Seal(bytes.Clone(head), head[4:], append([]byte{4, 198, 41, 0, 4}, wire...), head)
	return recv, send, request, wire
}

func TestAuthenticateBeforeAnyUpstreamTraffic(t *testing.T) {
	recv, send, request, _ := fixture(t)
	called := 0
	fake := func(context.Context, netip.Addr, bool, []byte) ([]byte, error) { called++; return nil, nil }
	for _, bad := range [][]byte{nil, request[:len(request)-1], append(bytes.Clone(request), 0)} {
		if _, err := handle(context.Background(), bad, recv, send, fake); err == nil {
			t.Fatal("accepted invalid frame")
		}
	}
	for i := range len(request) {
		bad := bytes.Clone(request)
		bad[i] ^= 1
		if _, err := handle(context.Background(), bad, recv, send, fake); err == nil {
			t.Fatalf("accepted tampering at %d", i)
		}
	}
	if called != 0 {
		t.Fatalf("%d unexpected outgoing queries", called)
	}
}

func TestTruncatedUDPUsesTCPAndBindsReplyToRequest(t *testing.T) {
	recv, send, request, wire := fixture(t)
	var seen []bool
	fake := func(_ context.Context, ip netip.Addr, tcp bool, q []byte) ([]byte, error) {
		if ip.String() != "198.41.0.4" || !bytes.Equal(q, wire) {
			t.Fatal("wrong authority or DNS request")
		}
		seen = append(seen, tcp)
		answer := bytes.Clone(q)
		answer[2] = 0x84
		if !tcp {
			answer[2] |= 2
		}
		return answer, nil
	}
	encoded, err := handle(context.Background(), request, recv, send, fake)
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] || !seen[1] {
		t.Fatalf("unexpected sequence: %v", seen)
	}
	out := encoded[2:]
	if len(out) != int(binary.BigEndian.Uint16(encoded[:2])) || string(out[:4]) != replyTag ||
		!bytes.Equal(out[4+nonceLen:replyHeader], request[4:requestHeader]) {
		t.Fatal("invalid response envelope")
	}
	answer, err := send.Open(nil, out[4:4+nonceLen], out[replyHeader:], out[:replyHeader])
	if err != nil || len(answer) != len(wire) || answer[2] != 0x84 {
		t.Fatalf("invalid authenticated TCP result: %v", err)
	}
	// Replaying the request cannot cause GCM response nonce reuse.
	second, err := handle(context.Background(), request, recv, send, fake)
	if err != nil || bytes.Equal(encoded[6:6+nonceLen], second[6:6+nonceLen]) {
		t.Fatal("response nonce reused")
	}
}

func FuzzRejectUnauthenticatedFrames(f *testing.F) {
	recv, send, request, _ := fixture(f)
	f.Add([]byte{})
	f.Add(request[:len(request)-1])
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = handle(context.Background(), raw, recv, send, func(_ context.Context, _ netip.Addr, _ bool, q []byte) ([]byte, error) {
			// Inputs can discover the fixed authenticated seed. Still never
			// touch the network from the fuzzer.
			return bytes.Clone(q), nil
		})
	})
}
