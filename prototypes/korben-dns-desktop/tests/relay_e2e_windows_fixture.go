package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"
)

var ip = []byte{198, 41, 0, 4}
var ns = []byte{2, 'n', 's', 7, 'f', 'i', 'x', 't', 'u', 'r', 'e', 0}

func gcm(token []byte, label string) cipher.AEAD {
	h := hmac.New(sha256.New, token)
	h.Write([]byte(label))
	block, err := aes.NewCipher(h.Sum(nil))
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return a
}

func rr(name []byte, ty uint16, data []byte) []byte {
	out := append([]byte{}, name...)
	out = binary.BigEndian.AppendUint16(out, ty)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint32(out, 600)
	out = binary.BigEndian.AppendUint16(out, uint16(len(data)))
	return append(out, data...)
}

func dnsAnswer(q []byte) ([]byte, error) {
	if len(q) < 17 || q[2]&1 != 0 {
		return nil, errors.New("invalid or recursive wire query")
	}
	pos := 12
	for ; pos < len(q) && q[pos] != 0; pos += 1 + int(q[pos]) {
		if q[pos] > 63 {
			return nil, errors.New("compressed question")
		}
	}
	if pos+5 > len(q) {
		return nil, errors.New("missing question")
	}
	ty := binary.BigEndian.Uint16(q[pos+1 : pos+3])
	out := append([]byte{}, q[:pos+5]...)
	out[2], out[3], out[7], out[9], out[11] = 0x84, 0, 1, 0, 0
	if ty == 2 {
		out[11] = 1
		out = append(out, rr([]byte{0xc0, 0x0c}, 2, ns)...)
		return append(out, rr(ns, 1, ip)...), nil
	}
	return append(out, rr([]byte{0xc0, 0x0c}, 1, []byte{192, 0, 2, 123})...), nil
}

func serve(c net.Conn, mode string, request, response cipher.AEAD, seen *atomic.Int64, bad *atomic.Int64) {
	defer c.Close()
	for {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var length [2]byte
		if _, err := io.ReadFull(c, length[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(length[:]))
		if n < 37 || n > 1281 {
			bad.Add(1)
			return
		}
		frame := make([]byte, n)
		if _, err := io.ReadFull(c, frame); err != nil || string(frame[:4]) != "KDR2" {
			bad.Add(1)
			return
		}
		plain, err := request.Open(nil, frame[4:16], frame[16:], frame[:16])
		if err != nil || len(plain) < 22 || plain[0] != 4 || !bytes.Equal(plain[1:5], ip) {
			bad.Add(1)
			return
		}
		answer, err := dnsAnswer(plain[5:])
		if err != nil {
			bad.Add(1)
			return
		}
		seen.Add(1)
		header := make([]byte, 28)
		copy(header, "KDS2")
		if _, err := rand.Read(header[4:16]); err != nil {
			panic(err)
		}
		copy(header[16:], frame[4:16])
		if mode == "wrong-request-nonce" {
			header[16] ^= 1
		}
		packet := response.Seal(header, header[4:16], answer, header)
		if mode == "bad-tag" {
			packet[len(packet)-1] ^= 1
		} else if mode == "plaintext" {
			packet = answer
		}
		binary.BigEndian.PutUint16(length[:], uint16(len(packet)))
		if _, err := c.Write(append(length[:], packet...)); err != nil {
			return
		}
	}
}

func probeDNS(port int) ([]byte, error) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	conn, err := net.DialTimeout("udp4", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	q := []byte{0x4b, 0x44, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{"leaf", "korben-relay-fixture", "net"} {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	return buf[:n], err
}

func run(engine string, mode string, bridgeExe string) error {
	dir, err := os.MkdirTemp("", "kdr2-fixture-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	bind, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	dnsPort := bind.Addr().(*net.TCPAddr).Port
	bind.Close()
	bridge, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer bridge.Close()
	bridgePort := bridge.Addr().(*net.TCPAddr).Port
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return err
	}
	request, response := gcm(token, "KDR2 request"), gcm(token, "KDR2 response")
	var seen, bad atomic.Int64
	var httpsTCP, httpsUDP atomic.Int64
	go func() {
		for {
			c, err := bridge.Accept()
			if err != nil {
				return
			}
			go serve(c, mode, request, response, &seen, &bad)
		}
	}()
	if mode == "actual-bridge-tls" {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1251))
			if err != nil || r.Method != "POST" || r.URL.Path != "/v1/query" ||
				len(body) < 23 || len(body) > 1250 || body[0] > 1 || body[1] != 4 ||
				!bytes.Equal(body[2:6], ip) {
				bad.Add(1)
				w.WriteHeader(400)
				return
			}
			reply, err := dnsAnswer(body[6:])
			if err != nil {
				bad.Add(1)
				w.WriteHeader(400)
				return
			}
			if body[0] == 0 {
				httpsUDP.Add(1)
				reply[2] |= 2 // Force actual bridge to retry using TCP.
			} else {
				httpsTCP.Add(1)
			}
			seen.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(reply)
		}))
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		server.StartTLS()
		defer server.Close()
		cert := filepath.Join(dir, "fixture.pem")
		if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
		}), 0600); err != nil {
			return err
		}
		child := exec.Command(bridgeExe)
		input, err := child.StdinPipe()
		if err != nil {
			return err
		}
		output, err := child.StdoutPipe()
		if err != nil {
			return err
		}
		if err := child.Start(); err != nil {
			return err
		}
		defer func() { input.Close(); child.Process.Kill(); child.Wait() }()
		if err := json.NewEncoder(input).Encode(map[string]string{
			"url": server.URL, "ca_file": cert,
		}); err != nil {
			return err
		}
		var marker, tokenHex string
		if _, err := fmt.Fscan(output, &marker, &bridgePort, &tokenHex); err != nil || marker != "PORT" {
			return errors.New("actual bridge did not initialize")
		}
		token, err = hex.DecodeString(tokenHex)
		if err != nil || len(token) != 32 {
			return errors.New("invalid actual bridge session")
		}
	}
	hints := filepath.Join(dir, "root.hints")
	if err := os.WriteFile(hints, []byte(". 600 IN NS ns.fixture.\nns.fixture. 600 IN A 198.41.0.4\n"), 0600); err != nil {
		return err
	}
	cfg := fmt.Sprintf(`server:
  interface: 127.0.0.1
  port: %d
  username: ""
  chroot: ""
  pidfile: ""
  directory: "%s"
  do-daemonize: no
  use-syslog: no
  root-hints: "%s"
  module-config: "iterator"
  qname-minimisation: no
  tcp-auth-query-timeout: 350
  outgoing-num-tcp: 2
  do-ip6: no
  verbosity: 1
`, dnsPort, filepath.ToSlash(dir), filepath.ToSlash(hints))
	cfgPath := filepath.Join(dir, "unbound.conf")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		return err
	}
	policy := `(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))`
	proc := exec.Command(engine, "-d", "-c", cfgPath)
	if runtime.GOOS == "darwin" {
		proc = exec.Command("/usr/bin/sandbox-exec", "-p", policy, engine, "-d", "-c", cfgPath)
	}
	proc.Env = append(os.Environ(), "KORBEN_RELAY_PORT="+strconv.Itoa(bridgePort), "KORBEN_RELAY_TOKEN="+hex.EncodeToString(token))
	var log bytes.Buffer
	proc.Stdout, proc.Stderr = &log, &log
	if mode == "invalid-env" {
		proc.Env = append(proc.Env, "KORBEN_RELAY_TOKEN=malformed")
		err := proc.Run()
		if err == nil || !bytes.Contains(log.Bytes(), []byte("invalid KORBEN DNS relay transport configuration")) || seen.Load() != 0 {
			return fmt.Errorf("invalid env did not fail closed: %v %s", err, log.String())
		}
		fmt.Println("invalid-env: refused at startup, no bridge traffic")
		return nil
	}
	if err := proc.Start(); err != nil {
		return err
	}
	defer func() { proc.Process.Kill(); proc.Wait() }()
	time.Sleep(750 * time.Millisecond)
	answer, queryErr := probeDNS(dnsPort)
	success := len(answer) >= 16 && answer[3]&15 == 0 &&
		binary.BigEndian.Uint16(answer[6:8]) == 1 &&
		bytes.HasSuffix(answer, []byte{192, 0, 2, 123})
	httpsCorrect := mode != "actual-bridge-tls" || (httpsTCP.Load() > 0 && httpsUDP.Load() > 0)
	if success != (mode == "good" || mode == "actual-bridge-tls") ||
		seen.Load() == 0 || bad.Load() != 0 || !httpsCorrect {
		proc.Process.Kill()
		proc.Wait()
		return fmt.Errorf("%s: answer=%x err=%v, seen=%d bad=%d, daemon=%s", mode, answer, queryErr, seen.Load(), bad.Load(), log.String())
	}
	if success {
		fmt.Printf("%s: correct answer, %d authenticated requests (only bridge egress)\n", mode, seen.Load())
	} else {
		fmt.Printf("%s: no forged answer, %d authenticated requests\n", mode, seen.Load())
	}
	return nil
}

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 {
		panic("provide patched Unbound path and optional actual bridge path")
	}
	policy := `(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))`
	probe := exec.Command("/usr/bin/sandbox-exec", "-p", policy, "/usr/bin/python3", "-c", `
import errno,socket
for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET,kind) as s:
        s.settimeout(1)
        try:
            s.connect(('192.0.2.53',53))
            s.send(b'seatbelt-egress-probe')
            raise RuntimeError('external port 53 reached')
        except OSError as e:
            assert e.errno in (errno.EACCES,errno.EPERM), e
print('external UDP and TCP port 53 denied by process sandbox')
`)
	if runtime.GOOS == "darwin" {
		out, err := probe.CombinedOutput()
		if err != nil {
			panic(fmt.Errorf("sandbox proof: %v %s", err, out))
		}
		fmt.Print(string(out))
	}
	if len(os.Args) == 3 {
		if err := run(os.Args[1], "actual-bridge-tls", os.Args[2]); err != nil {
			panic(err)
		}
	}
	for _, mode := range []string{"good", "bad-tag", "wrong-request-nonce", "plaintext", "invalid-env"} {
		if err := run(os.Args[1], mode, ""); err != nil {
			panic(err)
		}
	}
}
