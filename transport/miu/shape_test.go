package miu

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

const shapeTestPSK = "shape-test-psk-0123456789"

func inTable(t []smallLen, n int) bool {
	for _, e := range t {
		if int(e.n) == n {
			return true
		}
	}
	return false
}

func TestLengthSampler(t *testing.T) {
	rng := newMorphRng()
	for _, tc := range []struct {
		name  string
		s     *lengthSampler
		table []smallLen
	}{
		{"upH2", samplerUpH2, smallUpH2},
		{"downH2", samplerDownH2, smallDownH2},
		{"upH1", samplerUpH1, smallUpH1},
		{"downH1", samplerDownH1, smallDownH1},
	} {
		for _, min := range []int{0, 20, 26, 27, 100, 250, 298} {
			for i := 0; i < 300; i++ {
				n := tc.s.pick(&rng, min)
				if n == 0 && tc.s.lens[len(tc.s.lens)-1] >= min {
					t.Fatalf("%s: nothing picked at or above %d", tc.name, min)
				}
				if n != 0 && (n < min || !inTable(tc.table, n)) {
					t.Fatalf("%s: picked %d for min %d", tc.name, n, min)
				}
			}
		}
		if tc.s.pick(&rng, smallLimit) != 0 {
			t.Fatalf("%s: picked a length at or above the limit", tc.name)
		}
	}
	// Ensure HTTP/2 connection-preface spike 87B is excluded from mid-stream smallUpH2 table.
	if inTable(smallUpH2, 87) {
		t.Fatal("H2 connection preface length 87 must not be in mid-stream smallUpH2 table")
	}
}

func TestPadSmallALPNAware(t *testing.T) {
	for _, alpnH2 := range []bool{false, true} {
		for _, server := range []bool{false, true} {
			var table []smallLen
			switch {
			case alpnH2 && !server:
				table = smallUpH2
			case alpnH2 && server:
				table = smallDownH2
			case !alpnH2 && !server:
				table = smallUpH1
			default:
				table = smallDownH1
			}
			l := newLane(nil, server, RawBoth)
			l.alpnH2 = alpnH2
			end := []byte{frEnd, 0, 0}
			for i := 0; i < 200; i++ {
				out := l.padSmall(end)
				if n := len(out) + recordOverhead; !inTable(table, n) || !bytes.HasSuffix(out, end) {
					t.Fatalf("h2=%v server=%v: END padded to %d-byte record", alpnH2, server, n)
				}
				if !bytes.Equal(stripPad([][]byte{out}), end) {
					t.Fatalf("h2=%v server=%v: frames changed", alpnH2, server)
				}
			}
		}
	}
}

func pipeClient(t *testing.T) (*Client, chan net.Conn) {
	t.Helper()
	peers := make(chan net.Conn, 8)
	c, err := NewClient(ClientConfig{PSK: shapeTestPSK, Dial: func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		peers <- b
		return a, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, peers
}

func readHello(t *testing.T, c *Client, peer net.Conn) (frames []byte) {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 70000)
	n, err := peer.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	b = b[:n]
	if len(b) < authHead {
		t.Fatalf("write shorter than v3 auth header: %d", len(b))
	}
	var hdr [authHead]byte
	copy(hdr[:], b[:authHead])
	users := map[[authUIDLen]byte]userCred{c.cred.uid: c.cred}
	_, _, padLen, ok := verifyClientHelloAdaptive(users, [32]byte{}, false, time.Now(), hdr)
	if !ok {
		t.Fatalf("v3 auth header verification failed")
	}
	return b[authHead+padLen:]
}

func frameTypes(b []byte) []byte {
	var out []byte
	for len(b) >= frameHead {
		n := int(binary.BigEndian.Uint16(b[1:]))
		out = append(out, b[0])
		if len(b) < frameHead+n {
			break
		}
		b = b[frameHead+n:]
	}
	return out
}

func withoutPad(types []byte) []byte {
	return bytes.ReplaceAll(types, []byte{frPad}, nil)
}

func TestColdLaneMergesHello(t *testing.T) {
	c, peers := pipeClient(t)
	ctx := context.Background()

	conn, err := c.DialContext(ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	peer := <-peers
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
	if n, err := peer.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the lane wrote before the stream did: %d %v", n, err)
	}
	done := make(chan error, 1)
	go func() { _, err := conn.Write([]byte("GET / HTTP/1.1\r\n\r\n")); done <- err }()
	if got := withoutPad(frameTypes(readHello(t, c, peer))); !bytes.HasPrefix(got, []byte{frOpen, frData}) {
		t.Fatalf("first write after v3 auth header: frames %v, want OPEN DATA", got)
	}
	go func() {
		for {
			if _, err := peer.Read(make([]byte, 70000)); err != nil {
				return
			}
		}
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	conn.Close()

	c2, peers2 := pipeClient(t)
	conn2, err := c2.DialContext(ctx, "tcp", "example.com:25")
	if err != nil {
		t.Fatal(err)
	}
	if got := withoutPad(frameTypes(readHello(t, c2, <-peers2))); !bytes.HasPrefix(got, []byte{frOpen}) {
		t.Fatalf("server-first: frames %v, want OPEN", got)
	}
	conn2.Close()
}

func TestUnusedLaneStaysSilent(t *testing.T) {
	c, peers := pipeClient(t)
	l, err := c.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	peer := <-peers
	c.put(l, false)
	_ = peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if n, err := peer.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("an unused lane wrote: %d %v", n, err)
	}
	if !l.unauthed.Load() {
		t.Fatal("the lane counts as authenticated")
	}
	got := make(chan []byte, 1)
	go func() { got <- readHello(t, c, peer) }()
	if err := l.writeUnshaped(appendData(nil, []byte("x"))); err != nil {
		t.Fatal(err)
	}
	if f := withoutPad(frameTypes(<-got)); !bytes.Equal(f, []byte{frData}) {
		t.Fatalf("frames after the header: %v", f)
	}
	if l.unauthed.Load() {
		t.Fatal("still unauthenticated after the first write")
	}
}

type recConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *recConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *recConn) first() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.writes) == 0 {
		return nil
	}
	return c.writes[0]
}

func TestServerCapsDeferred(t *testing.T) {
	srv, err := NewServer(ServerConfig{Users: []User{{Name: "u", PSK: shapeTestPSK}}})
	if err != nil {
		t.Fatal(err)
	}
	cred, _ := deriveUserCred("u", shapeTestPSK)
	ekm := epochEKM(time.Now().Unix() / epochEKMStep)
	hello, err := buildClientHello(cred, ekm, 0)
	if err != nil {
		t.Fatal(err)
	}

	// No stream yet: server MUST stay completely silent (zero +1.000s unsolicited timer beacon).
	a, b := net.Pipe()
	defer a.Close()
	rc := &recConn{Conn: b}
	go func() { _ = srv.Serve(context.Background(), rc) }()
	go func() { _, _ = a.Write(hello) }()
	_ = a.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
	if n, err := a.Read(make([]byte, 4096)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("server emitted unsolicited ServerCaps beacon while idle: n=%d err=%v", n, err)
	}
	if rc.first() != nil {
		t.Fatalf("expected zero unsolicited writes while idle, got %d bytes", len(rc.first()))
	}

	// Stream whose target answers immediately: ServerCaps rides invisibly at the front of the first downlink write.
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err == nil {
			_, _ = c.Write([]byte("220 hello\r\n"))
			time.Sleep(time.Second)
			c.Close()
		}
	}()
	open, _ := socksAddr.append(nil, "127.0.0.1", uint16(target.Addr().(*net.TCPAddr).Port))
	a2, b2 := net.Pipe()
	defer a2.Close()
	rc2 := &recConn{Conn: b2}
	go func() { _ = srv.Serve(context.Background(), rc2) }()
	hello2, _ := buildClientHello(cred, ekm, 0)
	go func() { _, _ = a2.Write(appendFrame(hello2, frOpen, open)) }()
	_ = a2.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := a2.Read(make([]byte, 70000)); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("ServerCaps + DATA arrived slowly: %v", time.Since(start))
	}
	if f := withoutPad(frameTypes(rc2.first())); !bytes.HasPrefix(f, []byte{frServerCaps, frData}) {
		t.Fatalf("first write: frames %v, want ServerCaps DATA", f)
	}
}
