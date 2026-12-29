package miu

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestUDPTimeoutWhileOpening(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	l := newLane(a, true, RawOff)
	s := Server{cfg: ServerConfig{StreamTimeout: 50 * time.Millisecond, ListenPacket: func(context.Context) (net.PacketConn, error) {
		time.Sleep(150 * time.Millisecond)
		return net.ListenPacket("udp", "127.0.0.1:0")
	}}}
	go func() {
		_, _ = b.Write(appendFrame(nil, frData, []byte{0, 1, 127, 0, 0, 1, 0, 53}))
	}()
	_ = s.serveUDP(context.Background(), l, "test")
	select {
	case <-l.done:
	default:
		t.Fatal("expected the idle stream to close")
	}
}

func fragmentedTLSPair(t *testing.T, version uint16) (*tls.Conn, *tls.Conn) {
	t.Helper()
	cert, err := SelfSignedCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	a, b := newMemPipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	c := tls.Client(a, &tls.Config{ServerName: "localhost", RootCAs: roots, MinVersion: version, MaxVersion: version})
	s := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version})
	handshake := make(chan error, 1)
	go func() { handshake <- s.Handshake() }()
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-handshake; err != nil {
		t.Fatal(err)
	}
	return c, s
}

func TestGhostEnterAtTLSBoundary(t *testing.T) {
	c, s := fragmentedTLSPair(t, tls.VersionTLS13)
	tx, rx := newLane(c, false, RawBoth), newLane(s, true, RawBoth)
	// With the default dynamic TLS record sizing, the first record carries
	// 1186 bytes. The last byte of GHOST_ENTER goes into its own record.
	if err := tx.writeDataEnterGhost(make([]byte, 1180)); err != nil {
		t.Fatal(err)
	}
	if err := tx.writeFrame(frEnd, nil); err != nil {
		t.Fatal(err)
	}
	typ, _, err := rx.next()
	if err != nil || typ != frData {
		t.Fatalf("expected DATA, got %d, %v", typ, err)
	}
	for rx.pending() {
		if _, err := rx.readPayload(make([]byte, 1180)); err != nil {
			t.Fatal(err)
		}
	}
	typ, _, err = rx.next()
	if err != nil || typ != frEnd {
		t.Fatalf("expected END after GHOST_ENTER, got %d, %v", typ, err)
	}
}

func TestClientRejectsNegotiatedTLS12(t *testing.T) {
	conn, _ := fragmentedTLSPair(t, tls.VersionTLS12)
	c, err := NewClient(ClientConfig{
		PSK:  "test-outer-version",
		Dial: func(context.Context) (net.Conn, error) { return conn, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.DialContext(context.Background(), "tcp", "localhost:80"); err == nil {
		t.Fatal("accepted TLS 1.2 for a Miu v3 stream")
	}
}

func TestReadAuthHeadAcrossTLSRecords(t *testing.T) {
	c, s := fragmentedTLSPair(t, tls.VersionTLS13)
	cred, err := deriveUserCred("alice", "test-auth-fragments")
	if err != nil {
		t.Fatal(err)
	}
	ekm, ok := exportChannelBinding(c)
	if !ok {
		t.Fatal("missing client exporter")
	}
	hello, err := buildClientHello(cred, ekm, 0)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(hello); off += 13 {
		if _, err := c.Write(hello[off:minInt(off+13, len(hello))]); err != nil {
			t.Fatal(err)
		}
	}
	var hdr [authHead]byte
	n, err := readAuthHead(s, hdr[:])
	if err != nil || n != authHead {
		t.Fatalf("readAuthHead = (%d, %v)", n, err)
	}
	serverEKM, ok := exportChannelBinding(s)
	if !ok {
		t.Fatal("missing server exporter")
	}
	users := map[[authUIDLen]byte]userCred{cred.uid: cred}
	_, _, pad, ok := verifyClientHello(users, serverEKM, hdr)
	if !ok || pad != len(hello)-authHead {
		t.Fatal("fragmented auth did not verify")
	}
}

func TestShortHTTPFallbackDoesNotWaitForEOF(t *testing.T) {
	for _, req := range []string{"GET /health HTTP/1.1\r\n", "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"} {
		c, s := net.Pipe()
		go func() {
			_, _ = io.WriteString(c, req[:9])
			_, _ = io.WriteString(c, req[9:])
		}()
		_ = s.SetReadDeadline(time.Now().Add(time.Second))
		var hdr [authHead]byte
		n, err := readAuthHead(s, hdr[:])
		c.Close()
		s.Close()
		if err != nil || string(hdr[:n]) != req {
			t.Fatalf("expected complete short request, got %q, %v", hdr[:n], err)
		}
	}
}

func TestLaneIdleAndLifetimeUseSeparateClocks(t *testing.T) {
	now := time.Now()
	c := &Client{cfg: ClientConfig{LaneIdle: defaultLaneIdle}}
	l, _ := pipeLane(t)
	l.maxLife = 2 * time.Minute
	l.born = now.Add(-100 * time.Second)
	it := idleLane{l: l, used: true, since: now.Add(-30 * time.Second)}
	c.idle = []idleLane{it}
	if end := c.expiresAt(it, 0); !end.Equal(now.Add(20 * time.Second)) {
		t.Fatalf("expected 20 seconds left, got %v", end.Sub(now))
	}
	if got, _ := c.takeIdle(now); got != l {
		t.Fatal("already elapsed idle time was deducted from remaining lifetime")
	}
	for peer := int64(1); peer <= 5; peer++ {
		l.peerIdle.Store(peer)
		if ttl := c.ttl(l, 0); ttl <= 0 || ttl >= time.Duration(peer)*time.Second {
			t.Fatalf("peer advertises %ds but ttl is %v", peer, ttl)
		}
	}
}

func TestNoReplayAfterApplicationWrite(t *testing.T) {
	for _, failWrite := range []bool{false, true} {
		a, b := newMemPipe()
		l := newLane(a, false, RawOff)
		var redials atomic.Int32
		c := &Client{
			cfg: ClientConfig{LaneIdle: time.Minute, Dial: func(ctx context.Context) (net.Conn, error) {
				redials.Add(1)
				return nil, errors.New("unexpected replay")
			}},
			idle: []idleLane{{l: l, since: time.Now(), used: true}},
		}
		s, err := c.open(context.Background(), appendFrame(nil, frOpen, []byte{1, 127, 0, 0, 1, 0, 80}), HostPort("127.0.0.1:80"), false)
		if err != nil {
			t.Fatal(err)
		}
		if failWrite {
			b.Close()
		}
		if _, err := s.Write([]byte("POST /order HTTP/1.1\r\n\r\n")); (err != nil) != failWrite {
			t.Fatalf("write failure = %v, expected %v", err, failWrite)
		}
		b.Close()
		if _, err := s.Read(make([]byte, 1)); err == nil {
			t.Fatal("missing reply should fail the stream")
		}
		s.Close()
		c.Close()
		if got := redials.Load(); got != 0 {
			t.Fatalf("attempted to replay an unanswered request %d times", got)
		}
	}
}

func TestDisableReuseDoesNotPrewarmOrPool(t *testing.T) {
	var calls atomic.Int32
	c, err := NewClient(ClientConfig{
		PSK: "test-dynamic-route", DisableReuse: true,
		Dial: func(context.Context) (net.Conn, error) {
			calls.Add(1)
			a, _ := newMemPipe()
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 2; i++ {
		l, pooled, _, err := c.get(context.Background())
		if err != nil || pooled {
			t.Fatalf("get: pooled=%t, err=%v", pooled, err)
		}
		c.put(l, true)
		if !l.closed.Load() || len(c.idle) != 0 || c.pending != 0 {
			t.Fatal("dynamic route left an idle or prewarmed lane")
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("got %d dials", calls.Load())
	}
}

func TestScanBudgetAppliesOnlyUntilDetection(t *testing.T) {
	st := &streamState{}
	st.clientHello.Store(true)
	st.serverHello13.Store(true)
	record := makeFakeInnerTLS13Records(4096, 64)
	for _, remaining := range []int{4, 5, 6} {
		scan := recScan{st: st, seen: sniffLimit - remaining, follow: true}
		ready := scan.feed(record)
		if remaining < 5 {
			if ready || !scan.dead {
				t.Fatal("read beyond the detection budget")
			}
		} else if !ready || scan.lost || !scan.atBoundary() || scan.seen > sniffLimit {
			t.Fatalf("budget %d: did not track the remainder after detection", remaining)
		}
	}
	st = &streamState{}
	hello := append([]byte{1, 0, 0, 41, 3, 3}, make([]byte, 32)...)
	hello = append(hello, 0, 0, 2, 0x13, 1, 1, 0)
	ch := append([]byte{22, 3, 1, 0, byte(len(hello))}, hello...)
	scan := recScan{st: st, seen: sniffLimit - len(ch), checkCH: true}
	scan.feedUplinkSniff(append(ch, record...))
	if !st.clientHello.Load() || scan.seen != sniffLimit {
		t.Fatal("missed the ClientHello ending at the detection limit")
	}
}

func TestBufferedRawAccountingExcludesOuterLead(t *testing.T) {
	for _, active := range []bool{false, true} {
		a, b := newMemPipe()
		defer a.Close()
		defer b.Close()
		src, target := newMemPipe()
		defer src.Close()
		defer target.Close()
		l := newLane(a, true, RawOff)
		l.outGhost = active
		timer := newActivityTimer(time.Minute, func() { l.close() })
		defer timer.stop()
		st := tcpStream{l: l, timer: timer}
		scan := recScan{st: &st.state, follow: true, ready: true}
		st.state.clientHello.Store(true)
		st.state.serverHello13.Store(true)
		lead := makeFakeInnerTLS13Records(4096)
		tail := makeFakeInnerTLS13Records(512, 1024)
		if _, err := src.Write(bytes.Join([][]byte{lead, tail}, nil)); err != nil {
			t.Fatal(err)
		}
		src.CloseWrite()
		buf := getBuf()
		err := st.pumpRaw(target, &scan, buf)
		putBuf(buf)
		if err != nil {
			t.Fatal(err)
		}
		got := st.traffic.snapshot()
		wantRaw := len(tail)
		if active {
			wantRaw += len(lead)
		}
		if got.Down != int64(len(lead)+len(tail)) || got.RawDown != int64(wantRaw) {
			t.Fatalf("already active=%t, got %+v, want raw %d", active, got, wantRaw)
		}
	}
}

func TestAbortBeforeOpenCannotExtendHandshakeDeadline(t *testing.T) {
	l, _ := pipeLane(t)
	l.unauthed.Store(true)
	l.preauthTTL = 5 * time.Second
	it := idleLane{l: l, since: l.born.Add(4 * time.Second)}
	if got := (&Client{}).expiresAt(it, 0); got != l.born.Add(l.preauthTTL) {
		t.Fatal("pre-auth expiry should start at dial")
	}
}

type failingUploadTarget struct {
	net.Conn
	writes int
}

func (w *failingUploadTarget) Write(p []byte) (int, error) {
	w.writes++
	return 7, io.ErrClosedPipe
}

func TestUploadCountsOnlyDestinationWrites(t *testing.T) {
	for _, raw := range []bool{false, true} {
		st := tcpStream{up: make(chan chunk, 3)}
		st.up <- chunk{buf: getBuf(), n: 32, raw: raw}
		st.up <- chunk{buf: getBuf(), n: 32, raw: raw}
		bar := make(chan error, 1)
		st.up <- chunk{barrier: bar}
		close(st.up)
		target := &failingUploadTarget{}
		st.pumpUp(target, make(chan struct{}))
		if err := <-bar; err != io.ErrClosedPipe {
			t.Fatalf("splice barrier lost the buffered write error: %v", err)
		}
		want := Traffic{Up: 7}
		if raw {
			want.RawUp = 7
		}
		if got := st.traffic.snapshot(); got != want || target.writes != 1 {
			t.Fatalf("raw=%v: got %+v in %d calls, want %+v in one call", raw, got, target.writes, want)
		}
	}
}
