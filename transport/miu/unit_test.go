package miu

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestAddrCodecRoundTrip(t *testing.T) {
	cases := []struct {
		host string
		port uint16
	}{
		{"1.2.3.4", 80},
		{"2001:db8::1", 443},
		{"example.com", 8443},
		{uotMagicDomain, 0},
	}
	for _, codec := range []addrCodec{socksAddr, uotAddr} {
		for _, c := range cases {
			b, err := codec.append(nil, c.host, c.port)
			if err != nil {
				t.Fatalf("append %v: %v", c.host, err)
			}
			host, port, n, err := codec.parse(b)
			if err != nil || n != len(b) || host != c.host || port != c.port {
				t.Fatalf("parse %v:%d → %v:%d (n=%d of %d, err=%v)", c.host, c.port, host, port, n, len(b), err)
			}
			host, port, err = codec.read(bytes.NewReader(b))
			if err != nil || host != c.host || port != c.port {
				t.Fatalf("read %v:%d → %v:%d (%v)", c.host, c.port, host, port, err)
			}
			for i := 0; i < len(b); i++ {
				if _, _, _, err := codec.parse(b[:i]); err != errShort {
					t.Fatalf("prefix %d of %v: %v", i, c.host, err)
				}
			}
		}
	}
	b, _ := socksAddr.append(nil, "1.2.3.4", 1)
	if !bytes.Equal(b, []byte{0x01, 1, 2, 3, 4, 0, 1}) {
		t.Fatalf("socks ipv4 = %x", b)
	}
	b, _ = uotAddr.append(nil, "1.2.3.4", 1)
	if b[0] != 0x00 {
		t.Fatalf("uot ipv4 family = %#x", b[0])
	}
	b, _ = socksAddr.append(nil, "example.com", 443)
	if !bytes.Equal(b, append([]byte{0x03, 11}, "example.com\x01\xbb"...)) {
		t.Fatalf("socks domain = %x", b)
	}
	b, _ = uotAddr.append(nil, "::ffff:9.9.9.9", 53)
	if !bytes.Equal(b, []byte{0x00, 9, 9, 9, 9, 0, 53}) {
		t.Fatalf("mapped ipv4 = %x", b)
	}
	if _, err := socksAddr.append(nil, "", 1); err == nil {
		t.Fatal("empty host accepted")
	}
	if _, _, _, err := socksAddr.parse([]byte{9, 1, 2, 3}); err == nil || err == errShort {
		t.Fatalf("unknown family: %v", err)
	}
}

func TestFramesAndServerCaps(t *testing.T) {
	if b := appendFrame(nil, frOpen, []byte{1, 2, 3}); !bytes.Equal(b, []byte{frOpen, 0, 3, 1, 2, 3}) {
		t.Fatalf("frame = %x", b)
	}
	if b := appendFrame(nil, frEnd, nil); !bytes.Equal(b, []byte{7, 0, 0}) {
		t.Fatalf("END = %x", b)
	}
	p := bytes.Repeat([]byte{0xab}, 2*maxData+10)
	b := appendData(nil, p)
	var got []byte
	frames := 0
	for len(b) > 0 {
		n := int(b[1])<<8 | int(b[2])
		if b[0] != frData || n > maxData {
			t.Fatalf("frame type %d len %d", b[0], n)
		}
		got = append(got, b[frameHead:frameHead+n]...)
		b = b[frameHead+n:]
		frames++
	}
	if frames != 3 || !bytes.Equal(got, p) {
		t.Fatalf("%d frames, %d bytes", frames, len(got))
	}
	caps := encodeServerCaps(capGhostRaw|capALPNH2, 180)
	fl, idle, ok := decodeServerCaps(caps)
	if !ok || fl != (capGhostRaw|capALPNH2) || idle != 180 {
		t.Fatalf("ServerCaps = %x %d %v", fl, idle, ok)
	}
}

func TestUoTPacketCodec(t *testing.T) {
	a, _ := appendUoTPacket(nil, "9.9.9.9", 53, []byte("hello"))
	b, _ := appendUoTPacket(nil, "dns.example", 5353, bytes.Repeat([]byte("x"), 1000))
	flat := append(append([]byte(nil), a...), b...)
	for i := 0; i < len(a); i++ {
		if _, _, _, _, err := parseUoTPacket(flat[:i], true); err != errShort {
			t.Fatalf("prefix %d: %v", i, err)
		}
	}
	host, port, payload, n, err := parseUoTPacket(flat, true)
	if err != nil || host != "9.9.9.9" || port != 53 || string(payload) != "hello" || n != len(a) {
		t.Fatalf("first packet: %v %v %q %d %v", host, port, payload, n, err)
	}
	host, port, payload, n, err = parseUoTPacket(flat[n:], true)
	if err != nil || host != "dns.example" || port != 5353 || len(payload) != 1000 || n != len(b) {
		t.Fatalf("second packet: %v %v %d %d %v", host, port, len(payload), n, err)
	}
	_, _, payload, n, err = parseUoTPacket([]byte{0, 2, 'o', 'k', 0xff}, false)
	if err != nil || string(payload) != "ok" || n != 4 {
		t.Fatalf("connected packet: %q %d %v", payload, n, err)
	}
	if _, err := appendUoTPacket(nil, "9.9.9.9", 53, make([]byte, 70000)); err == nil {
		t.Fatal("oversized payload accepted")
	}
}

func TestChannelBoundAuth(t *testing.T) {
	const psk = "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LTEyMzQ="
	cred, err := deriveUserCred("alice", "  "+psk+"\n")
	if err != nil {
		t.Fatal(err)
	}
	cred2, err := deriveUserCred("alice", psk)
	if err != nil || cred.uid != cred2.uid || cred.userKey != cred2.userKey {
		t.Fatal("trimmed psk did not derive identically")
	}
	if _, err := deriveUserCred("bad", "short"); err == nil {
		t.Fatal("short psk accepted")
	}
	users := map[[authUIDLen]byte]userCred{cred.uid: cred}
	var ekm1, ekm2 [32]byte
	ekm1[0] = 0xaa
	ekm2[0] = 0xbb

	h1, err := buildClientHello(cred, ekm1, capGhostRaw|capALPNH2)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := buildClientHello(cred, ekm1, capGhostRaw|capALPNH2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(h1[:authHead], h2[:authHead]) {
		t.Fatal("two client hellos shared identical prefix bytes")
	}
	var hdr [authHead]byte
	copy(hdr[:], h1[:authHead])
	u, fl, padLen, ok := verifyClientHello(users, ekm1, hdr)
	if !ok || u != "alice" || fl != (capGhostRaw|capALPNH2) || len(h1) != authHead+padLen {
		t.Fatalf("verify failed: ok=%v u=%q fl=%x pad=%d len=%d", ok, u, fl, padLen, len(h1))
	}
	// Channel binding: presenting the exact same header on a different TLS session (different EKM) fails!
	if _, _, _, ok := verifyClientHello(users, ekm2, hdr); ok {
		t.Fatal("replayed header accepted under a different TLS session EKM")
	}
}

func pipeLane(t *testing.T) (*lane, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return newLane(a, false, RawBoth), b
}

func collect(t *testing.T, l *lane, peer net.Conn, write func() error) [][]byte {
	t.Helper()
	var writes [][]byte
	done := make(chan error, 1)
	go func() {
		err := write()
		_ = l.write([]byte{0xff})
		done <- err
	}()
	for {
		b := make([]byte, 70000)
		n, err := peer.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		if n == 1 && b[0] == 0xff {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			return writes
		}
		writes = append(writes, b[:n])
	}
}

func stripPad(writes [][]byte) []byte {
	all := bytes.Join(writes, nil)
	var out []byte
	for len(all) > 0 {
		n := int(all[1])<<8 | int(all[2])
		if all[0] != frPad {
			out = append(out, all[:frameHead+n]...)
		}
		all = all[frameHead+n:]
	}
	return out
}

func TestPerStreamHandshakeMorphing(t *testing.T) {
	l, peer := pipeLane(t)
	rng := newMorphRng()
	m := newStreamMorph(&rng)
	open := appendFrame(appendFrame(nil, frOpen, []byte{1, 127, 0, 0, 1, 1, 187}), frData, bytes.Repeat([]byte{7}, 20))
	w := collect(t, l, peer, func() error { return l.writeStreamPacket(&m, open, false) })
	if len(w) != 1 || len(w[0]) < 100 {
		t.Fatalf("small morphed packet: %d writes, first %d bytes", len(w), len(w[0]))
	}
	if !bytes.Equal(stripPad(w), open) {
		t.Fatal("morphed packet altered non-PAD frames")
	}

	// Medium handshake packet (e.g. ClientHello ~1500B): genuinely adds padding and recovers exact payload.
	bigCH := appendFrame(nil, frData, bytes.Repeat([]byte{9}, 1500))
	w = collect(t, l, peer, func() error { return l.writeStreamPacket(&m, bigCH, false) })
	totalWire := 0
	for _, x := range w {
		totalWire += len(x)
	}
	if totalWire <= len(bigCH) {
		t.Fatalf("large handshake flight received 0 padding bytes (%d <= %d)", totalWire, len(bigCH))
	}
	if !bytes.Equal(stripPad(w), bigCH) {
		t.Fatal("large morphed packet altered frames")
	}
}

func TestEndIsNotShaped(t *testing.T) {
	for _, withData := range []bool{true, false} {
		l, peer := pipeLane(t)
		rng := newMorphRng()
		s := &stream{
			c:       &Client{},
			open:    appendFrame(nil, frOpen, []byte{1, 127, 0, 0, 1, 0, 80}),
			upMorph: newStreamMorph(&rng),
		}
		s.lane.Store(l)
		s.upScan = recScan{st: &s.state, dead: true}
		s.timer = time.NewTimer(time.Hour)
		w := collect(t, l, peer, func() error {
			if withData {
				if _, err := s.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
					return err
				}
			}
			return s.CloseWrite()
		})
		last := w[len(w)-1]
		if !bytes.HasSuffix(last, []byte{frEnd, 0, 0}) {
			t.Fatalf("END is not the last byte: %x", last)
		}
		if withData {
			if len(w) != 2 || !bytes.Equal(stripPad(w[1:]), []byte{frEnd, 0, 0}) {
				t.Fatalf("with data: %d writes, last %x", len(w), last)
			}
		} else if len(w) != 1 || !bytes.Equal(stripPad(w), append(append([]byte(nil), s.open...), frEnd, 0, 0)) {
			t.Fatalf("without data: %d writes, last %x", len(w), last)
		}
	}
}

func scanTestRecord(typ byte, body []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(body) >> 8), byte(len(body))}, body...)
}

func scanTestClientHello() []byte {
	b := []byte{1, 0, 0, 0, 3, 3}
	b = append(b, make([]byte, 32)...)          // random
	b = append(b, 0)                            // session id len
	b = append(b, 0, 2, 0x13, 0x01)             // cipher suites
	b = append(b, 1, 0)                         // compression methods
	b = append(b, 0, 7, 0, 0x2b, 0, 3, 2, 3, 4) // supported_versions
	b[3] = byte(len(b) - 4)
	return b
}

func scanTestServerHello(tls13, hrr bool) []byte {
	b := []byte{2, 0, 0, 0, 3, 3}
	if hrr {
		b = append(b, hrrRandom[:]...)
	} else {
		b = append(b, make([]byte, 32)...)
	}
	b = append(b, 0, 0x13, 0x01, 0)
	ext := []byte{0, 0x33, 0, 2, 0, 0x1d}
	if tls13 {
		ext = append(ext, 0, 0x2b, 0, 2, 3, 4)
	}
	b = append(append(b, byte(len(ext)>>8), byte(len(ext))), ext...)
	b[3] = byte(len(b) - 4)
	return b
}

func TestRecScanBidirectionalVerification(t *testing.T) {
	down13 := bytes.Join([][]byte{scanTestRecord(0x16, scanTestServerHello(true, false)), scanTestRecord(0x14, []byte{1}), scanTestRecord(0x17, make([]byte, 100))}, nil)

	// Without a valid ClientHello on uplink, a server sending fake ServerHello MUST NOT trigger Ghost RAW!
	stNoCH := &streamState{}
	sNoCH := &recScan{st: stNoCH}
	if sNoCH.feed(down13) {
		t.Fatal("switched to raw without uplink ClientHello verification")
	}

	// HelloRetryRequest MUST NOT prematurely set serverHello13.
	stHRR := &streamState{}
	stHRR.clientHello.Store(true)
	sHRR := &recScan{st: stHRR}
	if sHRR.feed(bytes.Join([][]byte{scanTestRecord(0x16, scanTestServerHello(true, true)), scanTestRecord(0x17, make([]byte, 32))}, nil)) {
		t.Fatal("switched to raw on HelloRetryRequest")
	}

	// With valid uplink ClientHello + genuine TLS 1.3 ServerHello, switches at first 0x17 record header.
	for _, chunk := range []int{1, 3, 7, 64, len(down13)} {
		st := &streamState{}
		upSniff := &recScan{st: st, checkCH: true}
		upSniff.feedUplinkSniff(scanTestRecord(0x16, scanTestClientHello()))
		if !st.clientHello.Load() {
			t.Fatal("valid ClientHello rejected")
		}
		s := &recScan{st: st}
		sw, at := false, 0
		for i := 0; i < len(down13) && !sw; i += chunk {
			end := minInt(i+chunk, len(down13))
			sw, at = s.feed(down13[i:end]), end
		}
		if want := len(down13) - 100; !sw || at < want || at >= want+chunk {
			t.Fatalf("chunk %d: switch=%v at %d, want within [%d,%d)", chunk, sw, at, want, want+chunk)
		}
		if !st.isTLS13() {
			t.Fatalf("chunk %d: TLS 1.3 not recognised", chunk)
		}
	}

	s12 := &recScan{st: &streamState{}}
	s12.st.clientHello.Store(true)
	if s12.feed(bytes.Join([][]byte{scanTestRecord(0x16, scanTestServerHello(false, false)), scanTestRecord(0x14, []byte{1}), scanTestRecord(0x17, make([]byte, 100))}, nil)) {
		t.Fatal("switched on TLS 1.2")
	}
}

func TestLaneTTL(t *testing.T) {
	c := &Client{cfg: ClientConfig{LaneIdle: defaultLaneIdle, MaxIdle: maxIdleLanes}}
	l, _ := pipeLane(t)
	l.maxLife = time.Hour
	if c.ttl(l, 0) != warmLaneIdle || c.ttl(l, warmLanes-1) != warmLaneIdle || c.ttl(l, warmLanes) != defaultLaneIdle {
		t.Fatalf("ttl by rank: %v %v %v", c.ttl(l, 0), c.ttl(l, warmLanes-1), c.ttl(l, warmLanes))
	}
	l.peerIdle.Store(60)
	if c.ttl(l, 0) != 55*time.Second || c.ttl(l, warmLanes) != defaultLaneIdle {
		t.Fatalf("server idle 60s: %v %v", c.ttl(l, 0), c.ttl(l, warmLanes))
	}
	l.peerIdle.Store(20)
	if c.ttl(l, 0) != 15*time.Second || c.ttl(l, warmLanes) != 15*time.Second {
		t.Fatalf("server idle 20s: %v %v", c.ttl(l, 0), c.ttl(l, warmLanes))
	}
}

func TestPoolOrder(t *testing.T) {
	c := &Client{cfg: ClientConfig{LaneIdle: defaultLaneIdle, MinIdle: defaultMinIdle, MaxIdle: maxIdleLanes}}
	var lanes []*lane
	for i := 0; i < maxIdleLanes+1; i++ {
		l, _ := pipeLane(t)
		l.maxLife = time.Hour
		lanes = append(lanes, l)
		c.put(l, true)
	}
	if len(c.idle) != maxIdleLanes || !lanes[0].closed.Load() || lanes[1].closed.Load() {
		t.Fatalf("pool of %d, oldest closed=%v", len(c.idle), lanes[0].closed.Load())
	}
	if l, _ := c.takeIdle(time.Now()); l != lanes[maxIdleLanes] {
		t.Fatal("not last in, first out")
	}
	for i := range c.idle {
		c.idle[i].since = time.Now().Add(-40 * time.Second)
	}
	c.sweep()
	if len(c.idle) != warmLanes || c.idle[len(c.idle)-1].l != lanes[maxIdleLanes-1] {
		t.Fatalf("after the sweep: %d lanes", len(c.idle))
	}
	for i := range c.idle {
		c.idle[i].since = time.Now().Add(-130 * time.Second)
	}
	if l, _ := c.takeIdle(time.Now()); l != nil {
		t.Fatal("an expired lane was handed out")
	}
	c.Close()
	l, _ := pipeLane(t)
	c.put(l, true)
	if !l.closed.Load() {
		t.Fatal("a closed client pooled a lane")
	}
}

func TestSelfTest(t *testing.T) {
	if err := SelfTest(nil); err != nil {
		t.Fatal(err)
	}
}

func TestTLSBuffersFallback(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, ok := inspectTLS(a); ok {
		t.Fatal("a pipe is not a TLS connection")
	}
	if l := newLane(a, false, RawBoth); l.canSendRaw || l.canAcceptRaw || l.capFlags()&capGhostRaw != 0 {
		t.Fatal("lane over a pipe claims Ghost RAW")
	}
	if _, ok := inspectTLS(&fakeTLS{Conn: a}); ok {
		t.Fatal("a look-alike struct was accepted")
	}
}

type fakeTLS struct {
	net.Conn
	input    []byte
	rawInput int
}

func (f *fakeTLS) NetConn() net.Conn { return f.Conn }

func TestLaneReadResumable(t *testing.T) {
	l, peer := pipeLane(t)
	var wire []byte
	wire = appendFrame(wire, frPad, make([]byte, 10))
	wire = appendFrame(wire, frServerCaps, encodeServerCaps(0, 77))
	wire = appendFrame(wire, frData, []byte("hello, lane"))
	wire = appendFrame(wire, frEnd, nil)
	go func() {
		for i := range wire {
			time.Sleep(3 * time.Millisecond)
			if _, err := peer.Write(wire[i : i+1]); err != nil {
				return
			}
		}
	}()
	timeouts := 0
	retry := func(f func() error) {
		for {
			_ = l.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
			err := f()
			if err == nil {
				return
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			timeouts++
		}
	}
	var typ byte
	var payload []byte
	next := func() error {
		var err error
		typ, payload, err = l.next()
		return err
	}
	retry(next)
	if typ != frServerCaps || l.control(typ, payload) != nil || l.peerIdle.Load() != 77 {
		t.Fatalf("first frame: type %d %x", typ, payload)
	}
	retry(next)
	if typ != frData || !l.pending() {
		t.Fatalf("second frame: type %d", typ)
	}
	var got []byte
	for l.pending() {
		retry(func() error {
			b := make([]byte, 4)
			n, err := l.readPayload(b)
			got = append(got, b[:n]...)
			return err
		})
	}
	retry(next)
	if typ != frEnd || string(got) != "hello, lane" || timeouts < 10 {
		t.Fatalf("type %d, data %q, %d timeouts", typ, got, timeouts)
	}
}

func TestRecScanFollow(t *testing.T) {
	rec := func(n int) []byte {
		return append([]byte{0x17, 3, 3, byte(n >> 8), byte(n)}, make([]byte, n)...)
	}
	var stream []byte
	var ends []int
	for _, n := range []int{17, 18, 19, 24, 300, 16401, 64, 16640, 32, 999} {
		stream = append(stream, rec(n)...)
		ends = append(ends, len(stream))
	}
	for _, chunk := range []int{1, 2, 5, 6, 17, 4096, len(stream)} {
		st := &streamState{}
		st.clientHello.Store(true)
		st.serverHello13.Store(true)
		s := &recScan{st: st, follow: true}
		var got []int
		for i := 0; i < len(stream); i += chunk {
			end := minInt(i+chunk, len(stream))
			first, last := s.walk(stream[i:end])
			if (first < 0) != (last < 0) || first > last {
				t.Fatalf("chunk %d at %d: first %d last %d", chunk, i, first, last)
			}
			var want []int
			for _, e := range ends {
				if e > i && e <= end {
					want = append(want, e-i)
				}
			}
			switch {
			case len(want) == 0 && first >= 0:
				t.Fatalf("chunk %d at %d: boundary %d reported, none expected", chunk, i, first)
			case len(want) > 0 && (first != want[0] || last != want[len(want)-1]):
				t.Fatalf("chunk %d at %d: got [%d,%d], want [%d,%d]", chunk, i, first, last, want[0], want[len(want)-1])
			}
			if last >= 0 {
				got = append(got, i+last)
			}
			if at := s.atBoundary(); at != (len(want) > 0 && want[len(want)-1] == end-i) && !(i == 0 && end == 0) {
				t.Fatalf("chunk %d at %d: atBoundary %v", chunk, i, at)
			}
		}
		if !s.ready || s.lost || !s.atBoundary() {
			t.Fatalf("chunk %d: ready %v lost %v boundary %v", chunk, s.ready, s.lost, s.atBoundary())
		}
		if len(got) == 0 || got[len(got)-1] != len(stream) {
			t.Fatalf("chunk %d: the stream does not end on a boundary: %v", chunk, got)
		}
	}

	st := &streamState{}
	st.clientHello.Store(true)
	st.serverHello13.Store(true)
	s := &recScan{st: st, follow: true}
	s.walk([]byte{0x17, 3})
	if s.remaining() != 3 {
		t.Fatalf("remaining in a header: %d", s.remaining())
	}
	s.walk([]byte{3, 0, 17, 1, 2})
	if s.remaining() != 15 || s.atBoundary() {
		t.Fatalf("remaining in a body: %d", s.remaining())
	}
	probe := s.clone()
	probe.walk(make([]byte, 15))
	if !probe.atBoundary() || s.remaining() != 15 {
		t.Fatal("clone is not independent")
	}

	s.walk(make([]byte, 15))
	s.walk([]byte("GET / HTTP/1.1\r\n"))
	if !s.lost || s.dead {
		t.Fatalf("lost %v dead %v", s.lost, s.dead)
	}
}
