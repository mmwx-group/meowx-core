package miu

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"time"
)

// SelfTest checks that Ghost RAW (Trial-AEAD outer record detection + zero-header raw inner TLS 1.3
// record streaming) works with the TLS implementation linked into the program.
//
// It exercises:
//  1. Outer DATA frames;
//  2. Entering Ghost RAW and streaming both small (< 320B, testing Trial-AEAD negative path) and full
//     16 KiB inner TLS 1.3 0x17 records (~70 KiB total, testing zero-decrypt bulk path);
//  3. Exiting Ghost RAW mid-stream via frGhostExit back to outer DATA frames, then re-entering Ghost RAW;
//  4. Ending the stream in Ghost RAW via outer frEnd (testing Trial-AEAD positive path).
func SelfTest(client func(conn net.Conn, cfg *tls.Config) net.Conn) error {
	if client == nil {
		client = func(conn net.Conn, cfg *tls.Config) net.Conn { return tls.Client(conn, cfg) }
	}
	return SelfTestPair(func(pipe func() (net.Conn, net.Conn)) (net.Conn, net.Conn, error) {
		cert, err := SelfSignedCert("miu.test")
		if err != nil {
			return nil, nil, err
		}
		a, b := pipe()
		cc := client(a, &tls.Config{ServerName: "miu.test", InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
		sc := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
		hs := make(chan error, 1)
		go func() { hs <- sc.Handshake() }()
		h, ok := cc.(interface{ Handshake() error })
		if !ok {
			return nil, nil, errors.New("the client connection has no Handshake method")
		}
		if err := h.Handshake(); err != nil {
			return nil, nil, err
		}
		return cc, sc, <-hs
	})
}

// SelfTestPair is SelfTest for any pair of outer connections.
func SelfTestPair(handshake func(pipe func() (net.Conn, net.Conn)) (client, server net.Conn, err error)) error {
	var mu sync.Mutex
	var pipes []*memPipe
	closeAll := func() {
		mu.Lock()
		defer mu.Unlock()
		for _, p := range pipes {
			p.Close()
		}
	}
	defer closeAll()
	watchdog := time.AfterFunc(5*time.Second, closeAll)
	defer watchdog.Stop()

	cc, sc, err := handshake(func() (net.Conn, net.Conn) {
		a, b := newMemPipe()
		mu.Lock()
		pipes = append(pipes, a, b)
		mu.Unlock()
		return a, b
	})
	if err != nil {
		return fmt.Errorf("miu: self-test: handshake: %w", err)
	}
	if _, ok1 := exportChannelBinding(cc); !ok1 {
		return fmt.Errorf("miu: ExportKeyingMaterial unavailable on client %T", cc)
	}
	if _, ok2 := exportChannelBinding(sc); !ok2 {
		return fmt.Errorf("miu: ExportKeyingMaterial unavailable on server %T", sc)
	}
	cl, sl := newLane(cc, false, RawBoth), newLane(sc, true, RawBoth)
	if !cl.canSendRaw || !cl.canAcceptRaw || !sl.canSendRaw || !sl.canAcceptRaw {
		return fmt.Errorf("miu: TLS 1.3 Ghost RAW buffers/AEAD not reachable (client %T: %v, server %T: %v)", cc, cl.canAcceptRaw, sc, sl.canAcceptRaw)
	}
	if err := selfTestDirection(sl, cl); err != nil {
		return fmt.Errorf("miu: ghost raw, server to client: %w", err)
	}
	if err := selfTestDirection(cl, sl); err != nil {
		return fmt.Errorf("miu: ghost raw, client to server: %w", err)
	}
	return nil
}

// makeFakeInnerTLS13Records wraps random payload into valid 0x17 0x03 0x03 <len> inner TLS 1.3 records.
func makeFakeInnerTLS13Records(sizes ...int) []byte {
	var out []byte
	for _, sz := range sizes {
		hdr := [5]byte{0x17, 0x03, 0x03, byte(sz >> 8), byte(sz)}
		body := make([]byte, sz)
		_, _ = rand.Read(body)
		// Deliberately include 0x15 as first body byte to ensure no alert-peek confusion.
		if len(body) > 0 {
			body[0] = 0x15
		}
		out = append(append(out, hdr[:]...), body...)
	}
	return out
}

func selfTestDirection(from, to *lane) error {
	// Include small inner records (24B, 64B, 200B <= maxGhostOuterRecord=320) and full 16401B records.
	smallAndBig := makeFakeInnerTLS13Records(19, 64, 16401, 16401, 200, 16401, 4096)
	smallTail := makeFakeInnerTLS13Records(32, 8192)
	parts := []struct {
		raw  bool
		data []byte
	}{
		{false, []byte("head")},
		{true, smallAndBig},
		{false, []byte("middle-after-ghost-exit")},
		{true, smallTail},
	}

	var want []byte
	for _, p := range parts {
		var err error
		if p.raw {
			err = from.writeRawRecords(p.data, nil)
		} else {
			err = from.writeUnshaped(appendData(nil, p.data))
		}
		if err != nil {
			return err
		}
		want = append(want, p.data...)
	}
	if err := from.writeFrame(frEnd, nil); err != nil {
		return err
	}

	var got []byte
	buf := make([]byte, 4096)
	for {
		for to.pending() {
			n, err := to.readPayload(buf)
			if err != nil {
				return err
			}
			got = append(got, buf[:n]...)
		}
		typ, _, err := to.next()
		if err != nil {
			return err
		}
		if typ == frEnd {
			break
		}
		if typ != frData && typ != frGhostData {
			return fmt.Errorf("unexpected frame type %d", typ)
		}
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("data mismatch (got %d bytes, want %d bytes)", len(got), len(want))
	}
	_ = binary.BigEndian
	return nil
}

// SelfSignedCert makes a throw-away certificate for name. It exists for self-tests and tests.
func SelfSignedCert(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

type memPipe struct {
	rd, wr *memBuf
}

type memBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	data   []byte
	closed bool
}

func newMemPipe() (*memPipe, *memPipe) {
	x, y := &memBuf{}, &memBuf{}
	x.cond, y.cond = sync.NewCond(&x.mu), sync.NewCond(&y.mu)
	return &memPipe{rd: x, wr: y}, &memPipe{rd: y, wr: x}
}

func (p *memPipe) Read(b []byte) (int, error) {
	m := p.rd
	m.mu.Lock()
	defer m.mu.Unlock()
	for len(m.data) == 0 {
		if m.closed {
			return 0, io.EOF
		}
		m.cond.Wait()
	}
	n := copy(b, m.data)
	m.data = m.data[n:]
	return n, nil
}

func (p *memPipe) Write(b []byte) (int, error) {
	m := p.wr
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, io.ErrClosedPipe
	}
	m.data = append(m.data, b...)
	m.cond.Broadcast()
	return len(b), nil
}

func (p *memPipe) CloseWrite() error {
	m := p.wr
	m.mu.Lock()
	m.closed = true
	m.cond.Broadcast()
	m.mu.Unlock()
	return nil
}

func (p *memPipe) Close() error {
	for _, m := range []*memBuf{p.rd, p.wr} {
		m.mu.Lock()
		m.closed = true
		m.cond.Broadcast()
		m.mu.Unlock()
	}
	return nil
}

type memAddr struct{}

func (memAddr) Network() string { return "mem" }
func (memAddr) String() string  { return "mem" }

func (p *memPipe) LocalAddr() net.Addr              { return memAddr{} }
func (p *memPipe) RemoteAddr() net.Addr             { return memAddr{} }
func (p *memPipe) SetDeadline(time.Time) error      { return nil }
func (p *memPipe) SetReadDeadline(time.Time) error  { return nil }
func (p *memPipe) SetWriteDeadline(time.Time) error { return nil }
