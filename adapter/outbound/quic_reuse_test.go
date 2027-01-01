package outbound

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/netreset"
	C "github.com/metacubex/mihomo/constant"
)

func TestQUICUnanswered(t *testing.T) {
	var p quicProbe
	start := time.Now()
	for _, tc := range []struct {
		at        time.Duration
		sent, ack uint64
		dead      bool
	}{
		{0, 10, 1, false}, {time.Minute, 10, 1, false}, // idle
		{time.Minute + time.Second, 12, 1, false}, {time.Minute + 5*time.Second, 15, 1, true},
		{time.Minute + 6*time.Second, 16, 2, false}, // progress
		{time.Minute + 10*time.Second, 22, 2, false}, {time.Minute + 11*time.Second, 23, 2, true},
	} {
		if p.stalled(start.Add(tc.at), tc.sent, tc.ack) != tc.dead {
			t.Fatalf("unexpected state at %+v", tc)
		}
	}
}
func TestQUICLeaseRetire(t *testing.T) {
	var closes atomic.Int32
	l := &quicLease{close: func() error { closes.Add(1); return nil }}
	if !l.acquire() || !l.acquire() {
		t.Fatal("could not open streams")
	}
	a, b := net.Pipe()
	defer b.Close()
	c := &leasedStream{Conn: a, lease: l}
	if err := l.retire(); err != nil || l.acquire() {
		t.Fatal("retired session reused")
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = c.Close(); _ = l.retire() }()
	}
	wg.Wait()
	if closes.Load() != 0 {
		t.Fatal("closed another active stream")
	}
	l.release()
	if closes.Load() != 1 {
		t.Fatalf("last stream closed session %d times", closes.Load())
	}
}

func TestXwanHandoffKeepsStreamsAndPacketConn(t *testing.T) {
	port, pin := startXwan(t, "", "")
	x, err := NewXwan(XwanOption{Name: "handoff", Server: "127.0.0.1", Port: port, Password: "secret", Fingerprint: pin})
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target := netip.MustParseAddr("203.0.113.1")
	meta := &C.Metadata{NetWork: C.TCP, DstIP: target, DstPort: 80}
	c, err := x.DialContext(ctx, meta)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p, err := x.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: target, DstPort: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	old := x.session
	netreset.Run()
	next, err := x.DialContext(ctx, meta)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if x.session == old {
		t.Fatal("reused old session")
	}
	for _, stream := range []net.Conn{c, next} {
		stream.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = stream.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 4)
		if _, err = io.ReadFull(stream, got); err != nil || string(got) != "ping" {
			t.Fatalf("stream %q: %v", got, err)
		}
	}
	c.Close()
	if old.Context().Err() != nil {
		t.Fatal("UDP association interrupted")
	}
	p.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err = p.WriteTo([]byte("data"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(target, 80))); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if n, _, err := p.ReadFrom(b); err != nil || string(b[:n]) != "data" {
		t.Fatalf("UDP %q: %v", b, err)
	}
	p.Close()
	select {
	case <-old.Context().Done():
	case <-ctx.Done():
		t.Fatal("retired session leaked")
	}
}
func TestHysteria2ResetWhileAcquired(t *testing.T) {
	h, err := NewHysteria2(Hysteria2Option{Name: "handoff", Server: "127.0.0.1", Port: 443, Password: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	old, err := h.acquire()
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int32
	old.lease.close = func() error { closed.Add(1); return nil }
	netreset.Run()
	newer, err := h.acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer newer.lease.release()
	if old == newer || closed.Load() != 0 {
		t.Fatal("bad session transition")
	}
	old.lease.release()
	if closed.Load() != 1 {
		t.Fatal("unclaimed connection")
	}
}
