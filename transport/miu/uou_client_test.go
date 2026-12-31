package miu

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestUoUCloseDuringProbe(t *testing.T) {
	started := make(chan struct{})
	c, err := NewClient(ClientConfig{
		PSK:     "local-loopback-test-only",
		Dial:    func(ctx context.Context) (net.Conn, error) { close(started); <-ctx.Done(); return nil, ctx.Err() },
		DialUDP: (&net.Dialer{}).DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pc, err := c.ListenPacket()
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 2)
	go func() { _, _, err := pc.ReadFrom(make([]byte, 1)); result <- err }()
	go func() {
		_, err := pc.WriteTo([]byte{1}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no probe")
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case err := <-result:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("stuck after Close")
		}
	}
}

func TestUoUHybridConfirm(t *testing.T) {
	now := time.Now()
	p := &hybridPath{count: 11}
	p.sent[10%8] = now.Add(-20 * time.Millisecond)
	p.confirm(10, now)
	if p.valid != 400*time.Millisecond || !p.ack.Equal(now) {
		t.Fatal("short RTT")
	}
	p.ack = time.Time{}
	p.confirm(2, now)
	p.confirm(11, now)
	p.confirm(10, now.Add(time.Second))
	if !p.ack.IsZero() {
		t.Fatal("stale ACK accepted")
	}
	p.sent[9%8] = now.Add(-310 * time.Millisecond)
	p.confirm(9, now)
	if p.valid != 800*time.Millisecond || !p.ack.Equal(now) {
		t.Fatal("long RTT")
	}
}

func TestUoUHybridCloseBlockedWrite(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	var offer [uouOfferSize]byte
	copy(offer[:], "UoU2")
	tx, _, err := uouKeys(offer[:], false)
	if err != nil {
		t.Fatal(err)
	}
	p := &hybridPath{sock: left, tx: tx}
	done := make(chan error, 1)
	go func() { done <- p.send(left, tx, nil) }()
	// A partial read leaves the sender blocked until the socket closes.
	var b [1]byte
	if _, err := right.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	go func() { p.mu.Lock(); defer p.mu.Unlock(); _ = p.sock.Close() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected a write error")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked close")
	}
}
