package gun

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/httputils"
	"github.com/metacubex/mihomo/component/netreset"
)

func TestDeadlineInterruptsPendingHeaders(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := &Conn{writer: io.Discard, cancel: cancel, initFn: func(*httputils.NetAddr) (io.ReadCloser, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	done := make(chan error, 1)
	go func() { done <- g.Init() }()
	if err := g.SetDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := g.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	_ = g.closeIfCurrent(1)
	if ctx.Err() != nil {
		t.Fatal("superseded deadline closed stream")
	}
	if err := g.SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending HTTP/2 headers still blocked")
	}
}

func TestHandoverRetiresTransportAfterLastStream(t *testing.T) {
	maker := func() *Transport {
		return NewTransport(func(ctx context.Context, network, addr string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, nil, &Config{Host: "localhost"})
	}
	c := NewClient(maker, 1, 0, 0)
	defer c.Close()
	first, err := c.Dial()
	if err != nil {
		t.Fatal(err)
	}
	old := c.transports[0]
	netreset.Run()
	if old.ctx.Err() != nil {
		t.Fatal("active connection closed at handoff")
	}
	next, err := c.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if c.transports[0] == old {
		t.Fatal("reused previous transport")
	}
	first.Close()
	if old.ctx.Err() == nil {
		t.Fatal("retired transport not reclaimed")
	}
}
