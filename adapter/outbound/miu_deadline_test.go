package outbound

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/miu"
)

type miuDeadlineProbe struct {
	net.Conn
	armed atomic.Bool
}

func (p *miuDeadlineProbe) SetReadDeadline(t time.Time) error {
	p.armed.Store(!t.IsZero())
	return p.Conn.SetReadDeadline(t)
}

func TestMiuNativeReadDeadlineOnlyForDirectLanes(t *testing.T) {
	for _, chained := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "chained"}[chained], func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			go io.Copy(io.Discard, b)
			probe := &miuDeadlineProbe{Conn: a}
			cli, err := miu.NewClient(miu.ClientConfig{PSK: "local-miu-deadline-test", DisableReuse: true, Dial: func(context.Context) (net.Conn, error) { return probe, nil }})
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()
			m := &Miu{Base: NewBase(BaseOption{Name: "test", Type: C.Miu}), option: &MiuOption{}, client: cli}
			if chained {
				m.option.DialerProxy = "upstream"
			}
			c, err := m.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: "example.invalid", DstPort: 443})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if got := probe.armed.Load(); got == chained {
				t.Fatalf("native read deadline armed=%v, chained=%v", got, chained)
			}
			if err := c.SetReadDeadline(time.Time{}); err != nil || probe.armed.Load() {
				t.Fatalf("clearing deadline: %v", err)
			}
		})
	}
}
