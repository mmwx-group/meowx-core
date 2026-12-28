package outboundgroup

import (
	"context"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
)

// An exit dials its upstream with fresh INNER metadata, as proxyDialer does.
type testRelayExit struct {
	C.ProxyAdapter
	inner *C.Metadata
}

func (p *testRelayExit) ProxyInfo() C.ProxyInfo {
	return C.ProxyInfo{DialerProxy: "relay"}
}

func (p *testRelayExit) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	return p.ProxyAdapter.DialContext(ctx, p.inner)
}

func (p *testRelayExit) ListenPacketContext(ctx context.Context, _ *C.Metadata) (C.PacketConn, error) {
	return p.ProxyAdapter.ListenPacketContext(ctx, p.inner)
}

func TestLoadBalanceRelayUser(t *testing.T) {
	for _, tc := range []struct{ name, key, outer, inner, want string }{
		{"authenticated", "in-user", "alice", "", "alice"},
		{"anonymous", "in-user", "", "", ""},
		{"own-identity", "in-user", "alice", "bob", "bob"},
		{"default-key", "", "alice", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lb, err := NewLoadBalance(GroupCommonOption{Name: "relay"}, LoadBalanceOption{HashKey: tc.key}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			leaf := adapter.NewProxy(outbound.NewReject())
			inner := &C.Metadata{Type: C.INNER, InUser: tc.inner, Host: "relay.example", DstPort: 443}
			outer := &C.Metadata{InUser: tc.outer}
			exit := adapter.NewProxy(&testRelayExit{ProxyAdapter: lb, inner: inner})
			var calls int
			lb.strategyFn = func(_ []C.Proxy, m *C.Metadata, _ bool) C.Proxy {
				calls++
				if m.InUser != tc.want || inner.InUser != tc.inner {
					t.Errorf("wrong selection or modified inner metadata on call %d", calls)
				}
				return leaf
			}
			c, err := exit.DialContext(context.Background(), outer)
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
			inner.NetWork, outer.NetWork = C.UDP, C.UDP
			pc, err := exit.ListenPacketContext(context.Background(), outer)
			if err != nil {
				t.Fatal(err)
			}
			pc.Close()
			if calls != 2 || inner.InUser != tc.inner || outer.InUser != tc.outer {
				t.Fatal("expected two selections without changing connection identities")
			}
		})
	}
}
