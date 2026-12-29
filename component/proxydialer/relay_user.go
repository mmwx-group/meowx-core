package proxydialer

import (
	"context"

	C "github.com/metacubex/mihomo/constant"
)

type relayUserKey struct{}

// WithRelayUser carries the inbound identity across an exit's dialer-proxy
// call. A nested hop with fresh INNER metadata keeps the original context.
func WithRelayUser(ctx context.Context, exit C.ProxyAdapter, m *C.Metadata) context.Context {
	if m == nil || m.InUser == "" || exit.ProxyInfo().DialerProxy == "" {
		return ctx
	}
	return context.WithValue(ctx, relayUserKey{}, m.InUser)
}

// ForUserSelection supplies a private view for the in-user hash only. Never
// put the outer user on the connection passed to a proxy or traffic tracker.
func ForUserSelection(ctx context.Context, m *C.Metadata) *C.Metadata {
	if m == nil || m.Type != C.INNER || m.InUser != "" {
		return m
	}
	user, _ := ctx.Value(relayUserKey{}).(string)
	if user == "" {
		return m
	}
	view := m.Clone()
	view.InUser = user
	return view
}
