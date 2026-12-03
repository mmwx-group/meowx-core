//go:build with_gvisor && !no_tailscale

package outbound

import (
	"net/netip"

	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/tailscale/types/nettype"
)

// registerInbound MeowX：把入站转接（tailscale_inbound.go）挂到 tsnet 的兜底处理上——发给这台设备、没有监听器接的
// TCP / UDP 流都会来问。只登记回调，不启动 tsnet（出站照旧懒启动，客户端在配置生效后会叫醒它）。
// 返回的函数撤销登记；在转的连接随出站的 ctx 取消而断。
func (t *Tailscale) registerInbound() func() {
	in := newTailscaleInbound(t.ctx, t.Name(), t.server.TailscaleIPs)
	unregisterTCP := t.server.RegisterFallbackTCPHandler(in.tcpFlow)
	unregisterUDP := t.server.RegisterFallbackUDPHandler(func(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
		handler, intercept := in.udpFlow(src, dst)
		if handler == nil {
			return nil, intercept
		}
		return func(c nettype.ConnPacketConn) { handler(c) }, true
	})
	log.Infoln("[Tailscale](%s) 入站转接已开：别的设备可以用这台设备的喵窝地址连到它对外开放的服务", t.Name())
	return func() {
		unregisterTCP()
		unregisterUDP()
	}
}
