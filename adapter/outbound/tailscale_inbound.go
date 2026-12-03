package outbound

// MeowX：tailscale 出站的入站转接（配置里 `accept-inbound: true`，只有喵窝节点会写）。
//
// tsnet 是用户态的，没有系统网卡：别的设备连这台设备的喵窝地址，连接到了 tsnet 的协议栈却没有人接。
// 开着时内核代为转到「本机物理网卡的地址」的同一端口——效果同局域网里另一台设备来连：对外监听的服务
//（远程桌面、SSH、文件共享、网页）连得到，只绑 127.0.0.1 的（数据库、开发服务器、没设密码的管理页）连不到。
// 所以**不转到 127.0.0.1**。内核自己监听的端口（代理入站、控制接口、DNS，见 component/selfports）一律不转。
//
// 这个文件不依赖 tsnet（没有 build tag，好单测）；接到 tsnet 上的那几行在 tailscale_inbound_tsnet.go。

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/keepalive"
	"github.com/metacubex/mihomo/component/selfports"
	"github.com/metacubex/mihomo/log"
)

const (
	// 同时在转的 TCP 连接 / UDP 流的上限，超了拒绝
	tailscaleInboundMaxTCP = 256
	tailscaleInboundMaxUDP = 256

	// 连本机等多久。连的是本机自己的地址，有人监听时内核当场应答（远不到 1 毫秒）；到点还没连上
	//（Windows 对关着的端口会重发 SYN 一两秒、防火墙丢包）就按没人监听拒绝。这段时间是在 tsnet 的锁里
	// 等的（见 tcpFlow），所以不能长。
	tailscaleInboundDialWait = 200 * time.Millisecond

	// 连好本机之后，tsnet 多久没把对端的连接交过来就收掉（它建不出端点时不会来叫处理函数）
	tailscaleInboundHandoff = 5 * time.Second

	// UDP 流多久没有包就收掉（同内核 UDP 会话的空闲超时）
	tailscaleInboundUDPIdle = 60 * time.Second

	// info 级的拒绝日志（内核自有端口、超上限、没有可用网卡地址）每类多久最多记一条
	tailscaleInboundLogEvery = 10 * time.Second
)

const (
	inboundLogDenied = iota
	inboundLogFull
	inboundLogNoTarget
	inboundLogKinds
)

// tailscaleInboundPacketConn 对端的一条 UDP 流（tsnet 给的是 nettype.ConnPacketConn，已连到对端）
type tailscaleInboundPacketConn interface {
	net.Conn
	net.PacketConn
}

type tailscaleInbound struct {
	name string
	ctx  context.Context // 出站关闭时取消：在转的连接跟着断

	// 本机的喵窝地址（没入网时两个都无效）
	selfIPs func() (v4, v6 netip.Addr)

	// 以下几项单测里替换
	target   func(want6 bool) (netip.Addr, bool) // 转接目标：本机物理网卡的地址
	denied   func(port uint16) bool              // 内核自己监听的端口
	dialTCP  func(ctx context.Context, local netip.Addr, dst netip.AddrPort) (net.Conn, error)
	dialUDP  func(local netip.Addr, dst netip.AddrPort) (net.Conn, error)
	dialWait time.Duration
	handoff  time.Duration
	udpIdle  time.Duration
	maxTCP   int32
	maxUDP   int32

	tcpActive atomic.Int32
	udpActive atomic.Int32
	logAt     [inboundLogKinds]atomic.Int64
}

func newTailscaleInbound(ctx context.Context, name string, selfIPs func() (v4, v6 netip.Addr)) *tailscaleInbound {
	return &tailscaleInbound{
		name:     name,
		ctx:      ctx,
		selfIPs:  selfIPs,
		target:   tailscaleInboundTarget,
		denied:   selfports.Contains,
		dialTCP:  tailscaleInboundDialTCP,
		dialUDP:  tailscaleInboundDialUDP,
		dialWait: tailscaleInboundDialWait,
		handoff:  tailscaleInboundHandoff,
		udpIdle:  tailscaleInboundUDPIdle,
		maxTCP:   tailscaleInboundMaxTCP,
		maxUDP:   tailscaleInboundMaxUDP,
	}
}

// isTailscaleSelfAddr addr 是不是本机的喵窝地址（v4 / v6 是 tsnet 报的本机地址，没入网时无效）。
func isTailscaleSelfAddr(addr, v4, v6 netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	return addr == v4 || addr == v6
}

// usableInboundTarget 能当转接目标的地址：不是回环、链路本地、组播、未指定（v6 剩下的就是全局 / ULA）。
func usableInboundTarget(addr netip.Addr) bool {
	return addr.IsValid() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast() && !addr.IsUnspecified()
}

// usableInboundNIC 能当转接目标的网卡：开着、不是回环、上面有可用的地址。
func usableInboundNIC(nic *iface.Interface) bool {
	if nic == nil || nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 {
		return false
	}
	for _, prefix := range nic.Addresses {
		if usableInboundTarget(prefix.Addr().Unmap()) {
			return true
		}
	}
	return false
}

// pickInboundNIC 选转接到哪块网卡（纯函数），依次：
//  1. preferred：内核认定的出口网卡名（配置的 interface-name / TUN 开着时内核探测到的物理网卡）；给了名字就只认它；
//  2. 地址是 hint（系统默认路由选出的本机源地址）的那块，而且是有硬件地址的（以太网 / Wi-Fi）；
//  3. 默认路由落在没有硬件地址的网卡上（别的 VPN 的隧道网卡：macOS 上连它自己的地址连不通）时，
//     改用序号最小的、有硬件地址且不是点对点的网卡；
//  4. 一块有硬件地址的都没有（PPPoE 拨号、蜂窝网卡）：还是用 hint 那块。
func pickInboundNIC(ifaces map[string]*iface.Interface, preferred string, hint netip.Addr) *iface.Interface {
	if preferred != "" {
		if nic := ifaces[preferred]; usableInboundNIC(nic) {
			return nic
		}
		return nil
	}
	nics := make([]*iface.Interface, 0, len(ifaces))
	for _, nic := range ifaces {
		if usableInboundNIC(nic) {
			nics = append(nics, nic)
		}
	}
	sort.Slice(nics, func(i, j int) bool {
		if nics[i].Index != nics[j].Index {
			return nics[i].Index < nics[j].Index
		}
		return nics[i].Name < nics[j].Name
	})
	var hinted *iface.Interface
	hint = hint.Unmap()
	if hint.IsValid() {
	find:
		for _, nic := range nics {
			for _, prefix := range nic.Addresses {
				if prefix.Addr().Unmap() == hint {
					hinted = nic
					break find
				}
			}
		}
	}
	if hinted != nil && len(hinted.HardwareAddr) > 0 {
		return hinted
	}
	for _, nic := range nics {
		if len(nic.HardwareAddr) > 0 && nic.Flags&net.FlagPointToPoint == 0 {
			return nic
		}
	}
	return hinted
}

// pickInboundTarget 选转接目标（纯函数）：先按 [pickInboundNIC] 定网卡，再从这块网卡上取地址——
// v4 优先用 hint 本身，否则第一个可用的 IPv4；v6 取同一块网卡上第一个全局 / ULA 地址。没有就不转（返回 false）。
func pickInboundTarget(ifaces map[string]*iface.Interface, preferred string, hint netip.Addr, want6 bool) (netip.Addr, bool) {
	nic := pickInboundNIC(ifaces, preferred, hint)
	if nic == nil {
		return netip.Addr{}, false
	}
	hint = hint.Unmap()
	var first netip.Addr
	for _, prefix := range nic.Addresses {
		addr := prefix.Addr().Unmap()
		if addr.Is6() != want6 || !usableInboundTarget(addr) {
			continue
		}
		if addr == hint {
			return addr, true
		}
		if !first.IsValid() {
			first = addr
		}
	}
	return first, first.IsValid()
}

// tailscaleInboundTarget 现在的转接目标。出口网卡名：配置的 interface-name → TUN 开着时内核自己探测到的物理网卡
// （不会是 TUN）；这块网卡可用就只认它，否则（没开 TUN、名字对不上）按系统默认路由选的源地址找。
func tailscaleInboundTarget(want6 bool) (netip.Addr, bool) {
	ifaces, err := iface.Interfaces()
	if err != nil {
		return netip.Addr{}, false
	}
	name := dialer.DefaultInterface.Load()
	if name == "" {
		if finder := dialer.DefaultInterfaceFinder.Load(); finder != nil {
			name = finder.FindInterfaceName(netip.IPv4Unspecified())
		}
	}
	if usableInboundNIC(ifaces[name]) {
		return pickInboundTarget(ifaces, name, netip.Addr{}, want6)
	}
	return pickInboundTarget(ifaces, "", defaultRouteSource(), want6)
}

// defaultRouteSource 系统默认路由会用的本机 IPv4 源地址：对一个文档保留地址「连接」一个 UDP socket 再看本端地址
// （只查路由，不发包）。没有默认路由时无效。
func defaultRouteSource() netip.Addr {
	conn, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

// 连本机不绑网卡、不走内核的拨号器：目的地是本机自己的地址，系统在路由之前就本地投递了，进不了 TUN，也不过规则；
// 绑了网卡反而可能收不到回包（Linux 上回包从 lo 进来）。源地址也用同一个地址：对服务来说就是本机的局域网地址来连。
func tailscaleInboundDialTCP(ctx context.Context, local netip.Addr, dst netip.AddrPort) (net.Conn, error) {
	d := &net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0))}
	keepalive.SetNetDialer(d)
	conn, err := d.DialContext(ctx, "tcp", dst.String())
	if err != nil {
		return nil, err
	}
	// 目标端口在临时端口范围里又没人监听时，系统可能正好挑了同一个端口当源端口，自己连上自己
	if conn.LocalAddr().String() == conn.RemoteAddr().String() {
		_ = conn.Close()
		return nil, errors.New("self connect")
	}
	return conn, nil
}

func tailscaleInboundDialUDP(local netip.Addr, dst netip.AddrPort) (net.Conn, error) {
	return net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)), net.UDPAddrFromAddrPort(dst))
}

func (in *tailscaleInbound) isSelf(addr netip.Addr) bool {
	v4, v6 := in.selfIPs()
	return isTailscaleSelfAddr(addr, v4, v6)
}

// logRejected info 级的拒绝日志，每类限速（别的设备扫端口时不刷屏）
func (in *tailscaleInbound) logRejected(kind int, format string, args ...any) {
	now := time.Now().UnixNano()
	last := in.logAt[kind].Load()
	if last != 0 && now-last < int64(tailscaleInboundLogEvery) {
		return
	}
	if in.logAt[kind].CompareAndSwap(last, now) {
		log.Infoln(format, args...)
	}
}

// admit 这条流转不转：内核自己的端口不转、超上限不转、没有可用的网卡地址不转。
// 放行时已经占了一个名额（active 加一），调用方负责还。
func (in *tailscaleInbound) admit(network string, src, dst netip.AddrPort, active *atomic.Int32, max int32) (netip.Addr, bool) {
	if in.denied(dst.Port()) {
		in.logRejected(inboundLogDenied, "[Tailscale](%s) 入站 %s %s → 端口 %d 是内核自己的端口，不转", in.name, network, src.Addr(), dst.Port())
		return netip.Addr{}, false
	}
	if active.Add(1) > max {
		active.Add(-1)
		in.logRejected(inboundLogFull, "[Tailscale](%s) 入站 %s 已到上限 %d，拒绝 %s → 端口 %d", in.name, network, max, src.Addr(), dst.Port())
		return netip.Addr{}, false
	}
	target, ok := in.target(dst.Addr().Unmap().Is6())
	if !ok {
		active.Add(-1)
		in.logRejected(inboundLogNoTarget, "[Tailscale](%s) 入站 %s %s → 端口 %d：本机没有可用的网卡地址（IPv%d），不转", in.name, network, src.Addr(), dst.Port(), ipVersion(dst.Addr()))
		return netip.Addr{}, false
	}
	return target, true
}

func ipVersion(addr netip.Addr) int {
	if addr.Unmap().Is6() {
		return 6
	}
	return 4
}

// tcpFlow 是 tsnet 的兜底 TCP 处理（tsnet.FallbackTCPHandler）：没有监听器接的 TCP 流都来问。
// 返回 (nil, false) = 不归我们管；(nil, true) = 拒绝（对端收到 RST）；否则由返回的函数接手对端的连接。
//
// 先连本机、连上了才接对端——本机没人监听时对端直接收到 RST，而不是连上又断。tsnet 是握着自己的锁来问的，
// 所以连本机只等 dialWait（见常量上的说明）。
func (in *tailscaleInbound) tcpFlow(src, dst netip.AddrPort) (func(net.Conn), bool) {
	if !in.isSelf(dst.Addr()) {
		return nil, false
	}
	target, ok := in.admit("tcp", src, dst, &in.tcpActive, in.maxTCP)
	if !ok {
		return nil, true
	}
	ctx, cancel := context.WithTimeout(in.ctx, in.dialWait)
	backend, err := in.dialTCP(ctx, target, netip.AddrPortFrom(target, dst.Port()))
	cancel()
	if err != nil {
		in.tcpActive.Add(-1)
		log.Debugln("[Tailscale](%s) 入站 tcp %s → 本机 %s:%d 没连上：%v", in.name, src, target, dst.Port(), err)
		return nil, true
	}
	// 交接：正常情况下 tsnet 马上把对端的连接交过来；它建不出端点时不会来叫，到点收掉本机这一头
	var claimed atomic.Bool
	timer := time.AfterFunc(in.handoff, func() {
		if claimed.CompareAndSwap(false, true) {
			_ = backend.Close()
			in.tcpActive.Add(-1)
		}
	})
	return func(client net.Conn) {
		if !claimed.CompareAndSwap(false, true) {
			_ = client.Close()
			return
		}
		timer.Stop()
		go in.relayTCP(client, backend, src, target, dst.Port())
	}, true
}

func (in *tailscaleInbound) relayTCP(client, backend net.Conn, src netip.AddrPort, target netip.Addr, port uint16) {
	defer in.tcpActive.Add(-1)
	stop := context.AfterFunc(in.ctx, func() {
		_ = client.Close()
		_ = backend.Close()
	})
	defer stop()
	log.Debugln("[Tailscale](%s) 入站 tcp %s → 本机 %s:%d", in.name, src, target, port)
	N.Relay(client, backend) // 两头都读完 / 出错才返回，返回前两头都关掉
	log.Debugln("[Tailscale](%s) 入站 tcp %s → 本机 %s:%d 结束", in.name, src, target, port)
}

// udpFlow 是 tsnet 的兜底 UDP 处理（tsnet.FallbackUDPHandler），一条流（对端地址:端口 → 本机喵窝地址:端口）问一次。
// 返回值的含义同 tcpFlow；UDP 的拒绝是悄悄丢掉。
func (in *tailscaleInbound) udpFlow(src, dst netip.AddrPort) (func(tailscaleInboundPacketConn), bool) {
	if !in.isSelf(dst.Addr()) {
		return nil, false
	}
	target, ok := in.admit("udp", src, dst, &in.udpActive, in.maxUDP)
	if !ok {
		return nil, true
	}
	return func(client tailscaleInboundPacketConn) {
		in.relayUDP(client, src, target, dst.Port())
	}, true
}

func (in *tailscaleInbound) relayUDP(client tailscaleInboundPacketConn, src netip.AddrPort, target netip.Addr, port uint16) {
	defer in.udpActive.Add(-1)
	defer client.Close()
	backend, err := in.dialUDP(target, netip.AddrPortFrom(target, port))
	if err != nil {
		log.Debugln("[Tailscale](%s) 入站 udp %s → 本机 %s:%d 建不出 socket：%v", in.name, src, target, port, err)
		return
	}
	closeBoth := func() {
		_ = client.Close()
		_ = backend.Close()
	}
	defer closeBoth()
	idle := time.AfterFunc(in.udpIdle, closeBoth)
	defer idle.Stop()
	stop := context.AfterFunc(in.ctx, closeBoth)
	defer stop()
	log.Debugln("[Tailscale](%s) 入站 udp %s → 本机 %s:%d", in.name, src, target, port)

	// 任何一个方向读 / 写出错（空闲到点、出站关闭、本机端口没人听收到 ICMP 不可达）就整条收掉
	copyPackets := func(to, from net.Conn) {
		defer closeBoth()
		buf := pool.Get(pool.UDPBufferSize)
		defer pool.Put(buf)
		for {
			n, err := from.Read(buf)
			if err != nil {
				return
			}
			if _, err = to.Write(buf[:n]); err != nil {
				return
			}
			idle.Reset(in.udpIdle)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyPackets(client, backend)
	}()
	copyPackets(backend, client)
	<-done
}
