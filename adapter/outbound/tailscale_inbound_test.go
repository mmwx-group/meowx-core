package outbound

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/iface"
)

var (
	testSelf4 = netip.MustParseAddr("100.64.0.2")
	testSelf6 = netip.MustParseAddr("fd7a:115c:a1e0::2")
	testPeer  = netip.MustParseAddrPort("100.64.0.9:50123")
	loopback4 = netip.MustParseAddr("127.0.0.1")
)

func TestIsTailscaleSelfAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"100.64.0.2", true},
		{"fd7a:115c:a1e0::2", true},
		{"::ffff:100.64.0.2", true}, // v4 映射地址按 v4 认
		{"100.64.0.3", false},
		{"192.168.1.10", false}, // 站点网段里的地址不是本机
		{"fd7a:115c:a1e0::3", false},
	}
	for _, c := range cases {
		if got := isTailscaleSelfAddr(netip.MustParseAddr(c.addr), testSelf4, testSelf6); got != c.want {
			t.Errorf("isTailscaleSelfAddr(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
	// 还没入网（本机地址无效）：什么都不是本机
	if isTailscaleSelfAddr(netip.Addr{}, netip.Addr{}, netip.Addr{}) || isTailscaleSelfAddr(testSelf4, netip.Addr{}, netip.Addr{}) {
		t.Error("没入网时不该认出本机地址")
	}
}

func testIface(index int, name string, flags net.Flags, mac bool, addrs ...string) *iface.Interface {
	out := &iface.Interface{Index: index, Name: name, Flags: flags}
	if mac {
		out.HardwareAddr = net.HardwareAddr{0x02, 0, 0, 0, 0, byte(index)}
	}
	for _, a := range addrs {
		out.Addresses = append(out.Addresses, netip.MustParsePrefix(a))
	}
	return out
}

func TestPickInboundTarget(t *testing.T) {
	up := net.FlagUp
	ifaces := map[string]*iface.Interface{
		"lo":    testIface(1, "lo", up|net.FlagLoopback, false, "127.0.0.1/8", "::1/128"),
		"awdl0": testIface(2, "awdl0", up, true, "fe80::9/64"), // 有硬件地址但只有链路本地地址：不算
		"eth0":  testIface(3, "eth0", up, true, "fe80::1/64", "169.254.3.4/16", "192.168.1.10/24", "192.168.1.11/24", "fd00::10/64", "2408:8000::10/64"),
		"wlan0": testIface(4, "wlan0", up, true, "10.0.0.5/24", "fe80::2/64"),
		"down0": testIface(5, "down0", 0, true, "172.16.0.5/24"),
		"utun4": testIface(6, "utun4", up|net.FlagPointToPoint, false, "172.19.0.1/30"), // 别的 VPN 的隧道网卡
	}
	addr := netip.MustParseAddr
	cases := []struct {
		name      string
		preferred string
		hint      string
		want6     bool
		want      string // 空 = 不转
	}{
		{"出口网卡的第一个可用 IPv4（跳过链路本地）", "eth0", "", false, "192.168.1.10"},
		{"出口网卡的第一个全局 / ULA IPv6（跳过链路本地）", "eth0", "", true, "fd00::10"},
		{"出口网卡没有可用的 IPv6：不转", "wlan0", "", true, ""},
		{"出口网卡不存在：不转", "eth9", "", false, ""},
		{"出口网卡没开：不转", "down0", "", false, ""},
		{"出口网卡是回环：不转", "lo", "", false, ""},
		{"有出口网卡名时不看默认路由的源地址", "eth0", "172.19.0.1", false, "192.168.1.10"},
		{"没有出口网卡名：按默认路由的源地址找网卡，v4 用这个地址本身", "", "192.168.1.11", false, "192.168.1.11"},
		{"没有出口网卡名：v6 取同一块网卡上的", "", "192.168.1.11", true, "fd00::10"},
		{"默认路由的源地址在另一块网卡上", "", "10.0.0.5", false, "10.0.0.5"},
		{"默认路由在别的 VPN 的隧道网卡上：改用有硬件地址的网卡", "", "172.19.0.1", false, "192.168.1.10"},
		{"默认路由在别的 VPN 的隧道网卡上：v6 也取那块有硬件地址的网卡", "", "172.19.0.1", true, "fd00::10"},
		{"默认路由的源地址是回环：用有硬件地址的网卡", "", "127.0.0.1", false, "192.168.1.10"},
		{"没有默认路由：用有硬件地址的网卡", "", "", false, "192.168.1.10"},
	}
	for _, c := range cases {
		var hint netip.Addr
		if c.hint != "" {
			hint = addr(c.hint)
		}
		got, ok := pickInboundTarget(ifaces, c.preferred, hint, c.want6)
		if c.want == "" {
			if ok {
				t.Errorf("%s：得到 %s，应该不转", c.name, got)
			}
			continue
		}
		if !ok || got != addr(c.want) {
			t.Errorf("%s：得到 %v（ok=%v），应该是 %s", c.name, got, ok, c.want)
		}
	}

	// 一块有硬件地址的都没有（PPPoE 拨号 / 蜂窝网卡直连）：用默认路由那块；连默认路由都没有就不转
	dialup := map[string]*iface.Interface{
		"lo":   testIface(1, "lo", up|net.FlagLoopback, false, "127.0.0.1/8"),
		"ppp0": testIface(2, "ppp0", up|net.FlagPointToPoint, false, "100.70.1.2/32", "2408:8000::2/64"),
	}
	if got, ok := pickInboundTarget(dialup, "", addr("100.70.1.2"), false); !ok || got != addr("100.70.1.2") {
		t.Errorf("拨号网卡：得到 %v（ok=%v），应该是 100.70.1.2", got, ok)
	}
	if got, ok := pickInboundTarget(dialup, "", addr("100.70.1.2"), true); !ok || got != addr("2408:8000::2") {
		t.Errorf("拨号网卡 v6：得到 %v（ok=%v），应该是 2408:8000::2", got, ok)
	}
	if got, ok := pickInboundTarget(dialup, "", netip.Addr{}, false); ok {
		t.Errorf("没有默认路由也没有带硬件地址的网卡：得到 %s，应该不转", got)
	}
	// 只有回环：不转。任何情况下目标都不会是回环 / 链路本地地址
	if got, ok := pickInboundTarget(map[string]*iface.Interface{"lo": dialup["lo"]}, "", addr("127.0.0.1"), false); ok {
		t.Errorf("只有回环：得到 %s，应该不转", got)
	}
}

// newTestInbound 转接目标改成 127.0.0.1（测试里的假服务都起在回环上），别的照缺省
func newTestInbound(t *testing.T) *tailscaleInbound {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	in := newTailscaleInbound(ctx, "test", func() (netip.Addr, netip.Addr) { return testSelf4, testSelf6 })
	in.target = func(want6 bool) (netip.Addr, bool) { return loopback4, !want6 }
	in.denied = func(uint16) bool { return false }
	return in
}

// echoServer 回环上的假服务：收到什么回什么；closed 记下服务端看到连接结束的次数
func echoServer(t *testing.T) (port uint16, closed *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	closed = &atomic.Int32{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(conn, conn)
				_ = conn.Close()
				closed.Add(1)
			}()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), closed
}

// closedPort 一个此刻没人监听的回环端口
func closedPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("等不到：%s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func selfDst(port uint16) netip.AddrPort { return netip.AddrPortFrom(testSelf4, port) }

func TestInboundTCPRelay(t *testing.T) {
	in := newTestInbound(t)
	port, closed := echoServer(t)

	handler, intercept := in.tcpFlow(testPeer, selfDst(port))
	if !intercept || handler == nil {
		t.Fatalf("应该接手：handler=%v intercept=%v", handler != nil, intercept)
	}
	if n := in.tcpActive.Load(); n != 1 {
		t.Fatalf("在转的连接数 = %d，应该是 1", n)
	}
	peer, ours := net.Pipe()
	handler(ours)

	// 双向：对端写、假服务回显，来回两轮
	for _, msg := range []string{"hello", "喵窝"} {
		if _, err := peer.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(peer, buf); err != nil || string(buf) != msg {
			t.Fatalf("回显 = %q, %v，应该是 %q", buf, err, msg)
		}
	}

	// 对端关掉：本机那一头跟着关、名额还回去
	_ = peer.Close()
	waitFor(t, "假服务看到连接结束", func() bool { return closed.Load() == 1 })
	waitFor(t, "名额还回去", func() bool { return in.tcpActive.Load() == 0 })
}

func TestInboundTCPRejects(t *testing.T) {
	port, _ := echoServer(t)

	t.Run("不是本机的喵窝地址：不归我们管", func(t *testing.T) {
		in := newTestInbound(t)
		for _, dst := range []string{"100.64.0.3", "192.168.1.10", "fd7a:115c:a1e0::3"} {
			handler, intercept := in.tcpFlow(testPeer, netip.AddrPortFrom(netip.MustParseAddr(dst), port))
			if handler != nil || intercept {
				t.Errorf("%s：handler=%v intercept=%v，应该是 nil / false", dst, handler != nil, intercept)
			}
		}
	})

	t.Run("本机没人监听：拒绝", func(t *testing.T) {
		in := newTestInbound(t)
		handler, intercept := in.tcpFlow(testPeer, selfDst(closedPort(t)))
		if handler != nil || !intercept {
			t.Fatalf("handler=%v intercept=%v，应该是 nil / true（RST）", handler != nil, intercept)
		}
		if n := in.tcpActive.Load(); n != 0 {
			t.Fatalf("拒绝之后还占着名额：%d", n)
		}
	})

	t.Run("内核自己的端口：拒绝，且不去连", func(t *testing.T) {
		in := newTestInbound(t)
		in.denied = func(p uint16) bool { return p == port }
		in.dialTCP = func(context.Context, netip.Addr, netip.AddrPort) (net.Conn, error) {
			t.Error("内核自己的端口不该去连")
			return nil, io.EOF
		}
		handler, intercept := in.tcpFlow(testPeer, selfDst(port))
		if handler != nil || !intercept {
			t.Fatalf("handler=%v intercept=%v，应该是 nil / true", handler != nil, intercept)
		}
	})

	t.Run("没有可用的网卡地址：拒绝", func(t *testing.T) {
		in := newTestInbound(t)
		// 测试里的目标只有 IPv4：连本机的 v6 喵窝地址时没有可用的 v6 网卡地址
		handler, intercept := in.tcpFlow(testPeer, netip.AddrPortFrom(testSelf6, port))
		if handler != nil || !intercept || in.tcpActive.Load() != 0 {
			t.Fatalf("handler=%v intercept=%v active=%d，应该是 nil / true / 0", handler != nil, intercept, in.tcpActive.Load())
		}
	})

	t.Run("连本机到点没应答：拒绝，不挂着", func(t *testing.T) {
		in := newTestInbound(t)
		in.dialWait = 50 * time.Millisecond
		in.dialTCP = func(ctx context.Context, _ netip.Addr, _ netip.AddrPort) (net.Conn, error) {
			<-ctx.Done() // 像被防火墙丢包那样一直没有应答
			return nil, ctx.Err()
		}
		start := time.Now()
		handler, intercept := in.tcpFlow(testPeer, selfDst(port))
		if handler != nil || !intercept {
			t.Fatalf("handler=%v intercept=%v，应该是 nil / true", handler != nil, intercept)
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("等了 %v，应该在 dialWait（50ms）左右就拒绝", took)
		}
		if n := in.tcpActive.Load(); n != 0 {
			t.Fatalf("拒绝之后还占着名额：%d", n)
		}
	})
}

func TestInboundTCPLimit(t *testing.T) {
	in := newTestInbound(t)
	in.maxTCP = 2
	port, _ := echoServer(t)

	var peers []net.Conn
	for i := 0; i < 2; i++ {
		handler, _ := in.tcpFlow(testPeer, selfDst(port))
		if handler == nil {
			t.Fatalf("第 %d 条应该放行", i+1)
		}
		peer, ours := net.Pipe()
		handler(ours)
		peers = append(peers, peer)
	}
	if handler, intercept := in.tcpFlow(testPeer, selfDst(port)); handler != nil || !intercept {
		t.Fatalf("超过上限应该拒绝：handler=%v intercept=%v", handler != nil, intercept)
	}
	if n := in.tcpActive.Load(); n != 2 {
		t.Fatalf("在转的连接数 = %d，应该还是 2", n)
	}
	// 关掉一条，腾出名额
	_ = peers[0].Close()
	waitFor(t, "名额还回去", func() bool { return in.tcpActive.Load() == 1 })
	handler, _ := in.tcpFlow(testPeer, selfDst(port))
	if handler == nil {
		t.Fatal("腾出名额之后应该放行")
	}
	peer, ours := net.Pipe()
	handler(ours)
	_ = peer.Close()
	_ = peers[1].Close()
	waitFor(t, "全部结束", func() bool { return in.tcpActive.Load() == 0 })
}

// tsnet 建不出端点时不会来叫处理函数：到点把已经连好的本机那一头收掉
func TestInboundTCPHandoffTimeout(t *testing.T) {
	in := newTestInbound(t)
	in.handoff = 50 * time.Millisecond
	port, closed := echoServer(t)

	handler, _ := in.tcpFlow(testPeer, selfDst(port))
	if handler == nil {
		t.Fatal("应该放行")
	}
	waitFor(t, "本机那一头被收掉", func() bool { return closed.Load() == 1 })
	waitFor(t, "名额还回去", func() bool { return in.tcpActive.Load() == 0 })

	// 迟到的交接：直接关掉对端的连接，名额不再动
	peer, ours := net.Pipe()
	handler(ours)
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("迟到的交接应该被关掉，读到 %v", err)
	}
	if n := in.tcpActive.Load(); n != 0 {
		t.Fatalf("在转的连接数 = %d，应该是 0", n)
	}
}

// 出站关闭（配置重载、关掉喵窝）：在转的连接跟着断
func TestInboundTCPClosedWithOutbound(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	in := newTestInbound(t)
	in.ctx = ctx
	port, closed := echoServer(t)

	handler, _ := in.tcpFlow(testPeer, selfDst(port))
	peer, ours := net.Pipe()
	handler(ours)
	if _, err := peer.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	cancel()
	waitFor(t, "本机那一头被关掉", func() bool { return closed.Load() == 1 })
	waitFor(t, "名额还回去", func() bool { return in.tcpActive.Load() == 0 })
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAll(peer); err != nil && err != io.ErrClosedPipe {
		t.Fatalf("对端应该读到结束，得到 %v", err)
	}

	// 关闭之后来的新连接：拒绝
	if handler, intercept := in.tcpFlow(testPeer, selfDst(port)); handler != nil || !intercept {
		t.Fatalf("出站关闭后应该拒绝：handler=%v intercept=%v", handler != nil, intercept)
	}
}

// udpPeer 模拟 tsnet 交过来的一条 UDP 流：ours 是已经连到对端的那一头，peer 是对端
func udpPeer(t *testing.T) (peer *net.UDPConn, ours *net.UDPConn) {
	t.Helper()
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	ours, err = net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, peer.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ours.Close() })
	return peer, ours
}

func udpEchoServer(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestInboundUDPRelay(t *testing.T) {
	in := newTestInbound(t)
	in.udpIdle = 200 * time.Millisecond
	port := udpEchoServer(t)

	handler, intercept := in.udpFlow(testPeer, selfDst(port))
	if !intercept || handler == nil {
		t.Fatalf("应该接手：handler=%v intercept=%v", handler != nil, intercept)
	}
	peer, ours := udpPeer(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler(ours)
	}()

	for _, msg := range []string{"ping-1", "ping-2"} {
		if _, err := peer.WriteToUDP([]byte(msg), ours.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := peer.ReadFromUDP(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("回显 = %q, %v，应该是 %q", buf[:n], err, msg)
		}
	}
	if n := in.udpActive.Load(); n != 1 {
		t.Fatalf("在转的 UDP 流 = %d，应该是 1", n)
	}

	// 没有包了：空闲到点整条收掉、名额还回去
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("空闲到点没有收掉")
	}
	if n := in.udpActive.Load(); n != 0 {
		t.Fatalf("收掉之后还占着名额：%d", n)
	}
}

func TestInboundUDPRejects(t *testing.T) {
	in := newTestInbound(t)
	in.maxUDP = 1
	port := udpEchoServer(t)

	if handler, intercept := in.udpFlow(testPeer, netip.AddrPortFrom(netip.MustParseAddr("100.64.0.3"), port)); handler != nil || intercept {
		t.Fatalf("不是本机的喵窝地址：handler=%v intercept=%v，应该是 nil / false", handler != nil, intercept)
	}

	in.denied = func(p uint16) bool { return p == 1053 }
	if handler, intercept := in.udpFlow(testPeer, selfDst(1053)); handler != nil || !intercept {
		t.Fatalf("内核自己的端口：handler=%v intercept=%v，应该是 nil / true", handler != nil, intercept)
	}

	// 上限：占着一条时第二条拒绝，结束后放行
	first, _ := in.udpFlow(testPeer, selfDst(port))
	if first == nil {
		t.Fatal("第一条应该放行")
	}
	if handler, intercept := in.udpFlow(testPeer, selfDst(port)); handler != nil || !intercept {
		t.Fatalf("超过上限：handler=%v intercept=%v，应该是 nil / true", handler != nil, intercept)
	}
	_, ours := udpPeer(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		first(ours)
	}()
	_ = ours.Close() // 对端这条流没了
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("对端的流关掉之后没有结束")
	}
	if second, _ := in.udpFlow(testPeer, selfDst(port)); second == nil {
		t.Fatal("腾出名额之后应该放行")
	}
}

// 用这台机器真实的网卡地址走一遍缺省的目标选择与拨号：对外监听（0.0.0.0）的服务连得到，
// 只绑 127.0.0.1 的连不到——这是不转到 127.0.0.1 的全部意义。
func TestInboundRealInterfaceSkipsLoopbackOnlyServices(t *testing.T) {
	target, ok := tailscaleInboundTarget(false)
	if !ok {
		t.Skip("这台机器没有可用的网卡地址（没联网）")
	}
	if target.IsLoopback() {
		t.Fatalf("转接目标不能是回环地址：%s", target)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := newTailscaleInbound(ctx, "test", func() (netip.Addr, netip.Addr) { return testSelf4, testSelf6 })
	in.denied = func(uint16) bool { return false }

	public, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	go func() {
		for {
			conn, err := public.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("public"))
			_ = conn.Close()
		}
	}()
	private, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer private.Close()

	handler, intercept := in.tcpFlow(testPeer, selfDst(uint16(public.Addr().(*net.TCPAddr).Port)))
	if handler == nil || !intercept {
		t.Fatalf("对外监听的服务应该连得到（目标 %s）", target)
	}
	peer, ours := net.Pipe()
	handler(ours)
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, _ := io.ReadAll(peer)
	if string(got) != "public" {
		t.Fatalf("读到 %q，应该是 public", got)
	}
	_ = peer.Close()

	handler, intercept = in.tcpFlow(testPeer, selfDst(uint16(private.Addr().(*net.TCPAddr).Port)))
	if handler != nil || !intercept {
		t.Fatalf("只绑 127.0.0.1 的服务不该连得到：handler=%v intercept=%v", handler != nil, intercept)
	}
	waitFor(t, "名额还回去", func() bool { return in.tcpActive.Load() == 0 })
}
