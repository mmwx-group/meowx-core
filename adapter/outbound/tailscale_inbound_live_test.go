//go:build with_gvisor && !no_tailscale

package outbound

// 入站转接的端到端联调（缺省跳过）：同一个进程里起两个 tailscale 出站连到一个本机的 Headscale，
// B 经喵窝连 A（开着 accept-inbound）的喵窝地址，验对端真正看到的结果。
//
// 跑法（只用本机临时起的 Headscale 与它现签的 key，别拿真实主控）：
//
//	headscale serve -c <配置>     # server_url http://127.0.0.1:<端口>，开内置 DERP，策略留空（全通）
//	headscale users create meshin && headscale preauthkeys create -u 1 --reusable --ephemeral
//	MESH_INBOUND_LIVE_CONTROL=http://127.0.0.1:<端口> MESH_INBOUND_LIVE_AUTHKEY=<key> \
//	  go test -tags with_gvisor ./adapter/outbound/ -run TestInboundLive -v -count=1
//
// 这台机器要有一块连着网的物理网卡（转接目标是它的地址）。

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/selfports"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/tailscale/tailcfg"
)

func TestInboundLive(t *testing.T) {
	control, authKey := os.Getenv("MESH_INBOUND_LIVE_CONTROL"), os.Getenv("MESH_INBOUND_LIVE_AUTHKEY")
	if control == "" || authKey == "" {
		t.Skip("MESH_INBOUND_LIVE_CONTROL / MESH_INBOUND_LIVE_AUTHKEY 未设置")
	}
	target, ok := tailscaleInboundTarget(false)
	if !ok {
		t.Skip("这台机器没有可用的网卡地址")
	}
	t.Logf("转接目标：%s", target)

	oldHome := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	defer C.SetHomeDir(oldHome)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	node := func(name string, acceptInbound bool) *Tailscale {
		t.Helper()
		out, err := NewTailscale(TailscaleOption{
			Name: name, Hostname: "meshin-" + name, ControlURL: control, AuthKey: authKey,
			StateDir: "ts-" + name, Ephemeral: true, UDP: true, AcceptInbound: acceptInbound,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = out.Close() })
		if err := out.ensureStarted(ctx); err != nil {
			t.Fatalf("%s 启动失败：%v", name, err)
		}
		if _, err := out.server.Up(ctx); err != nil {
			t.Fatalf("%s 上线失败：%v", name, err)
		}
		return out
	}
	a := node("a", true)
	b := node("b", false)
	a4, a6 := a.server.TailscaleIPs()
	b4, b6 := b.server.TailscaleIPs()
	t.Logf("A = %s / %s，B = %s / %s", a4, a6, b4, b6)

	// 等 B 的设备列表里出现 A
	for {
		st, err := b.Status(ctx)
		if err == nil && len(st.Peers) > 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("B 一直没看到 A")
		case <-time.After(300 * time.Millisecond):
		}
	}
	netStack, err := b.server.Netstack(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// 先把两台之间的路打通（刚上线时要等双方交换端点、打洞），免得把这段时间算到后面的用例头上
	lc, err := b.server.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	warm := time.Now()
	for {
		pctx, pcancel := context.WithTimeout(ctx, 3*time.Second)
		res, err := lc.Ping(pctx, a4, tailcfg.PingTSMP)
		pcancel()
		if err == nil && res.Err == "" {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("B 一直 ping 不通 A：%v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("两台之间打通用了 %v", time.Since(warm))
	dial := func(dst netip.AddrPort) (net.Conn, time.Duration, error) {
		src := b4
		if dst.Addr().Is6() {
			src = b6
		}
		dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
		defer dcancel()
		start := time.Now()
		conn, err := netStack.DialContextTCPWithBind(dctx, src, dst)
		if err != nil {
			return nil, time.Since(start), err
		}
		return conn, time.Since(start), nil
	}

	// 本机上的几种服务
	listen := func(addr string) (net.Listener, uint16) {
		t.Helper()
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					_, _ = io.Copy(conn, conn)
					_ = conn.Close()
				}()
			}
		}()
		return ln, uint16(ln.Addr().(*net.TCPAddr).Port)
	}
	_, publicPort := listen("0.0.0.0:0")
	_, loopbackPort := listen("127.0.0.1:0")
	_, kernelPort := listen("0.0.0.0:0") // 当作内核自己的端口（代理入站）
	selfports.Register(func() []uint16 { return []uint16{kernelPort} })
	gone, closedPort := listen("0.0.0.0:0")
	_ = gone.Close()

	t.Run("对外监听的服务：连得上、双向转发、半关闭", func(t *testing.T) {
		conn, took, err := dial(netip.AddrPortFrom(a4, publicPort))
		if err != nil {
			t.Fatalf("连不上（%v）：%v", took, err)
		}
		defer conn.Close()
		t.Logf("连上用了 %v", took)
		payload := []byte(strings.Repeat("喵窝入站转接 ", 4000)) // 约 76KB，过几个窗口
		go func() {
			_, _ = conn.Write(payload)
			_ = conn.(interface{ CloseWrite() error }).CloseWrite()
		}()
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		got, err := io.ReadAll(conn)
		if err != nil || string(got) != string(payload) {
			t.Fatalf("回显 %d 字节（%v），应该是 %d 字节", len(got), err, len(payload))
		}
	})

	refused := func(t *testing.T, dst netip.AddrPort) {
		t.Helper()
		conn, took, err := dial(dst)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("%s 不该连得上", dst)
		}
		t.Logf("%s：%v 后被拒绝（%v）", dst, took, err)
		if took > 2*time.Second || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s 应该立刻被拒绝，实际等了 %v：%v", dst, took, err)
		}
	}
	t.Run("只绑 127.0.0.1 的服务：拒绝", func(t *testing.T) { refused(t, netip.AddrPortFrom(a4, loopbackPort)) })
	t.Run("没人监听的端口：拒绝", func(t *testing.T) { refused(t, netip.AddrPortFrom(a4, closedPort)) })
	t.Run("内核自己的端口：拒绝", func(t *testing.T) { refused(t, netip.AddrPortFrom(a4, kernelPort)) })
	t.Run("没开 accept-inbound 的设备：照旧拒绝", func(t *testing.T) {
		// 反过来从 A 连 B
		aStack, err := a.server.Netstack(ctx)
		if err != nil {
			t.Fatal(err)
		}
		dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
		defer dcancel()
		start := time.Now()
		conn, err := aStack.DialContextTCPWithBind(dctx, a4, netip.AddrPortFrom(b4, publicPort))
		if err == nil {
			_ = conn.Close()
			t.Fatal("B 没开 accept-inbound，不该连得上")
		}
		t.Logf("%v 后被拒绝（%v）", time.Since(start), err)
	})

	t.Run("IPv6 喵窝地址", func(t *testing.T) {
		if !a6.IsValid() {
			t.Skip("这个控制服务器没给 IPv6 喵窝地址")
		}
		target6, ok := tailscaleInboundTarget(true)
		conn, took, err := dial(netip.AddrPortFrom(a6, publicPort))
		if !ok {
			// 物理网卡没有全局 / ULA IPv6：拒绝
			if err == nil {
				_ = conn.Close()
				t.Fatal("本机没有可用的 IPv6 网卡地址，不该连得上")
			}
			t.Logf("本机没有可用的 IPv6 网卡地址：%v 后被拒绝（%v）", took, err)
			return
		}
		// 有 IPv6 地址：前面那次连的是只听 IPv4 的端口，按「没人监听」立刻拒绝
		if err == nil {
			_ = conn.Close()
			t.Fatal("只听 IPv4 的端口不该从 IPv6 连得上")
		}
		if took > 2*time.Second {
			t.Fatalf("等了 %v", took)
		}
		ln6, err := net.Listen("tcp6", "[::]:0")
		if err != nil {
			t.Skipf("这台机器起不了 IPv6 监听：%v", err)
		}
		defer ln6.Close()
		go func() {
			for {
				c, err := ln6.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("v6"))
				_ = c.Close()
			}
		}()
		conn, took, err = dial(netip.AddrPortFrom(a6, uint16(ln6.Addr().(*net.TCPAddr).Port)))
		if err != nil {
			t.Fatalf("转接目标 %s：连不上（%v）：%v", target6, took, err)
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, _ := io.ReadAll(conn)
		if string(got) != "v6" {
			t.Fatalf("读到 %q，应该是 v6", got)
		}
		t.Logf("转接目标 %s：连上用了 %v", target6, took)
	})

	t.Run("UDP", func(t *testing.T) {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{})
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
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
		port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		conn, err := netStack.DialContextUDPWithBind(ctx, b4, netip.AddrPortFrom(a4, port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for _, msg := range []string{"udp-1", "udp-2"} {
			if _, err := conn.Write([]byte(msg)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := conn.Read(buf)
			if err != nil || string(buf[:n]) != msg {
				t.Fatalf("回显 %q（%v），应该是 %q", buf[:n], err, msg)
			}
		}
	})

	t.Run("ping 本机喵窝地址", func(t *testing.T) {
		for _, kind := range []tailcfg.PingType{tailcfg.PingTSMP, tailcfg.PingICMP} {
			pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
			res, err := lc.Ping(pctx, a4, kind)
			pcancel()
			if err != nil {
				t.Errorf("%s ping：%v", kind, err)
				continue
			}
			t.Logf("%s ping：err=%q 延迟 %.1fms 经 %s%s", kind, res.Err, res.LatencySeconds*1000, res.Endpoint, res.DERPRegionCode)
			if res.Err != "" {
				t.Errorf("%s ping 不通：%s", kind, res.Err)
			}
		}
	})
}
