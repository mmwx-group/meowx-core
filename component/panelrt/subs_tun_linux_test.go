//go:build linux

package panelrt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tun "github.com/metacubex/sing-tun"
)

// 订阅变更回调（runExecHook）跑起来的子进程不能继承内核的 TUN 描述符：
// OpenWrt 上回调就是 /etc/init.d/meowx subscription_changed → reload，子进程活着期间旧内核退出，
// 继承来的 fd 让旧 TUN 网卡一直被占着，新内核再建同名网卡得到 EBUSY（configure tun interface: device or resource busy）。
func TestSubscriptionExecHookDoesNotHoldTun(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root 创建 TUN")
	}
	const name = "mxhooktun0"
	dev, err := tun.New(tun.Options{Name: name, MTU: 1500})
	if err != nil {
		t.Skipf("无法创建 TUN：%v", err)
	}

	dir := t.TempDir()
	fds, done := filepath.Join(dir, "fds"), filepath.Join(dir, "done")
	// 模拟 OpenWrt 的回调：记下自己打开的 fd，再像 reload 一样多活一会儿
	script := "ls -l /proc/self/fd > " + fds + "; sleep 3; touch " + done
	go runExecHook([]string{"/bin/sh", "-c", script, "hook"}, "https://panel.invalid", "sub", "rev1")

	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, _ := os.ReadFile(fds); len(b) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("回调没有跑起来")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if b, _ := os.ReadFile(fds); strings.Contains(string(b), "/dev/net/tun") {
		t.Fatalf("回调子进程继承了 TUN fd：\n%s", b)
	}

	// 回调还活着时旧内核退出、新内核重建同名 TUN（重载的现场）
	if _, err := os.Stat(done); err == nil {
		t.Fatal("回调提前结束，没覆盖到「回调存活期间重建」")
	}
	_ = dev.Close()
	dev2, err := tun.New(tun.Options{Name: name, MTU: 1500})
	if err != nil {
		t.Fatalf("回调存活期间重建同名 TUN 失败：%v", err)
	}
	_ = dev2.Close()
}
