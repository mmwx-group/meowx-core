//go:build linux

package tun

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// openTestTun 需要 CAP_NET_ADMIN 与 /dev/net/tun；没有就跳过（CI / 非 root 环境）。
func openTestTun(t *testing.T, name string) int {
	t.Helper()
	fd, err := open(name, false)
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOENT) {
		t.Skipf("无法创建 TUN（需要 root 与 /dev/net/tun）：%v", err)
	}
	require.NoError(t, err)
	return fd
}

// TUN 描述符必须原子地带上 FD_CLOEXEC：内核 exec 的订阅回调等子进程不能继承它，
// 否则内核退出后接口仍被子进程持有，新内核 TUNSETIFF 同名接口得到 EBUSY。
func TestTunFdCloseOnExec(t *testing.T) {
	fd := openTestTun(t, "mxcloexec0")
	defer unix.Close(fd)

	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	require.NoError(t, err)
	require.NotZero(t, flags&unix.FD_CLOEXEC, "TUN fd 没有 FD_CLOEXEC")

	out, err := exec.Command("/bin/sh", "-c", "ls -l /proc/self/fd").CombinedOutput()
	require.NoError(t, err)
	require.NotContains(t, string(out), "/dev/net/tun", "子进程继承了 TUN fd：\n%s", out)
}

// 复现现场：exec 出去的子进程还活着时，旧 fd 关掉后应能立刻重新创建同名 TUN。
func TestTunRecreateWhileChildAlive(t *testing.T) {
	const name = "mxcloexec1"
	fd := openTestTun(t, name)

	child := exec.Command("/bin/sh", "-c", "sleep 5")
	require.NoError(t, child.Start())
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	}()

	unix.Close(fd)
	fd2, err := open(name, false)
	require.NoError(t, err, "子进程存活期间重建同名 TUN 失败（被继承的 fd 占用）")
	unix.Close(fd2)
}

// 调用方显式传给子进程的描述符（ExtraFiles）不受 O_CLOEXEC 影响，照常继承。
func TestTunFdExplicitlyPassedStillInherited(t *testing.T) {
	fd := openTestTun(t, "mxcloexec2")
	file := os.NewFile(uintptr(fd), "tun")
	defer file.Close()

	cmd := exec.Command("/bin/sh", "-c", "ls -l /proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{file}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.True(t, strings.Contains(string(out), "/dev/net/tun"), "显式传入的 TUN fd 没有被继承：\n%s", out)
}
