package route

import (
	"testing"

	"github.com/metacubex/mihomo/component/selfports"
)

func TestSelfControllerPorts(t *testing.T) {
	noteSelfControllerPorts(&Config{Addr: "127.0.0.1:19090", TLSAddr: ":19443", UnixAddr: "/tmp/mihomo.sock"})
	if !selfports.Contains(19090) || !selfports.Contains(19443) {
		t.Fatalf("控制接口的端口应该登记上：19090=%v 19443=%v", selfports.Contains(19090), selfports.Contains(19443))
	}
	// 关掉控制接口：跟着清掉
	noteSelfControllerPorts(&Config{})
	if selfports.Contains(19090) || selfports.Contains(19443) {
		t.Fatal("控制接口关掉之后端口还登记着")
	}
}
