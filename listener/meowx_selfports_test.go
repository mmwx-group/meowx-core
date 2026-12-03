package listener

import (
	"net"
	"testing"

	"github.com/metacubex/mihomo/component/selfports"
	"github.com/metacubex/mihomo/listener/mixed"
)

func TestSelfListenPorts(t *testing.T) {
	if ports := selfListenPorts(); len(ports) != 0 {
		t.Fatalf("没有监听器时应该是空的：%v", ports)
	}
	l, err := mixed.New("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	mixedMux.Lock()
	mixedListener = l
	mixedMux.Unlock()
	defer func() {
		mixedMux.Lock()
		mixedListener = nil
		mixedMux.Unlock()
		_ = l.Close()
	}()
	_, portStr, _ := net.SplitHostPort(l.Address())
	ports := selfports.PortsOf("127.0.0.1:" + portStr)
	if len(ports) != 1 || !selfports.Contains(ports[0]) {
		t.Fatalf("混合端口 %s 应该登记上（现有 %v）", portStr, selfListenPorts())
	}
}
