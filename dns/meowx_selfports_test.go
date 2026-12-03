package dns

import (
	"testing"

	"github.com/metacubex/mihomo/component/selfports"
)

func TestSelfListenPort(t *testing.T) {
	old := address
	defer func() {
		address = old
		noteSelfListenPort()
	}()
	address = "0.0.0.0:11053"
	noteSelfListenPort()
	if !selfports.Contains(11053) {
		t.Fatal("DNS 监听端口应该登记上")
	}
	address = ""
	noteSelfListenPort()
	if selfports.Contains(11053) {
		t.Fatal("DNS 监听关掉之后端口还登记着")
	}
}
