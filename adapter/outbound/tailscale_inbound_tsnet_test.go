//go:build with_gvisor && !no_tailscale

package outbound

import (
	"testing"

	"github.com/metacubex/mihomo/common/structure"
	C "github.com/metacubex/mihomo/constant"
)

// 配置键 accept-inbound：缺省关；开着才把入站转接挂到 tsnet 上（只登记回调，不启动、不联网），关闭出站时撤掉
func TestTailscaleAcceptInboundOption(t *testing.T) {
	oldHome := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	defer C.SetHomeDir(oldHome)

	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	build := func(mapping map[string]any) *Tailscale {
		t.Helper()
		option := &TailscaleOption{}
		if err := decoder.Decode(mapping, option); err != nil {
			t.Fatal(err)
		}
		out, err := NewTailscale(*option)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	off := build(map[string]any{"name": "喵窝-关", "type": "tailscale", "state-dir": "mesh-off"})
	if off.option.AcceptInbound || off.unregisterInbound != nil {
		t.Fatal("没写 accept-inbound 时不该开入站转接")
	}
	if err := off.Close(); err != nil {
		t.Fatal(err)
	}

	on := build(map[string]any{"name": "喵窝-开", "type": "tailscale", "state-dir": "mesh-on", "accept-inbound": true})
	if !on.option.AcceptInbound || on.unregisterInbound == nil {
		t.Fatal("accept-inbound: true 应该登记入站转接")
	}
	if on.serverStarted {
		t.Fatal("登记入站转接不该启动 tsnet")
	}
	if err := on.Close(); err != nil {
		t.Fatal(err)
	}
}
