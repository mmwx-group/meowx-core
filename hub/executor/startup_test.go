package executor

import (
	"os"
	"path/filepath"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/tunnel"
)

// Record the actual Listen/Close calls without opening a host socket.
type startupListener struct {
	C.InboundListener
	listen func()
	close  func()
}

func (l *startupListener) Listen(C.Tunnel) error { l.listen(); return nil }
func (l *startupListener) Close() error          { l.close(); return nil }

func TestStartupListenerReadiness(t *testing.T) {
	home := t.TempDir()
	oldHome, oldStandalone := C.Path.HomeDir(), StandaloneInbound
	t.Cleanup(func() {
		listener.PatchInboundListeners(nil, tunnel.Tunnel, true)
		tunnel.OnSuspend()
		StandaloneInbound = oldStandalone
		C.SetHomeDir(oldHome)
	})
	C.SetHomeDir(home)
	if err := os.WriteFile(filepath.Join(home, "startup.yaml"), []byte("payload:\n  - ready.invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseWithBytes([]byte("profile: {store-selected: false, store-fake-ip: false}\n" +
		"rule-providers:\n  startup: {type: file, behavior: domain, path: ./startup.yaml}\n" +
		"rules: [\"MATCH,DIRECT\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	provider := cfg.RuleProviders["startup"]
	if provider.Count() != 0 {
		t.Fatal("expected an unloaded provider")
	}
	opened, closed := 0, 0
	probe := &startupListener{
		listen: func() {
			opened++
			if tunnel.Status() != tunnel.Running || provider.Count() != 1 {
				t.Errorf("listen before readiness: status=%s rules=%d", tunnel.Status(), provider.Count())
			}
		},
		close: func() {
			closed++
			if tunnel.Status() == tunnel.Running {
				t.Error("removed listener still present when forwarding resumed")
			}
		},
	}
	cfg.Listeners = map[string]C.InboundListener{"startup": probe}
	StandaloneInbound = true
	tunnel.OnSuspend()
	ApplyConfig(cfg, true)
	if opened != 1 || closed != 0 || tunnel.Status() != tunnel.Running {
		t.Fatalf("unexpected startup: opened=%d closed=%d status=%s", opened, closed, tunnel.Status())
	}

	cfg.Listeners = nil
	ApplyConfig(cfg, false)
	if closed != 1 || tunnel.Status() != tunnel.Running {
		t.Fatalf("unexpected reload: closed=%d status=%s", closed, tunnel.Status())
	}

	StandaloneInbound = false
	tunnel.OnSuspend()
	cfg.Listeners = map[string]C.InboundListener{"startup": probe}
	ApplyConfig(cfg, true)
	if opened != 1 {
		t.Fatal("embedded host owns its listeners")
	}
}
