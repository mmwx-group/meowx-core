package panelrt

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/entryoverride"
)

// 管理员自选入口（miaomiaowuC/Design/entry-pick.md）：线上格式 → 候选；同 rev probe 补字段不回执；
// 回退经通知回调交出 entry_pin_released；探测直连、并发、2 秒超时。

func adminFailover(rev int64, reason string, cHealthy bool) map[string]any {
	return map[string]any{"type": "entry_failover", "domain": "hk-entry.example.com", "healthyIPs": []string{"203.0.113.11"},
		"chainId": 7, "rev": rev, "reason": reason, "ports": []int{50520}, "names": map[string]string{"203.0.113.11": "香港入口 A"},
		"group": "香港入口组", "strategy": "lowest_latency",
		"candidates": []any{
			map[string]any{"ip": "203.0.113.11", "name": "香港入口 A", "healthy": true, "exitMs": 38},
			map[string]any{"ip": "203.0.113.12", "name": "香港入口 B", "healthy": true, "exitMs": 52},
			map[string]any{"ip": "198.51.100.7", "name": "深圳入口 C", "healthy": cHealthy, "exitMs": 31},
			map[string]any{"ip": "198.51.100.9", "name": "广州入口 D", "healthy": false},
		}}
}

func TestRealtimeEntryPick(t *testing.T) {
	setup(t, "hk-entry.example.com:50520")
	var mu sync.Mutex
	var events []NoticeEvent
	SetNoticeCallback(func(ev NoticeEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	t.Cleanup(func() { SetNoticeCallback(nil) })
	released := func() []NoticeEvent {
		mu.Lock()
		defer mu.Unlock()
		var out []NoticeEvent
		for _, ev := range events {
			if ev.Kind == "entry_pin_released" {
				out = append(out, ev)
			}
		}
		return out
	}

	p := newFakePanel(t)
	p.tokens["good"] = true
	step := make(chan struct{})
	p.onConnect = func(c *fakeWS) {
		_ = c.send(adminFailover(1794000123456, "failover", true))
		<-step
		_ = c.send(adminFailover(1794000123456, "probe", false))
	}
	if err := Configure([]Channel{{Base: p.base, Token: "good"}}, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "candidates", func() bool {
		v, ok := entryView("hk-entry.example.com")
		return ok && len(v.Candidates) == 4
	})
	v, _ := entryView("hk-entry.example.com")
	if v.Group != "香港入口组" || v.Strategy != "lowest_latency" || v.Candidates[3].Healthy || *v.Candidates[0].ExitMs != 38 {
		t.Fatalf("view = %+v", v)
	}
	if _, err := SetEntryPin(p.base, 7, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	if got := entryoverride.Lookup("hk-entry.example.com", 50520, 0); len(got) != 1 || got[0].String() != "198.51.100.7" {
		t.Fatalf("pinned lookup = %v", got)
	}
	data, _ := json.Marshal(Entries())
	if !strings.Contains(string(data), `"pinned":{"ip":"198.51.100.7"`) || !strings.Contains(string(data), `"candidates":[{"ip":"203.0.113.11","name":"香港入口 A","healthy":true,"exitMs":38}`) {
		t.Fatalf("entries JSON = %s", data)
	}
	close(step)
	waitFor(t, 3*time.Second, "pin released", func() bool { return len(released()) == 1 })
	ev := released()[0]
	if ev.ChainID != 7 || ev.IP != "198.51.100.7" || ev.Name != "深圳入口 C" || ev.Cause != "unhealthy" || ev.Group != "香港入口组" ||
		len(ev.Following) != 1 || ev.Following[0] != "香港入口 A" || ev.Base != NormalizeBaseMust(t, p.base) || ev.At == 0 {
		t.Fatalf("event = %+v", ev)
	}
	if got := entryoverride.Lookup("hk-entry.example.com", 50520, 0); len(got) != 1 || got[0].String() != "203.0.113.11" {
		t.Fatalf("after fallback = %v", got)
	}
	// 同 rev 的 probe 不回执：这个 rev 只在第一次换上时回过一次
	time.Sleep(150 * time.Millisecond)
	if _, up, _, _ := p.snapshot(); countUplink(up, "entry_ack", 7, 1794000123456) != 1 {
		t.Fatalf("probe must not ack: %d", countUplink(up, "entry_ack", 7, 1794000123456))
	}
	// 已经回退过：没有固定可删
	if ClearEntryPin("", 7) {
		t.Fatal("pin must already be gone")
	}
}

func TestParseCandidates(t *testing.T) {
	for _, raw := range []string{``, `null`, `{}`, `"x"`, `[]`, `[{"ip":"bad"}]`} {
		if got := parseCandidates(json.RawMessage(raw)); got != nil {
			t.Fatalf("parseCandidates(%q) = %v", raw, got)
		}
	}
	got := parseCandidates(json.RawMessage(`[{"ip":"[2001:db8::1]","healthy":true,"exitMs":"12"},{"ip":"::ffff:192.0.2.1","name":5,"healthy":"yes","exitMs":-3},{"name":"no ip"}]`))
	if len(got) != 2 || got[0].IP.String() != "2001:db8::1" || !got[0].Healthy || got[0].ExitMs != 12 ||
		got[1].IP.String() != "192.0.2.1" || got[1].Healthy || got[1].ExitMs != -1 || got[1].Name != "" {
		t.Fatalf("candidates = %+v", got)
	}
}

func TestProbeEntries(t *testing.T) {
	setup(t, "hk-entry.example.com:50520")
	entryoverride.Apply("https://panel.example.com", entryoverride.ScopeUser, entryoverride.OriginSnapshot, entryoverride.Update{
		Server: "hk-entry.example.com", IPs: parseIPs([]string{"203.0.113.11"}), Rev: 1, ChainID: 7, Ports: entryoverride.PortList(50520),
		Candidates: parseCandidates(json.RawMessage(`[{"ip":"203.0.113.11","healthy":true},{"ip":"198.51.100.7","healthy":true},{"ip":"198.51.100.8","healthy":true},{"ip":"198.51.100.9","healthy":false}]`))})
	old := probeDial
	t.Cleanup(func() { probeDial = old })
	var mu sync.Mutex
	var dialed []string
	probeDial = func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		switch {
		case strings.HasPrefix(addr, "203.0.113.11:"):
			time.Sleep(20 * time.Millisecond)
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		case strings.HasPrefix(addr, "198.51.100.7:"):
			<-ctx.Done() // 不回应：等到超时
			return nil, ctx.Err()
		default:
			return nil, errors.New("refused")
		}
	}
	start := time.Now()
	res, err := ProbeEntries(context.Background(), "", 7)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > ProbeTimeout+time.Second {
		t.Fatalf("probe not concurrent / no timeout: %s", took)
	}
	if len(res) != 3 || res[0].IP != "203.0.113.11" || res[0].Ms == nil || *res[0].Ms < 20 || res[1].Ms != nil || res[2].Ms != nil {
		data, _ := json.Marshal(res)
		t.Fatalf("results = %s", data)
	}
	if len(dialed) != 3 || !strings.HasSuffix(dialed[0], ":50520") {
		t.Fatalf("dialed = %v (unhealthy one must be skipped)", dialed)
	}
	data, _ := json.Marshal(res)
	if !strings.Contains(string(data), `{"ip":"198.51.100.7"}`) {
		t.Fatalf("timeout must omit ms: %s", data)
	}
	if _, err := ProbeEntries(context.Background(), "", 99); err == nil {
		t.Fatal("unknown chain must fail")
	}
}
