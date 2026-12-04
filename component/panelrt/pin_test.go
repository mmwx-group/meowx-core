package panelrt

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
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

// 单独运行的外壳（OpenWrt / 飞牛）：固定的入口自动回退时经 hook 交出去——exec 追加 "entry_pin_released" 与 JSON 正文、
// 环境变量 MEOWX_EVENT / MEOWX_EVENT_JSON；url POST 同一份 JSON。不配 hook 时什么都不调。
func TestPinReleasedHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("exec hook test uses /bin/sh")
	}
	setup(t, "hk-entry.example.com:50520")
	out := filepath.Join(t.TempDir(), "hook.log")
	var mu sync.Mutex
	var posted []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		posted = append(posted, body)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	const base = "https://panel.example.com"
	apply := func(rev int64, cHealthy bool) {
		m := adminFailover(rev, "probe", cHealthy)
		data, _ := json.Marshal(m["candidates"])
		entryoverride.Apply(base, entryoverride.ScopeUser, entryoverride.OriginPush, entryoverride.Update{
			Server: "hk-entry.example.com", IPs: parseIPs([]string{"203.0.113.11"}), Rev: rev, ChainID: 7,
			Ports: entryoverride.PortList(50520), Names: map[string]string{"203.0.113.11": "香港入口 A"},
			Candidates: parseCandidates(data), Group: "香港入口组", Strategy: "lowest_latency"})
	}

	// 不配 hook：回退照常，什么都不调
	apply(1, true)
	if _, err := SetEntryPin(base, 7, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	apply(1, false)
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("exec hook ran without being configured")
	}

	hook := &Hook{
		Exec: []string{"/bin/sh", "-c", `printf '%s|%s|%s\n' "$1" "$MEOWX_EVENT" "$2" >> "` + out + `"`, "meowx-hook"},
		URL:  srv.URL + "/api/internal/subscription-changed",
	}
	subs.setHook(hook)
	t.Cleanup(func() { subs.setHook(nil) })
	apply(2, true)
	if _, err := SetEntryPin(base, 7, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	apply(2, false)

	waitFor(t, 3*time.Second, "exec hook", func() bool { data, _ := os.ReadFile(out); return strings.Count(string(data), "\n") == 1 })
	data, _ := os.ReadFile(out)
	parts := strings.SplitN(strings.TrimSpace(string(data)), "|", 3)
	if len(parts) != 3 || parts[0] != "entry_pin_released" || parts[1] != "entry_pin_released" {
		t.Fatalf("exec hook line = %q", data)
	}
	var execBody map[string]any
	if err := json.Unmarshal([]byte(parts[2]), &execBody); err != nil {
		t.Fatalf("exec hook json = %q: %v", parts[2], err)
	}
	waitFor(t, 3*time.Second, "url hook", func() bool { mu.Lock(); defer mu.Unlock(); return len(posted) == 1 })
	mu.Lock()
	body := posted[0]
	mu.Unlock()
	for _, b := range []map[string]any{execBody, body} {
		following, _ := b["following"].([]any)
		ips, _ := b["ips"].([]any)
		if b["kind"] != "entry_pin_released" || b["panel"] != base || b["chainId"] != float64(7) || b["ip"] != "198.51.100.7" ||
			b["name"] != "深圳入口 C" || b["group"] != "香港入口组" || b["reason"] != "unhealthy" ||
			len(following) != 1 || following[0] != "香港入口 A" || len(ips) != 1 || ips[0] != "203.0.113.11" || b["at"] == nil {
			t.Fatalf("hook body = %+v", b)
		}
		if _, ok := b["key"]; ok {
			t.Fatalf("pin hook must not carry a subscription key: %+v", b)
		}
	}
}

// 探测时：这条链来自已登录的通道 → 经加密 RPC 拉一次 entry-state，按同 rev 补字段换上最新的到出口延迟，回包每项带 exitMs。
// 拉不到（旧主控 404）照样回探测结果，exitMs 用记录里现有的。
func TestProbeEntriesPullsExitMs(t *testing.T) {
	setup(t, "hk-entry.example.com:50520")
	old := probeDial
	t.Cleanup(func() { probeDial = old })
	probeDial = func(ctx context.Context, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}
	p := newFakePanel(t)
	p.tokens["admin"] = true
	p.onConnect = func(c *fakeWS) { _ = c.send(adminFailover(1794000123456, "failover", true)) }
	if err := Configure([]Channel{{Base: p.base, Token: "admin"}}, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "candidates", func() bool { v, ok := entryView("hk-entry.example.com"); return ok && len(v.Candidates) == 4 })

	// 旧主控（拉取接口 404）：用记录里的 38 / 52 / 31
	res, err := ProbeEntries(context.Background(), "", 7)
	if err != nil || len(res) != 3 || res[0].Ms == nil || res[0].ExitMs == nil || *res[0].ExitMs != 38 || *res[2].ExitMs != 31 {
		data, _ := json.Marshal(res)
		t.Fatalf("probe without entry-state = %s %v", data, err)
	}

	// 主控有拉取接口：同一个 rev，到出口延迟变了
	p.mu.Lock()
	p.entryState = map[string]any{"ready": true, "entries": []any{map[string]any{
		"server": "hk-entry.example.com", "chainId": 7, "ips": []string{"203.0.113.11"}, "rev": int64(1794000123456), "ports": []int{50520},
		"candidates": []any{
			map[string]any{"ip": "203.0.113.11", "name": "香港入口 A", "healthy": true, "exitMs": 40},
			map[string]any{"ip": "203.0.113.12", "name": "香港入口 B", "healthy": true},
			map[string]any{"ip": "198.51.100.7", "name": "深圳入口 C", "healthy": true, "exitMs": 25},
			map[string]any{"ip": "198.51.100.9", "name": "广州入口 D", "healthy": false},
		}}}}
	before := len(p.rpcAuths)
	p.mu.Unlock()
	res, err = ProbeEntries(context.Background(), p.base, 7)
	if err != nil || len(res) != 3 || *res[0].ExitMs != 40 || res[1].ExitMs != nil || *res[2].ExitMs != 25 {
		data, _ := json.Marshal(res)
		t.Fatalf("probe with entry-state = %s %v", data, err)
	}
	p.mu.Lock()
	calls := p.rpcAuths[before:]
	p.mu.Unlock()
	if len(calls) != 1 || calls[0]["path"] != "/user/forward/entry-state" || calls[0]["token"] != "admin" {
		t.Fatalf("rpc calls = %+v", calls)
	}
	data, _ := json.Marshal(res)
	if !strings.Contains(string(data), `{"ip":"198.51.100.7","ms":`) || !strings.Contains(string(data), `"exitMs":25}`) {
		t.Fatalf("probe JSON = %s", data)
	}
}
