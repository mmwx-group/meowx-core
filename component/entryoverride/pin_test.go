package entryoverride

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// 管理员自选入口（miaomiaowuC/Design/entry-pick.md §2 / §6 内核要点）。

const pinKeyHost = "hk-entry.example.com"

func cands(list ...Candidate) []Candidate { return list }

func cand(ip, name string, healthy bool, exit int) Candidate {
	return Candidate{IP: netip.MustParseAddr(ip), Name: name, Healthy: healthy, ExitMs: exit}
}

// adminUpdate 管理员连接收到的一条：发布集合 A、B，候选 A、B、C（健康）、D（异常）。
func adminUpdate(rev int64) Update {
	return Update{Server: pinKeyHost, IPs: ips("203.0.113.11", "203.0.113.12"), Rev: rev, ChainID: 7, Ports: PortList(50520),
		Names: map[string]string{"203.0.113.11": "香港入口 A", "203.0.113.12": "香港入口 B"},
		Group: "香港入口组", Strategy: "lowest_latency",
		Candidates: cands(cand("203.0.113.11", "香港入口 A", true, 38), cand("203.0.113.12", "香港入口 B", true, 52),
			cand("198.51.100.7", "深圳入口 C", true, 31), cand("198.51.100.9", "广州入口 D", false, -1))}
}

func collectReleases(t *testing.T) func() []PinRelease {
	t.Helper()
	var mu sync.Mutex
	var got []PinRelease
	SetPinReleaseHandler(func(r PinRelease) {
		mu.Lock()
		got = append(got, r)
		mu.Unlock()
	})
	t.Cleanup(func() { SetPinReleaseHandler(nil) })
	return func() []PinRelease {
		mu.Lock()
		defer mu.Unlock()
		return append([]PinRelease(nil), got...)
	}
}

func TestPinLookupOnlyPinnedIP(t *testing.T) {
	reset(t)
	Apply(src, ScopeUser, OriginSnapshot, adminUpdate(100))
	if _, err := SetPin("", 7, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if got := Lookup(pinKeyHost, 50520, 0); len(got) != 1 || got[0].String() != "198.51.100.7" {
			t.Fatalf("pinned lookup = %v", got)
		}
	}
	// 端口不在入口端口里的直连节点不受影响
	if got := Lookup(pinKeyHost, 443, 0); got != nil {
		t.Fatalf("direct node lookup = %v", got)
	}
	// 要的地址族不合（v6）：照旧主控的集合（这里没有 v6 → nil）
	if got := Lookup(pinKeyHost, 50520, 6); got != nil {
		t.Fatalf("family 6 = %v", got)
	}
	v := viewOf(t, pinKeyHost)
	if v.Pinned == nil || v.Pinned.IP != "198.51.100.7" || len(v.Candidates) != 4 || v.Group != "香港入口组" || v.Strategy != "lowest_latency" {
		t.Fatalf("view = %+v", v)
	}
	if v.Candidates[3].Healthy || v.Candidates[3].ExitMs != nil || *v.Candidates[2].ExitMs != 31 {
		t.Fatalf("candidates = %+v", v.Candidates)
	}
	// 恢复跟随主控：马上回到主控的集合
	if !ClearPin("", 7) || ClearPin("", 7) {
		t.Fatal("clear pin")
	}
	if got := Lookup(pinKeyHost, 50520, 0); !sameSet(got, "203.0.113.11", "203.0.113.12") {
		t.Fatalf("after clear = %v", got)
	}
	if v := viewOf(t, pinKeyHost); v.Pinned != nil {
		t.Fatalf("pinned after clear = %+v", v.Pinned)
	}
}

func TestSetPinRejects(t *testing.T) {
	reset(t)
	// 普通用户的记录（没有候选）
	Apply(src, ScopeUser, OriginSnapshot, Update{Server: "plain.test", IPs: ips("192.0.2.1", "192.0.2.2"), Rev: 1, ChainID: 9})
	if _, err := SetPin(src, 9, "192.0.2.1"); !errors.Is(err, ErrNoCandidates) {
		t.Fatalf("no candidates: %v", err)
	}
	Apply(src, ScopeUser, OriginSnapshot, adminUpdate(100))
	cases := map[string]error{"198.51.100.9": ErrUnhealthy, "192.0.2.77": ErrNotCandidate, "not-an-ip": ErrNotCandidate}
	for ip, want := range cases {
		if _, err := SetPin(src, 7, ip); !errors.Is(err, want) {
			t.Fatalf("%s: %v", ip, err)
		}
	}
	if _, err := SetPin(src, 99, "198.51.100.7"); !errors.Is(err, ErrNoChain) {
		t.Fatalf("no chain: %v", err)
	}
	// 两个主控都有 chain 7：不写 source 时不知道是哪个
	other := adminUpdate(100)
	other.Server = "other.test"
	Apply("https://panel2.example.com", ScopeUser, OriginSnapshot, other)
	if _, err := SetPin("", 7, "198.51.100.7"); !errors.Is(err, ErrAmbiguousLink) {
		t.Fatalf("ambiguous: %v", err)
	}
	if _, err := SetPin(src, 7, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
}

func TestPinFallbackUnhealthyOnce(t *testing.T) {
	reset(t)
	got := collectReleases(t)
	Apply(src, ScopeUser, OriginSnapshot, adminUpdate(100))
	if _, err := SetPin(src, 7, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	// 同 rev、reason probe：只是 C 变异常
	u := adminUpdate(100)
	u.Reason = "probe"
	u.Candidates[2].Healthy = false
	if r := Apply(src, ScopeUser, OriginPush, u); r.Applied {
		t.Fatalf("same-rev probe must not apply: %+v", r)
	}
	rel := got()
	if len(rel) != 1 || rel[0].Cause != PinCauseUnhealthy || rel[0].IP != "198.51.100.7" || rel[0].Name != "深圳入口 C" ||
		rel[0].Group != "香港入口组" || strings.Join(rel[0].Following, ",") != "香港入口 A,香港入口 B" || rel[0].ChainID != 7 {
		t.Fatalf("release = %+v", rel)
	}
	if got := Lookup(pinKeyHost, 50520, 0); !sameSet(got, "203.0.113.11", "203.0.113.12") {
		t.Fatalf("after fallback = %v", got)
	}
	// 之后再来更新（含 C 恢复健康）：不再回退、也不自动固定回去
	Apply(src, ScopeUser, OriginPush, adminUpdate(200))
	if len(got()) != 1 {
		t.Fatalf("released more than once: %+v", got())
	}
	if v := viewOf(t, pinKeyHost); v.Pinned != nil {
		t.Fatal("must not re-pin after recovery")
	}
}

func TestPinFallbackRemovedAndDeleted(t *testing.T) {
	reset(t)
	got := collectReleases(t)
	Apply(src, ScopeUser, OriginSnapshot, adminUpdate(100))
	SetPin(src, 7, "198.51.100.7")
	// 新 rev 的候选里没有 C 了：已移出入口组
	u := adminUpdate(200)
	u.Candidates = u.Candidates[:2]
	Apply(src, ScopeUser, OriginPush, u)
	if rel := got(); len(rel) != 1 || rel[0].Cause != PinCauseRemoved {
		t.Fatalf("removed: %+v", rel)
	}
	// 新 rev 没带候选（不再是管理员连接）也算移出
	Apply(src, ScopeUser, OriginPush, adminUpdate(300))
	SetPin(src, 7, "203.0.113.12")
	Apply(src, ScopeUser, OriginPush, Update{Server: pinKeyHost, IPs: ips("203.0.113.11"), Rev: 400, ChainID: 7, Ports: PortList(50520)})
	if rel := got(); len(rel) != 2 || rel[1].Cause != PinCauseRemoved || rel[1].Following[0] != "203.0.113.11" {
		t.Fatalf("no candidates: %+v", rel)
	}
	// 链没了：ready 快照里没有它
	Apply(src, ScopeUser, OriginPush, adminUpdate(500))
	SetPin(src, 7, "198.51.100.7")
	ApplySnapshot(src, ScopeUser, OriginSnapshot, false, time.Now().Add(time.Second), nil) // ready:false 不清
	if len(got()) != 2 {
		t.Fatalf("ready:false must not release: %+v", got())
	}
	ApplySnapshot(src, ScopeUser, OriginSnapshot, true, time.Now().Add(time.Second), nil)
	if rel := got(); len(rel) != 3 || rel[2].Cause != PinCauseDeleted || rel[2].Name != "深圳入口 C" || len(rel[2].Following) != 0 {
		t.Fatalf("deleted: %+v", rel)
	}
}

func TestPinPersistenceAndClear(t *testing.T) {
	path := reset(t)
	got := collectReleases(t)
	Apply(src, ScopeUser, OriginSnapshot, adminUpdate(100))
	if _, err := SetPin(src, 7, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(path), "entry-pins.json"))
	if err != nil || !strings.Contains(string(data), `"panel": "`+src+`"`) || !strings.Contains(string(data), `"ip": "198.51.100.7"`) {
		t.Fatalf("pins file = %s (%v)", data, err)
	}
	// 换一份再读回来：固定与候选都还在
	if err := Load(filepath.Join(t.TempDir(), "other.json")); err != nil {
		t.Fatal(err)
	}
	if err := Load(path); err != nil {
		t.Fatal(err)
	}
	if got := Lookup(pinKeyHost, 50520, 0); len(got) != 1 || got[0].String() != "198.51.100.7" {
		t.Fatalf("after reload = %v", got)
	}
	if v := viewOf(t, pinKeyHost); len(v.Candidates) != 4 || v.Strategy != "lowest_latency" {
		t.Fatalf("view after reload = %+v", v)
	}
	// 退出登录：覆盖与固定一起清，不算回退
	ClearSource(src)
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "entry-pins.json")); !os.IsNotExist(err) {
		t.Fatalf("pins file after clear: %v", err)
	}
	Apply(src, ScopeUser, OriginSnapshot, adminUpdate(200))
	if v := viewOf(t, pinKeyHost); v.Pinned != nil || len(got()) != 0 {
		t.Fatalf("pin must be gone silently: %+v %+v", v.Pinned, got())
	}
	// 记录过期：固定跟着清，不提醒
	SetPin(src, 7, "198.51.100.7")
	base := time.Now()
	now = func() time.Time { return base.Add(ExpireAfter + time.Hour) }
	Apply("https://elsewhere.test", ScopeUser, OriginPush, Update{Server: "x.test", IPs: ips("192.0.2.9"), Rev: 1})
	if len(got()) != 0 {
		t.Fatalf("expiry must be silent: %+v", got())
	}
	tbl.mu.Lock()
	n := len(tbl.pins)
	tbl.mu.Unlock()
	if n != 0 {
		t.Fatalf("pins after expiry = %d", n)
	}
}

// 普通用户的记录：JSON 里不出现新字段（OpenWrt / 飞牛读 /meowx/entries 照旧）
func TestViewOmitsPickFieldsForPlainUsers(t *testing.T) {
	reset(t)
	Apply(src, ScopeUser, OriginSnapshot, Update{Server: "plain.test", IPs: ips("192.0.2.1"), Rev: 1, ChainID: 9})
	data, _ := json.Marshal(viewOf(t, "plain.test"))
	for _, k := range []string{"candidates", "group", "strategy", "pinned"} {
		if containsKey(t, data, k) {
			t.Fatalf("plain view has %s: %s", k, data)
		}
	}
	for _, k := range []string{"server", "ips", "rev", "chainId", "source", "updatedAt", "confirmedAt", "active", "nodes"} {
		if !containsKey(t, data, k) {
			t.Fatalf("plain view lacks %s: %s", k, data)
		}
	}
}

func TestProbeTargets(t *testing.T) {
	reset(t)
	Apply(src, ScopeUser, OriginSnapshot, adminUpdate(100))
	source, list, err := ProbeTargets("", 7)
	if err != nil || source != src || len(list) != 3 || list[0].Port != 50520 || list[2].IP.String() != "198.51.100.7" {
		t.Fatalf("targets = %s %+v %v", source, list, err)
	}
	if m := ChainExitMs(src, 7); len(m) != 3 || m["198.51.100.7"] != 31 {
		t.Fatalf("exit ms = %v", m)
	}
	// 主控没给端口：用当前配置里这个 server 的节点端口
	u := adminUpdate(200)
	u.Ports = Ports{}
	Apply(src, ScopeUser, OriginPush, u)
	SetServerSource(func() []Server { return []Server{{Host: pinKeyHost, Port: 443}} })
	if _, list, err := ProbeTargets(src, 7); err != nil || list[0].Port != 443 {
		t.Fatalf("node port = %+v %v", list, err)
	}
	Apply(src, ScopeUser, OriginSnapshot, Update{Server: "plain.test", IPs: ips("192.0.2.1"), Rev: 1, ChainID: 9})
	if _, _, err := ProbeTargets(src, 9); !errors.Is(err, ErrNoCandidates) {
		t.Fatalf("plain: %v", err)
	}
}
