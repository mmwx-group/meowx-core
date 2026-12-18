package main

// 主控下发的 po0 在本机修改（规格 miaomiaowuC/Design/po0-panel-override.md）的单元测试。只用假 token。
// 跑法同 meowx_ggy_test.go：go test -c -tags with_gvisor -o meowx.test . && ./meowx.test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	po0PanelTokenA = "pgnfw_PANELtokenAAAA1111"
	po0PanelTokenB = "pgnfw_PANELtokenBBBB2222"
	po0LocalToken  = "pgnfw_LOCALtokenCCCC3333"
)

func po0IntPtr(n int) *int { return &n }

func TestPo0PanelKey(t *testing.T) {
	if got := po0PanelKey(po0PanelHost("https://Panel.Example.com:8443"), 12, "https://x/api/firewall/t/add"); got != "panel.example.com#12" {
		t.Errorf("key = %q", got)
	}
	// server_id 缺失 / 为 0：退回 url
	if got := po0PanelKey("panel.example.com", 0, "https://1.2.3.4:9443/api/firewall/t/add?slot=2"); got != "panel.example.com#url:https://1.2.3.4:9443/api/firewall/t/add?slot=2" {
		t.Errorf("key = %q", got)
	}
	if got := po0PanelHost("https://[2001:DB8::1]:8443"); got != "2001:db8::1" {
		t.Errorf("host = %q", got)
	}
}

func TestPo0ParsePanelServers(t *testing.T) {
	var servers []any
	_ = json.Unmarshal([]byte(`[
		{"server_id": 7, "name": " 香港 po0 ", "ip": "203.0.113.7", "address": "fw.example.com:8443", "token": "`+po0PanelTokenA+`", "slot": 3,
		 "url": "https://fw.example.com:8443/api/firewall/`+po0PanelTokenA+`/add?slot=3"},
		{"name": "老主控", "url": "https://203.0.113.8/api/firewall/`+po0PanelTokenB+`/add?slot=1"},
		{"server_id": 9, "name": "没有 url"},
		{"server_id": "10", "token": "`+po0PanelTokenB+`", "slot": null, "url": "https://203.0.113.10/api/firewall/`+po0PanelTokenB+`/add"}
	]`), &servers)
	list := po0ParsePanelServers(servers, "panel.example.com")
	if len(list) != 3 {
		t.Fatalf("list = %+v", list)
	}
	a := list[0]
	if a.Key != "panel.example.com#7" || a.ServerID != 7 || a.Name != "香港 po0" || a.Address != "fw.example.com:8443" ||
		a.Token != po0PanelTokenA || a.Slot == nil || *a.Slot != 3 {
		t.Errorf("a = %+v", a)
	}
	// 老主控只给 name / url：token 与槽位从 url 里取，键退回 url
	b := list[1]
	if b.Key != "panel.example.com#url:"+b.URL || b.Token != po0PanelTokenB || b.Slot == nil || *b.Slot != 1 {
		t.Errorf("b = %+v", b)
	}
	c := list[2]
	if c.Key != "panel.example.com#10" || c.Slot != nil {
		t.Errorf("c = %+v", c)
	}
}

func TestPo0EffectiveURL(t *testing.T) {
	// 主控的 url 故意写成与本机拼法不同的样子（大写主机、多余的查询参数）：没改地址 / token / 槽位时必须原样用
	s := po0PanelServer{Key: "p#1", Token: po0PanelTokenA, Slot: po0IntPtr(3),
		URL: "https://FW.Example.com:8443/api/firewall/" + po0PanelTokenA + "/add?slot=3&src=panel"}
	on, off := true, false
	cases := []struct {
		name string
		o    *po0Override
		want string
	}{
		{"no override", nil, s.URL},
		{"enabled only", &po0Override{Enabled: &on}, s.URL},
		{"disabled", &po0Override{Enabled: &off}, ""},
		{"disabled wins over address", &po0Override{Address: "1.2.3.4", Enabled: &off}, ""},
		{"address", &po0Override{Address: "1.2.3.4:9443"}, "https://1.2.3.4:9443/api/firewall/" + po0PanelTokenA + "/add?slot=3"},
		{"token", &po0Override{Token: po0LocalToken}, "https://fw.example.com:8443/api/firewall/" + po0LocalToken + "/add?slot=3"},
		{"slot", &po0Override{Slot: po0IntPtr(0)}, "https://fw.example.com:8443/api/firewall/" + po0PanelTokenA + "/add?slot=0"},
		{"slot -1 = no slot", &po0Override{Slot: po0IntPtr(po0NoSlot)}, "https://fw.example.com:8443/api/firewall/" + po0PanelTokenA + "/add"},
		{"ipv6 address", &po0Override{Address: "[2001:db8::9]:443", Slot: po0IntPtr(po0NoSlot)}, "https://[2001:db8::9]:443/api/firewall/" + po0PanelTokenA + "/add"},
	}
	for _, c := range cases {
		if got := po0EffectiveURL(s, c.o); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// 主控没给槽位、本机加一个
	s2 := po0PanelServer{Key: "p#2", Token: po0PanelTokenB, URL: "https://203.0.113.8/api/firewall/" + po0PanelTokenB + "/add"}
	if got := po0EffectiveURL(s2, &po0Override{Slot: po0IntPtr(5)}); got != s2.URL+"?slot=5" {
		t.Errorf("add slot: %q", got)
	}
}

func TestPo0BuildOverride(t *testing.T) {
	s := po0PanelServer{Key: "p#1", Token: po0PanelTokenA, Slot: po0IntPtr(3),
		URL: "https://fw.example.com:8443/api/firewall/" + po0PanelTokenA + "/add?slot=3"}
	build := func(cur *po0Override, fields ...string) *po0Override {
		t.Helper()
		o, err := po0BuildOverride(s, cur, fields)
		if err != nil {
			t.Fatalf("%v: %v", fields, err)
		}
		return o
	}
	// 与主控相同（写法不同但规范化后一样）的字段不记：全都相同 = 没有覆盖
	if o := build(nil, "address=HTTPS://FW.example.com:08443/", "token="+po0PanelTokenA, "slot=3", "enabled=1"); o != nil {
		t.Fatalf("same as panel: %+v", o)
	}
	// 只关掉
	o := build(nil, "enabled=0")
	if o == nil || o.Address != "" || o.Token != "" || o.Slot != nil || o.Enabled == nil || *o.Enabled {
		t.Fatalf("disable: %+v", o)
	}
	// 关着时改地址：开关保持关着（没给的字段保持当前有效值）
	o = build(o, "address=1.2.3.4")
	if o.Address != "1.2.3.4" || !o.disabled() || o.changesEndpoint() == false {
		t.Fatalf("address while off: %+v", o)
	}
	// 重新打开：地址修改还在
	o = build(o, "enabled=1")
	if o.Address != "1.2.3.4" || o.Enabled != nil {
		t.Fatalf("re-enable: %+v", o)
	}
	// token 留空 = 不改；去掉槽位 = -1
	o = build(o, "address=1.2.3.4", "token=", "slot=")
	if o.Token != "" || o.Slot == nil || *o.Slot != po0NoSlot {
		t.Fatalf("clear slot: %+v", o)
	}
	o = build(o, "token="+po0LocalToken, "slot=none")
	if o.Token != po0LocalToken || *o.Slot != po0NoSlot {
		t.Fatalf("token: %+v", o)
	}
	// 改回主控的值：对应字段跟着消失，全都改回 = 没有覆盖
	o = build(o, "slot=3")
	if o.Slot != nil || o.Token != po0LocalToken {
		t.Fatalf("slot back: %+v", o)
	}
	if o = build(o, "address=fw.example.com:8443", "token="+po0PanelTokenA); o != nil {
		t.Fatalf("all back: %+v", o)
	}

	bad := [][]string{
		{"address="},
		{"address=1.2.3.4/path"},
		{"address=01.2.3.4"},
		{"address=fw.example.com:0"},
		{"token=pgnfw_ab"},
		{"token=" + po0LocalToken + "@2"}, // 槽位单独填
		{"token=ctecsfw_abcdefgh"},
		{"slot=100"},
		{"slot=-2"},
		{"slot=1.5"},
		{"slot=+3"},
		{"enabled=yes"},
		{"color=red"},
		{"address"},
	}
	for _, f := range bad {
		if o, err := po0BuildOverride(s, nil, f); err == nil {
			t.Errorf("%v should be rejected, got %+v", f, o)
		}
	}
	// 主控没给 token、url 里也认不出来：只改地址拼不出上报地址
	odd := po0PanelServer{Key: "p#2", URL: "https://203.0.113.8/whitelist/add"}
	if _, err := po0BuildOverride(odd, nil, []string{"address=1.2.3.4"}); err == nil {
		t.Error("address without token should be rejected")
	}
	if o, err := po0BuildOverride(odd, nil, []string{"address=1.2.3.4", "token=" + po0LocalToken}); err != nil || po0EffectiveURL(odd, o) != "https://1.2.3.4/api/firewall/"+po0LocalToken+"/add" {
		t.Errorf("with token: %+v %v", o, err)
	}
}

// 合并：主控那几台在前（按有效地址）、自己添加的在后，按上报地址去重；本机关掉的那台不报；总开关关着什么都不报
func TestPo0ReportURLsWithOverrides(t *testing.T) {
	off := false
	po := &po0State{
		Enabled: true,
		Panel: []po0PanelServer{
			{Key: "p#1", Token: po0PanelTokenA, URL: "https://203.0.113.1/api/firewall/" + po0PanelTokenA + "/add"},
			{Key: "p#2", Token: po0PanelTokenB, Slot: po0IntPtr(1), URL: "https://203.0.113.2/api/firewall/" + po0PanelTokenB + "/add?slot=1"},
			{Key: "p#3", Token: po0PanelTokenB, URL: "https://203.0.113.3/api/firewall/" + po0PanelTokenB + "/add"},
			{Name: "老条目", URL: "https://203.0.113.4/api/firewall/" + po0PanelTokenA + "/add"},
		},
		Custom: []po0Custom{
			{Address: "198.51.100.1", Token: po0LocalToken},
			{Address: "203.0.113.1", Token: po0PanelTokenA}, // 与主控第一台相同：去重
		},
		PanelOverrides: map[string]po0Override{
			"p#2":     {Slot: po0IntPtr(po0NoSlot), Address: "198.51.100.1", Token: po0LocalToken}, // 改成与自定义第一条相同：去重，主控这台排前面
			"p#3":     {Enabled: &off},
			"other#1": {Address: "192.0.2.1"}, // 主控不再下发的那台：覆盖留着，不报
		},
	}
	got := po.reportURLs()
	want := []string{
		"https://203.0.113.1/api/firewall/" + po0PanelTokenA + "/add",
		"https://198.51.100.1/api/firewall/" + po0LocalToken + "/add",
		"https://203.0.113.4/api/firewall/" + po0PanelTokenA + "/add",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	// 同一台 po0 不同 token 各报一次（去重按完整地址，不按主机）
	po.PanelOverrides = map[string]po0Override{"p#2": {Address: "203.0.113.1", Slot: po0IntPtr(po0NoSlot)}}
	got = po.reportURLs()
	if len(got) != 5 || got[1] != "https://203.0.113.1/api/firewall/"+po0PanelTokenB+"/add" {
		t.Fatalf("same host other token: %q", got)
	}
	po.Enabled = false
	if len(po.reportURLs()) != 0 {
		t.Fatal("总开关关着时不报")
	}
}

// 走 po0 子命令：panel-set / panel-reset 存进 po0.json、立刻生效（report_urls 跟着变）、该报时 report_now；
// 输出里只有脱敏的 token；退出登录不清覆盖，重新下发后照样套用
func TestPo0PanelSetCommand(t *testing.T) {
	dir := t.TempDir()
	savedState, savedResult, savedGGY, savedPanel := po0StatePath, po0ResultPath, ggyResultPath, panelStatePath
	defer func() {
		po0StatePath, po0ResultPath, ggyResultPath, panelStatePath = savedState, savedResult, savedGGY, savedPanel
	}()
	po0StatePath = filepath.Join(dir, "po0.json")
	po0ResultPath = filepath.Join(dir, "po0-results.json")
	ggyResultPath = filepath.Join(dir, "ggy.json")
	panelStatePath = filepath.Join(dir, "panel.json")

	panelURL := "https://fw.example.com:8443/api/firewall/" + po0PanelTokenA + "/add?slot=3"
	servers := []po0PanelServer{
		{Key: "panel.example.com#7", ServerID: 7, Name: "香港", Address: "fw.example.com:8443", Token: po0PanelTokenA, Slot: po0IntPtr(3), URL: panelURL},
		{Name: "老条目", URL: "https://203.0.113.4/api/firewall/" + po0PanelTokenB + "/add"},
	}
	po := &po0State{Enabled: true, Panel: servers}
	if err := po.save(); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) map[string]any {
		t.Helper()
		out, err := po0Main(args)
		if err != nil {
			t.Fatalf("po0 %v: %v", args, err)
		}
		data, _ := json.Marshal(out)
		for _, tok := range []string{po0PanelTokenA, po0PanelTokenB, po0LocalToken} {
			if strings.Contains(string(data), tok) {
				t.Fatalf("输出带出了完整 token：%s", data)
			}
		}
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		return m
	}
	row := func(m map[string]any, i int) map[string]any { return m["panel"].([]any)[i].(map[string]any) }
	saved := func() *po0State {
		t.Helper()
		p, err := loadPo0State()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	st := run("status")
	r := row(st, 0)
	if r["key"] != "panel.example.com#7" || r["host"] != "fw.example.com:8443" || r["slot"] != float64(3) || r["enabled"] != true ||
		r["modified"] != false || r["token"] != "pgnfw_••••1111@3" || r["override"] != nil {
		t.Fatalf("row = %v", r)
	}
	origin := r["origin"].(map[string]any)
	if origin["address"] != "fw.example.com:8443" || origin["token"] != "pgnfw_••••1111" || origin["slot"] != float64(3) {
		t.Fatalf("origin = %v", origin)
	}
	if _, ok := st["report_now"]; ok {
		t.Fatal("status 不带 report_now")
	}
	// 老条目没有键：不给编辑
	if old := row(st, 1); old["key"] != nil || old["origin"] != nil || old["host"] != "203.0.113.4" {
		t.Fatalf("legacy row = %v", old)
	}
	if !saved().panelLegacy() {
		t.Fatal("panelLegacy")
	}

	// 改地址 + token + 去掉槽位：立刻生效、该报
	st = run("panel-set", "panel.example.com#7", "address=1.2.3.4:9443", "token="+po0LocalToken, "slot=")
	r = row(st, 0)
	if st["report_now"] != true || r["modified"] != true || r["host"] != "1.2.3.4:9443" || r["slot"] != nil || r["token"] != "pgnfw_••••3333" {
		t.Fatalf("after set: %v / %v", st["report_now"], r)
	}
	ov := r["override"].(map[string]any)
	if ov["address"] != "1.2.3.4:9443" || ov["token"] != "pgnfw_••••3333" || ov["slot"] != float64(-1) || ov["enabled"] != nil {
		t.Fatalf("override = %v", ov)
	}
	newURL := "https://1.2.3.4:9443/api/firewall/" + po0LocalToken + "/add"
	if p := saved(); p.ReportURLs[0] != newURL || p.PanelOverrides["panel.example.com#7"].Token != po0LocalToken {
		t.Fatalf("saved = %+v", p)
	}
	// 文件里的覆盖：没给的字段不写（enabled 没写 = 跟随）
	data, _ := os.ReadFile(po0StatePath)
	if !strings.Contains(string(data), `"panel_overrides":{"panel.example.com#7":{"address":"1.2.3.4:9443","token":"`+po0LocalToken+`","slot":-1}}`) {
		t.Fatalf("po0.json = %s", data)
	}

	// 同样的值再提交一次：地址没变，不报
	if st = run("panel-set", "panel.example.com#7", "address=1.2.3.4:9443", "slot="); st["report_now"] != false {
		t.Fatal("没变不该报")
	}
	// 关掉这一台：不报、不加直连规则（report_urls 里没有），列表里照常显示、标已关闭
	st = run("panel-set", "panel.example.com#7", "enabled=0")
	r = row(st, 0)
	if st["report_now"] != false || r["enabled"] != false || r["modified"] != true || r["result"] != nil {
		t.Fatalf("disabled: %v / %v", st["report_now"], r)
	}
	if p := saved(); len(p.ReportURLs) != 1 || p.ReportURLs[0] == newURL {
		t.Fatalf("disabled report_urls = %v", p.ReportURLs)
	}
	// 重新打开：该报
	if st = run("panel-set", "panel.example.com#7", "enabled=1"); st["report_now"] != true {
		t.Fatal("重新启用该报")
	}

	// 退出登录（只清主控下发的列表）：覆盖留着；主控重新下发后照样套用
	t.Setenv("MEOWX_PANEL_STATE", panelStatePath)
	t.Setenv("MEOWX_PO0_STATE", po0StatePath)
	t.Setenv("MEOWX_PO0_RESULTS", po0ResultPath)
	stdout := os.Stdout
	os.Stdout, _ = os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	code := panelMain([]string{"logout"})
	os.Stdout = stdout
	if code != 0 {
		t.Fatalf("logout exit %d", code)
	}
	p := saved()
	if len(p.Panel) != 0 || len(p.PanelOverrides) != 1 || len(p.ReportURLs) != 0 {
		t.Fatalf("after logout: %+v", p)
	}
	if _, err := po0Main([]string{"panel-set", "panel.example.com#7", "enabled=0"}); err == nil {
		t.Fatal("列表里没有的键应该报错")
	}
	p.Panel = servers[:1]
	if err := p.save(); err != nil {
		t.Fatal(err)
	}
	if p = saved(); len(p.ReportURLs) != 1 || p.ReportURLs[0] != newURL {
		t.Fatalf("re-fetched: %v", p.ReportURLs)
	}

	// 校验不过：不保存
	if _, err := po0Main([]string{"panel-set", "panel.example.com#7", "slot=100"}); err == nil {
		t.Fatal("slot=100 should fail")
	}
	if saved().PanelOverrides["panel.example.com#7"].Slot == nil {
		t.Fatal("失败的修改不该动已存的覆盖")
	}

	// 恢复主控配置：删掉覆盖、回到主控的 url，地址变了所以该报
	st = run("panel-reset", "panel.example.com#7")
	r = row(st, 0)
	if st["report_now"] != true || r["modified"] != false || r["override"] != nil || r["host"] != "fw.example.com:8443" {
		t.Fatalf("reset: %v / %v", st["report_now"], r)
	}
	if p = saved(); len(p.PanelOverrides) != 0 || p.ReportURLs[0] != panelURL {
		t.Fatalf("after reset: %+v", p)
	}
	data, _ = os.ReadFile(po0StatePath)
	if strings.Contains(string(data), "panel_overrides") {
		t.Fatalf("没有覆盖时不写 panel_overrides：%s", data)
	}
	// 总开关关着：改了也不报
	p.Enabled = false
	_ = p.save()
	if out, err := po0Main([]string{"panel-set", "panel.example.com#7", "address=1.2.3.4"}); err != nil || out.(map[string]any)["report_now"] != false {
		t.Fatalf("总开关关着：%v %v", out, err)
	}
}

// 老版本的 po0.json（主控条目只有 name / url）照常读、照常报
func TestPo0LegacyPanelState(t *testing.T) {
	var po po0State
	legacy := `{"enabled":true,"panel":[{"name":"香港","url":"https://203.0.113.1/api/firewall/` + po0PanelTokenA + `/add?slot=2"}],"panel_fetched_at":1}`
	if err := json.Unmarshal([]byte(legacy), &po); err != nil {
		t.Fatal(err)
	}
	if !po.panelLegacy() || po.override(po.Panel[0].Key) != nil {
		t.Fatalf("%+v", po)
	}
	if got := po.reportURLs(); len(got) != 1 || got[0] != po.Panel[0].URL {
		t.Fatalf("report urls = %v", got)
	}
	row := po0PanelRow(po.Panel[0], nil)
	if row["token"] != "pgnfw_••••1111@2" || row["key"] != nil {
		t.Fatalf("row = %v", row)
	}
}

// 改自己添加的一条（po0 edit）：没给的字段不变、token 留空不改、槽位单独一栏（留空 = 去掉）；上报地址变了才 report_now；
// 与别的条目重复、缺地址 / serviceId、token 带 @ 都拒；输出只有脱敏的 token
func TestPo0EditCustomCommand(t *testing.T) {
	dir := t.TempDir()
	savedState, savedResult, savedGGY := po0StatePath, po0ResultPath, ggyResultPath
	defer func() { po0StatePath, po0ResultPath, ggyResultPath = savedState, savedResult, savedGGY }()
	po0StatePath = filepath.Join(dir, "po0.json")
	po0ResultPath = filepath.Join(dir, "po0-results.json")
	ggyResultPath = filepath.Join(dir, "ggy.json")

	run := func(args ...string) map[string]any {
		t.Helper()
		out, err := po0Main(args)
		if err != nil {
			t.Fatalf("po0 %v: %v", args, err)
		}
		data, _ := json.Marshal(out)
		for _, tok := range []string{po0PanelTokenA, po0PanelTokenB, po0LocalToken} {
			if strings.Contains(string(data), tok) {
				t.Fatalf("输出带出了完整 token：%s", data)
			}
		}
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		return m
	}
	row := func(m map[string]any, i int) map[string]any { return m["custom"].([]any)[i].(map[string]any) }
	saved := func(i int) po0Custom {
		t.Helper()
		p, err := loadPo0State()
		if err != nil {
			t.Fatal(err)
		}
		return p.Custom[i]
	}

	run("enable")
	run("add", "1.2.3.4", po0PanelTokenA, "家里")
	run("add", "1.2.3.4", po0PanelTokenB+"@2")

	// 只加槽位：token 留空不改、地址与备注不动，上报地址变了 → 该报
	st := run("edit", "0", "token=", "slot=5")
	if r := row(st, 0); st["report_now"] != true || r["slot"] != float64(5) || r["token"] != "pgnfw_••••1111@5" || r["note"] != "家里" || r["address"] != "1.2.3.4" {
		t.Fatalf("加槽位：%v / %v", st["report_now"], r)
	}
	if c := saved(0); c.Token != po0PanelTokenA+"@5" || c.reportURL() != "https://1.2.3.4/api/firewall/"+po0PanelTokenA+"/add?slot=5" {
		t.Fatalf("saved = %+v", c)
	}
	// 只改备注：上报地址没变，不报
	if st = run("edit", "0", "note=  公司 "); st["report_now"] != false || row(st, 0)["note"] != "公司" {
		t.Fatalf("改备注：%v / %v", st["report_now"], row(st, 0))
	}
	// 去掉槽位、换地址与 token
	st = run("edit", "0", "address=fw.example.com:8443", "token="+po0LocalToken, "slot=")
	if r := row(st, 0); st["report_now"] != true || r["slot"] != nil || r["address"] != "fw.example.com:8443" || r["token"] != "pgnfw_••••3333" {
		t.Fatalf("换地址：%v", r)
	}
	// 切到 v2：要 serviceId；切回 v1 时地址还在
	if _, err := po0Main([]string{"edit", "0", "version=v2"}); err == nil {
		t.Fatal("v2 没有 serviceId 应该被拒")
	}
	st = run("edit", "0", "version=v2", "service_id=42")
	if r := row(st, 0); r["version"] != "v2" || r["service_id"] != float64(42) {
		t.Fatalf("v2：%v", r)
	}
	if c := saved(0); c.Version != po0VersionV2 || c.Address != "fw.example.com:8443" || !strings.Contains(c.reportURL(), "serviceId=42") {
		t.Fatalf("v2 saved = %+v / %s", c, c.reportURL())
	}
	st = run("edit", "0", "version=v1")
	if r := row(st, 0); r["version"] != "v1" || r["address"] != "fw.example.com:8443" || r["service_id"] != float64(42) {
		t.Fatalf("切回 v1：%v", r)
	}
	if c := saved(0); c.Version != "" {
		t.Fatalf("v1 不写 version：%+v", c)
	}

	// 改成和第二条一样（同地址、同 token、同槽位）：拒
	if _, err := po0Main([]string{"edit", "0", "address=1.2.3.4", "token=" + po0PanelTokenB, "slot=2"}); err == nil || !strings.Contains(err.Error(), "已经添加过") {
		t.Fatalf("重复：%v", err)
	}
	for _, bad := range [][]string{
		{"edit", "5", "slot=1"},
		{"edit", "0", "slot=100"},
		{"edit", "0", "slot=a"},
		{"edit", "0", "token=" + po0LocalToken + "@3"},
		{"edit", "0", "address=bad/addr"},
		{"edit", "0", "version=v3"},
		{"edit", "0", "enabled=0"},
		{"edit", "0", "slot"},
	} {
		if _, err := po0Main(bad); err == nil {
			t.Errorf("%v 应该被拒", bad)
		}
	}
	// 拒掉的不落盘
	if c := saved(0); c.Token != po0LocalToken || c.Address != "fw.example.com:8443" {
		t.Fatalf("拒掉后 saved = %+v", c)
	}
	// 总开关关着：改了也不报
	run("disable")
	if st = run("edit", "1", "slot=7"); st["report_now"] != false || row(st, 1)["slot"] != float64(7) {
		t.Fatalf("关着时：%v / %v", st["report_now"], row(st, 1))
	}
}
