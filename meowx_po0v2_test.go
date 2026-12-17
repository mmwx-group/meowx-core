package main

// po0 加白 v2（规格 miaomiaowuC/Design/po0-v2-clients.md §7）的单元测试。只用假 token、本机假服务器，不连 console.po0.io。
// 跑法同 meowx_ggy_test.go：go test -c -tags with_gvisor -o meowx.test . && ./meowx.test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const po0V2Prefix = "https://console.po0.io/modules/servers/penguin/api/firewall.php?action=add&serviceId="

func TestPo0V2URL(t *testing.T) {
	for _, c := range []struct {
		id    int64
		token string
		want  string
	}{
		{4321, po0TestToken, po0V2Prefix + "4321&token=" + po0TestToken},
		{4321, po0TestToken + "@0", po0V2Prefix + "4321&token=" + po0TestToken + "&slot=0"},
		{0, po0TestToken, ""},
		{-1, po0TestToken, ""},
		{1, "pgnfw_ab", ""},
	} {
		if got := po0V2ReportURL(po0V2Endpoint, c.id, c.token); got != c.want {
			t.Errorf("%d %s = %q, want %q", c.id, c.token, got, c.want)
		}
	}
	// 按形状认版本
	for raw, want := range map[string]bool{
		po0V2Prefix + "1&token=" + po0TestToken:                                               true,
		"https://127.0.0.1:8443/x/firewall.php?token=a&serviceId=1":                           true,
		"https://console.po0.io/modules/servers/penguin/api/firewall.php?action=add&token=a":  false,
		"https://1.2.3.4/api/firewall/" + po0TestToken + "/add":                               false,
		"https://1.2.3.4/api/firewall/" + po0TestToken + "/add?slot=1&serviceId=2&token=abcd": false,
		"https://serviceId.example.com/api/firewall/" + po0TestToken + "/add":                 false,
		"": false,
	} {
		if got := po0IsV2URL(raw); got != want {
			t.Errorf("po0IsV2URL(%q) = %v", raw, got)
		}
	}
	// 从 v2 地址取 token / 槽位 / serviceId、写日志的脱敏写法
	raw := po0V2Prefix + "4321&token=" + po0TestToken + "&slot=2"
	u, _ := url.Parse(raw)
	if po0TokenFromURL(raw) != po0TestToken || *po0SlotFromURL(raw) != 2 || po0ServiceIDFromURL(raw) != 4321 || po0URLLabel(u) != "pgnfw_••••TEST@2" {
		t.Errorf("token %q label %q", po0TokenFromURL(raw), po0URLLabel(u))
	}
	for raw, want := range map[string]int64{"4321": 4321, " 7 ": 7, "007": 7, "0": 0, "-1": 0, "+1": 0, "1.5": 0, "": 0, "abc": 0, "99999999999999999999": 0, "9007199254740992": 0} {
		if got, _ := po0ParseServiceID(raw); got != want {
			t.Errorf("serviceId %q = %d, want %d", raw, got, want)
		}
	}
}

func TestPo0ParseLink(t *testing.T) {
	good := map[string]po0Custom{
		po0V2Prefix + "4321&token=" + po0TestToken:                                                               {Version: "v2", ServiceID: 4321, Token: po0TestToken},
		" " + po0V2Prefix + "4321&token=" + po0TestToken + "&slot=0 ":                                            {Version: "v2", ServiceID: 4321, Token: po0TestToken + "@0"},
		"https://console.po0.io/other/firewall.php?slot=3&x=1&token=" + po0TestToken + "&serviceId=9&action=add": {Version: "v2", ServiceID: 9, Token: po0TestToken + "@3"},
		"https://43.0.0.1:8443/api/firewall/" + po0TestToken + "/add?slot=2":                                     {Address: "43.0.0.1:8443", Token: po0TestToken + "@2"},
		"https://FW.example.com/api/firewall/" + po0TestToken + "/add":                                           {Address: "fw.example.com", Token: po0TestToken},
	}
	for raw, want := range good {
		if got, ok, err := po0ParseLink(raw); !ok || err != nil || got != want {
			t.Errorf("%q = %+v %v %v", raw, got, ok, err)
		}
	}
	for _, raw := range []string{
		"https://evil.example.com/firewall.php?serviceId=1&token=" + po0TestToken,
		"http://console.po0.io/firewall.php?serviceId=1&token=" + po0TestToken,
		"https://console.po0.io/firewall.php?token=" + po0TestToken,
		"https://console.po0.io/firewall.php?serviceId=abc&token=" + po0TestToken,
		"https://console.po0.io/firewall.php?serviceId=1",
		"https://console.po0.io/firewall.php?serviceId=1&token=ctecsfw_abcdefgh",
		"https://console.po0.io/firewall.php?serviceId=1&slot=100&token=" + po0TestToken,
		"https://1.2.3.4/api/firewall/" + po0TestToken,
		"https://%zz/api/firewall/" + po0TestToken + "/add",
	} {
		if _, ok, err := po0ParseLink(raw); !ok || err == nil || strings.Contains(err.Error(), po0TestToken) {
			t.Errorf("%q: ok %v err %v", raw, ok, err)
		}
	}
	for _, raw := range []string{"1.2.3.4", "https://fw.example.com:8443/", po0TestToken, ""} {
		if _, ok, err := po0ParseLink(raw); ok || err != nil {
			t.Errorf("%q 不是链接", raw)
		}
	}
}

func TestPo0V2ParsePanelServers(t *testing.T) {
	v2URL := po0V2Prefix + "4321&token=" + po0PanelTokenA + "&slot=0"
	v1URL := "https://203.0.113.7/api/firewall/" + po0PanelTokenA + "/add?slot=0"
	var servers []any
	_ = json.Unmarshal([]byte(`[
		{"server_id": 1, "name": "两个都有", "token": "`+po0PanelTokenA+`", "slot": 0, "url": "`+v1URL+`", "version": "v2", "service_id": 4321, "url_v2": "`+v2URL+`"},
		{"server_id": 2, "name": "只有 v2", "url": "", "version": "v2", "url_v2": "`+v2URL+`"},
		{"url_v2": "`+v2URL+`", "version": "v2", "service_id": 4321},
		{"server_id": 4, "url": "`+v1URL+`", "version": "v9", "service_id": -3, "url_v2": "https://console.po0.io/oops"},
		{"server_id": 5, "version": "v2", "service_id": 4321}
	]`), &servers)
	list := po0ParsePanelServers(servers, "p")
	if len(list) != 4 {
		t.Fatalf("list = %+v", list)
	}
	if s := list[0]; s.Version != "v2" || s.ServiceID != 4321 || s.URL != v1URL || s.URLV2 != v2URL || po0EffectiveURL(s, nil) != v2URL {
		t.Errorf("%+v", s)
	}
	if s := list[1]; s.URL != "" || s.Token != po0PanelTokenA || *s.Slot != 0 || s.ServiceID != 4321 || s.originAddress() != "" || po0EffectiveURL(s, nil) != v2URL {
		t.Errorf("%+v", s)
	}
	if s := list[2]; s.Key != "p#url:"+v2URL {
		t.Errorf("%+v", s)
	}
	// 认不得的版本 = v1；不合法的 service_id、不是 v2 形状的 url_v2 = 没有
	if s := list[3]; s.Version != "" || s.ServiceID != 0 || s.URLV2 != "" || po0EffectiveURL(s, nil) != v1URL {
		t.Errorf("%+v", s)
	}
}

// 有效地址：主控 v1 / v2 × 本机修改
func TestPo0V2EffectiveURL(t *testing.T) {
	off := false
	v1URL := "https://FW.example.com/api/firewall/" + po0PanelTokenA + "/add?slot=3"
	v2URL := "https://console.po0.io/new/path/firewall.php?action=add&serviceId=4321&token=" + po0PanelTokenA + "&slot=3"
	v2Base := "https://console.po0.io/new/path/firewall.php?action=add&serviceId="
	s1 := po0PanelServer{Key: "p#1", Token: po0PanelTokenA, Slot: po0IntPtr(3), URL: v1URL, ServiceID: 4321, URLV2: v2URL}
	s2 := s1
	s2.Version = "v2"
	noV2 := po0PanelServer{Key: "p#1", Token: po0PanelTokenA, URL: "https://1.2.3.4/api/firewall/" + po0PanelTokenA + "/add"}
	onlyV2 := s2
	onlyV2.URL = ""
	for _, c := range []struct {
		name    string
		s       po0PanelServer
		o       *po0Override
		want    string
		missing string
	}{
		{"v1", s1, nil, v1URL, ""},
		{"v2 原样", s2, nil, v2URL, ""},
		{"v1 → v2 原样用 url_v2", s1, &po0Override{Version: "v2"}, v2URL, ""},
		{"v2 → v1 原样用 url", s2, &po0Override{Version: "v1"}, v1URL, ""},
		{"v1 下记着 serviceId 不影响", s1, &po0Override{ServiceID: 9}, v1URL, ""},
		{"v2 下记着地址不影响", s2, &po0Override{Address: "1.2.3.4"}, v2URL, ""},
		{"v2 改 serviceId：保留 ? 之前", s2, &po0Override{ServiceID: 9}, v2Base + "9&token=" + po0PanelTokenA + "&slot=3", ""},
		{"v2 本机 token + 主控 serviceId", s2, &po0Override{Token: po0LocalToken}, v2Base + "4321&token=" + po0LocalToken + "&slot=3", ""},
		{"v2 去掉槽位", s2, &po0Override{Slot: po0IntPtr(po0NoSlot)}, v2Base + "4321&token=" + po0PanelTokenA, ""},
		{"v2 关掉", s2, &po0Override{Enabled: &off}, "", ""},
		{"主控没给 v2：内置地址", noV2, &po0Override{Version: "v2", ServiceID: 7}, po0V2Prefix + "7&token=" + po0PanelTokenA, ""},
		{"v2 缺 serviceId", noV2, &po0Override{Version: "v2"}, "", "service_id"},
		{"v1 缺地址", onlyV2, &po0Override{Version: "v1"}, "", "address"},
		{"v1 缺地址、改过 token", onlyV2, &po0Override{Version: "v1", Token: po0LocalToken}, "", "address"},
		{"认不得的版本跟随主控", s2, &po0Override{Version: "v3"}, v2URL, ""},
	} {
		if got := po0EffectiveURL(c.s, c.o); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if got := po0MissingField(c.s, c.o); got != c.missing {
			t.Errorf("%s: missing %q, want %q", c.name, got, c.missing)
		}
	}
}

func TestPo0V2BuildOverride(t *testing.T) {
	s := po0PanelServer{Key: "p#1", Token: po0PanelTokenA, URL: "https://fw.example.com/api/firewall/" + po0PanelTokenA + "/add"}
	build := func(cur *po0Override, fields ...string) *po0Override {
		t.Helper()
		o, err := po0BuildOverride(s, cur, fields)
		if err != nil {
			t.Fatalf("%v: %v", fields, err)
		}
		return o
	}
	// v1 下改地址，再切到 v2：地址留着；版本写在后面也一样认
	o := build(nil, "version=v1", "address=1.2.3.4")
	o = build(o, "service_id=99", "version=v2")
	if o.Version != "v2" || o.ServiceID != 99 || o.Address != "1.2.3.4" || !strings.HasPrefix(po0EffectiveURL(s, o), po0V2Prefix+"99&") {
		t.Fatalf("%+v", o)
	}
	// v2 不校验地址：写坏了不改
	if o = build(o, "version=v2", "address=bad/path", "service_id=99"); o.Address != "1.2.3.4" {
		t.Fatalf("%+v", o)
	}
	// 切回 v1：serviceId 留着，地址还是改过的
	o = build(o, "version=v1")
	if o.Version != "" || o.ServiceID != 99 || po0EffectiveURL(s, o) != "https://1.2.3.4/api/firewall/"+po0PanelTokenA+"/add" || !o.changesEndpoint() {
		t.Fatalf("%+v", o)
	}
	// 用不到的那个留空 = 跟随主控；全都跟随 = 没有覆盖
	if o = build(o, "version=v1", "service_id=", "address=fw.example.com"); o != nil {
		t.Fatalf("%+v", o)
	}
	for _, f := range [][]string{
		{"version=v3"}, {"version="}, {"version=v2"}, {"version=v2", "service_id="}, {"version=v2", "service_id=0"},
		{"version=v2", "service_id=-5"}, {"version=v2", "service_id=1.5"}, {"version=v1", "address="},
	} {
		if o, err := po0BuildOverride(s, nil, f); err == nil {
			t.Errorf("%v 应该被拒：%+v", f, o)
		}
	}
	// 主控只给了 v2：切到 v1 要填地址；填了就能用
	only := po0PanelServer{Key: "p#2", Version: "v2", ServiceID: 5, Token: po0PanelTokenA, URLV2: po0V2Prefix + "5&token=" + po0PanelTokenA}
	if _, err := po0BuildOverride(only, nil, []string{"version=v1"}); err == nil {
		t.Error("没有地址切 v1 应该被拒")
	}
	if o, err := po0BuildOverride(only, nil, []string{"version=v1", "address=1.2.3.4"}); err != nil || po0EffectiveURL(only, o) != "https://1.2.3.4/api/firewall/"+po0PanelTokenA+"/add" {
		t.Errorf("%+v %v", o, err)
	}
	// 报不了的条目照样关得掉
	if o, err := po0BuildOverride(only, &po0Override{Version: "v1"}, []string{"enabled=0"}); err != nil || !o.disabled() || o.Version != "v1" {
		t.Errorf("%+v %v", o, err)
	}
}

func TestPo0V2Judge(t *testing.T) {
	slot := po0IntPtr(2)
	const list = `"enabled":true,"whitelist":[{"ip":"1.2.3.0/24","slot":0}],"limit":5,"currentIp":"1.2.3.4"`
	for _, c := range []struct {
		name    string
		status  int
		body    string
		slot    *int
		kind    string
		message string
	}{
		{"401 JSON", 401, `{"code":401,"message":"Unauthorized"}`, nil, "invalidToken", "token 或 serviceId 不对"},
		{"401 JSON 带槽位", 401, `{"code":401}`, slot, "invalidToken", "token 或 serviceId 不对"},
		{"403 JSON", 403, `{"code":403}`, nil, "invalidToken", "token 或 serviceId 不对"},
		{"403 JSON 带槽位", 403, `{"currentIp":"1.2.3.4"}`, slot, "slotConflict", "本机 IP 已在这台 po0 的其它槽位，先到 po0 面板删除旧槽位"},
		{"403 Cloudflare", 403, `<!DOCTYPE html><title>Attention Required!</title>`, slot, "failed", "HTTP 403（被 Cloudflare 拦截）"},
		{"401 空正文", 401, ``, nil, "failed", "HTTP 401（被 Cloudflare 拦截）"},
		{"429", 429, `{"message":"x"}`, nil, "failed", "HTTP 429（po0 限流，下一轮再报）"},
		{"200 + code 401", 200, `{"code":401,"message":"Unauthorized","data":{}}`, nil, "invalidToken", "token 或 serviceId 不对"},
		{"200 + code 403 带槽位", 200, `{"code":"403"}`, slot, "slotConflict", "本机 IP 已在这台 po0 的其它槽位，先到 po0 面板删除旧槽位"},
		{"200 + code 500", 200, `{"code":500,"message":" boom "}`, nil, "failed", "boom"},
		{"200 + code 500 没有 message", 200, `{"code":500}`, nil, "failed", "code 500"},
		{"200 + success false", 200, `{"success":false,"message":"nope"}`, nil, "failed", "nope"},
		{"200 + success false 什么都没有", 200, `{"success":false}`, nil, "failed", "po0 回了失败"},
		{"200 只回确认", 200, `{"code":200,"message":"ok"}`, nil, "success", ""},
		{"200 名单", 200, `{` + list + `}`, nil, "success", ""},
		{"200 名单在 data 里", 200, `{"code":200,"success":true,"data":{` + list + `}}`, nil, "success", ""},
		{"200 data 里名单没有本机", 200, `{"code":0,"data":{"whitelist":["9.9.9.9"],"currentIp":"1.2.3.4"}}`, nil, "notApplied", ""},
		{"200 data 里没开防火墙", 200, `{"code":200,"data":{"enabled":false}}`, nil, "disabled", ""},
		{"200 顶层有名单时不看 data", 200, `{` + list + `,"data":{"enabled":false}}`, nil, "success", ""},
		{"200 HTML", 200, `<html>`, nil, "failed", "应答无法解析"},
		{"200 数组", 200, `[]`, nil, "failed", "应答无法解析"},
		{"400", 400, `{"code":400,"message":"serviceId is required"}`, nil, "failed", "HTTP 400：serviceId is required"},
		{"500", 500, `oops`, nil, "failed", "HTTP 500"},
		{"302", 302, ``, nil, "failed", "HTTP 302"},
	} {
		r := judgePo0V2Response(c.status, []byte(c.body), c.slot)
		if r.Kind != c.kind || r.Message != c.message || r.Slot != c.slot || r.RateLimited != (c.status == 429) {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	r := judgePo0V2Response(200, []byte(`{"data":{`+list+`}}`), nil)
	if r.Limit == nil || *r.Limit != 5 || len(r.Entries) != 1 || r.CurrentIP != "1.2.3.4" || po0ResultText(r) != "已加白 · 1/5" {
		t.Errorf("%+v", r)
	}
	if r := judgePo0V2Response(403, []byte(`{"currentIp":"1.2.3.4"}`), slot); r.CurrentIP != "1.2.3.4" {
		t.Errorf("%+v", r)
	}
	// 真实的成功应答（2026-12-16 实测的形状，地址与 token 是假的）：currentIp 自带 /24
	r = judgePo0V2Response(200, []byte(`{"enabled":true,"whitelist":[{"ip":"198.51.100.0/24","slot":0},{"ip":"203.0.113.0/24","slot":null}],"limit":5,"currentIp":"203.0.113.0/24","tokenAvailable":true,"token":"pgnfw_FAKEtoken00001234"}`), nil)
	if po0ResultText(r) != "已加白 · 2/5" || r.CurrentIP != "203.0.113.0/24" {
		t.Errorf("%+v", r)
	}
	// 文字：v2 有 message 就用它，v1 照旧
	if got := po0ResultText(judgePo0V2Response(401, []byte(`{}`), nil)); got != "token 或 serviceId 不对" {
		t.Error(got)
	}
	if got := po0ResultText(judgePo0Response(403, []byte(`{}`), nil)); got != "token 无效" {
		t.Error(got)
	}
}

type po0FakeRequest struct{ method, path, query, body, contentType string }

// 假 po0：记下收到的每个请求，应答由 reply 决定
func newFakePo0(t *testing.T, reply func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, func() []po0FakeRequest) {
	var mu sync.Mutex
	var got []po0FakeRequest
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if po0IsV2URL(r.URL.String()) && r.Header.Get("User-Agent") != "MeowX" {
			t.Errorf("v2 的 User-Agent：%q", r.Header.Get("User-Agent"))
		}
		mu.Lock()
		got = append(got, po0FakeRequest{r.Method, r.URL.Path, r.URL.RawQuery, string(body), r.Header.Get("Content-Type")})
		mu.Unlock()
		reply(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []po0FakeRequest {
		mu.Lock()
		defer mu.Unlock()
		out := got
		got = nil
		return out
	}
}

// 各个状态文件放进临时目录
func po0TempState(t *testing.T) {
	dir := t.TempDir()
	saved := []string{po0StatePath, po0ResultPath, ggyResultPath, ggyAppLogPath, panelStatePath}
	savedTLS := ggyTLSConfig
	t.Cleanup(func() {
		po0StatePath, po0ResultPath, ggyResultPath, ggyAppLogPath, panelStatePath = saved[0], saved[1], saved[2], saved[3], saved[4]
		ggyTLSConfig = savedTLS
	})
	po0StatePath = filepath.Join(dir, "po0.json")
	po0ResultPath = ""
	ggyResultPath = filepath.Join(dir, "run", "ggy.json")
	ggyAppLogPath = filepath.Join(dir, "app.log")
	panelStatePath = filepath.Join(dir, "panel.json")
	t.Setenv("MEOWX_GGY_STATE", filepath.Join(dir, "ggy.json"))
}

// 端到端：v2 是 GET、没有正文、每轮只来一次（失败也不重试），v2 失败时 v1 那边什么都收不到；证书不受信任时 v2 失败、v1 照旧成功；
// 日志与结果里没有完整 token
func TestPo0V2Report(t *testing.T) {
	po0TempState(t)
	status, body := 200, `{"code":200,"message":"ok `+po0PanelTokenA+`","data":{"enabled":true,"whitelist":["127.0.0.0/24"],"limit":5,"currentIp":"127.0.0.1"}}`
	v2, v2Got := newFakePo0(t, func(w http.ResponseWriter, r *http.Request) {
		if status == 302 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	v1, v1Got := newFakePo0(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"enabled":true,"whitelist":["127.0.0.1"],"limit":5,"currentIp":"127.0.0.1"}`))
	})
	v1URL := v1.URL + "/api/firewall/" + po0PanelTokenA + "/add?slot=0"
	v2URL := func(id, token string) string {
		return v2.URL + "/modules/servers/penguin/api/firewall.php?action=add&serviceId=" + id + "&token=" + token + "&slot=0"
	}
	po := &po0State{Enabled: true, Panel: []po0PanelServer{
		{Key: "p#1", ServerID: 1, Name: "华东", Token: po0PanelTokenA, Slot: po0IntPtr(0), URL: v1URL, Version: "v2", ServiceID: 4321, URLV2: v2URL("4321", po0PanelTokenA)},
		{Key: "p#2", ServerID: 2, Token: po0PanelTokenA, Slot: po0IntPtr(0), Version: "v2", ServiceID: 99, URLV2: v2URL("99", po0PanelTokenA)},
	}}
	if err := po.save(); err != nil {
		t.Fatal(err)
	}
	logText := func() string { data, _ := os.ReadFile(ggyAppLogPath); return string(data) }
	report := func() string {
		t.Helper()
		_ = os.Remove(ggyAppLogPath)
		out, err := panelReport()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(out)
		results, _ := os.ReadFile(po0ResultFile())
		st, _ := po0Main([]string{"status"})
		stData, _ := json.Marshal(st)
		for _, text := range []string{string(data), string(results), string(stData), logText()} {
			if strings.Contains(text, po0PanelTokenA) {
				t.Fatalf("带出了完整 token：%s", text)
			}
		}
		return logText()
	}
	kinds := func() string {
		var out []string
		m := loadPo0Results()
		p, _ := loadPo0State()
		for _, u := range p.reportURLs() {
			out = append(out, m[po0ResultKey(u)].Kind)
		}
		return strings.Join(out, ",")
	}

	// 证书不受信任：v2 失败（请求没发出去），v1 没人碰
	text := report()
	if kinds() != "failed,failed" || len(v2Got()) != 0 || len(v1Got()) != 0 || !strings.Contains(text, "po0 加白 华东：失败（IPv4 ") {
		t.Fatalf("%s\n%s", kinds(), text)
	}

	pool := x509.NewCertPool()
	pool.AddCert(v2.Certificate())
	ggyTLSConfig = &tls.Config{RootCAs: pool}
	text = report()
	got := v2Got()
	if kinds() != "success,success" || len(got) != 2 || len(v1Got()) != 0 {
		t.Fatalf("%s %+v\n%s", kinds(), got, text)
	}
	for i, id := range []string{"4321", "99"} {
		if want := (po0FakeRequest{"GET", "/modules/servers/penguin/api/firewall.php", "action=add&serviceId=" + id + "&token=" + po0PanelTokenA + "&slot=0", "", ""}); got[i] != want {
			t.Errorf("请求 %d = %+v", i, got[i])
		}
	}
	for _, want := range []string{"po0 加白 华东：成功（IPv4）", "po0 加白 serviceId 99 pgnfw_••••1111@0：成功（IPv4）"} {
		if !strings.Contains(text, want) {
			t.Errorf("日志里没有 %q：\n%s", want, text)
		}
	}
	if strings.Contains(text, "的应答") {
		t.Errorf("应答原文里有 token，不该进日志：\n%s", text)
	}

	// 已经收到应答的失败：每台只来一次，不重试、不跟跳转、不换 v1
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{400, `{"code":400,"message":"bad ` + po0PanelTokenA + `"}`, "HTTP 400：bad pgnfw_••••1111"},
		{500, `oops`, "HTTP 500"},
		{401, `{"code":401,"message":"Unauthorized"}`, "token 或 serviceId 不对"},
		{403, `<html>` + po0PanelTokenA, "HTTP 403（被 Cloudflare 拦截）"},
		{302, ``, "HTTP 302"},
	} {
		status, body = c.status, c.body
		text = report()
		if got := v2Got(); len(got) != 2 || len(v1Got()) != 0 || !strings.Contains(text, "po0 加白 华东：失败（IPv4 "+c.want+"）") {
			t.Errorf("HTTP %d：来了 %d 次\n%s", c.status, len(got), text)
		}
	}

	// 连不上：url.Error 里带整条地址，不能带出来（report 里查过）；也不去打 v1
	v2.Close()
	if text = report(); kinds() != "failed,failed" || len(v1Got()) != 0 || !strings.Contains(text, "connection refused") {
		t.Fatalf("%s", text)
	}

	// 本机切到 v1：该立刻报、v1 仍是 POST、不校验证书；旧结果清掉，直到新结果回来
	st, err := po0Main([]string{"panel-set", "p#1", "version=v1"})
	if err != nil || st.(map[string]any)["report_now"] != true {
		t.Fatalf("%v %v", st, err)
	}
	if row := st.(map[string]any)["panel"].([]map[string]any)[0]; row["result"] != nil || row["version"] != "v1" || row["modified"] != true ||
		row["service_id"] != int64(4321) || row["origin"].(map[string]any)["version"] != "v2" || row["override"].(map[string]any)["version"] != "v1" {
		t.Fatalf("%v", row)
	}
	report()
	if got := v1Got(); kinds() != "success,failed" || len(got) != 1 || got[0].method != "POST" || got[0].contentType != "application/json" || got[0].query != "slot=0" {
		t.Fatalf("%s %+v", kinds(), got)
	}
	// 恢复主控配置：回到 v2
	if st, err = po0Main([]string{"panel-reset", "p#1"}); err != nil || st.(map[string]any)["report_now"] != true {
		t.Fatalf("%v %v", st, err)
	}
	if p, _ := loadPo0State(); p.ReportURLs[0] != v2URL("4321", po0PanelTokenA) || len(p.PanelOverrides) != 0 {
		t.Fatalf("%+v", p)
	}
}

// v2 被限流：沿用上一轮够新的成功结果（同 v1）
func TestPo0V2RateLimited(t *testing.T) {
	po0TempState(t)
	limited := false
	v2, _ := newFakePo0(t, func(w http.ResponseWriter, r *http.Request) {
		if limited {
			w.WriteHeader(429)
			return
		}
		_, _ = w.Write([]byte(`{"code":200,"message":"ok"}`))
	})
	pool := x509.NewCertPool()
	pool.AddCert(v2.Certificate())
	ggyTLSConfig = &tls.Config{RootCAs: pool}
	po := &po0State{Enabled: true, Panel: []po0PanelServer{{Key: "p#1", Version: "v2", ServiceID: 1, Token: po0PanelTokenA,
		URLV2: v2.URL + "/firewall.php?action=add&serviceId=1&token=" + po0PanelTokenA}}}
	if err := po.save(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := panelReport(); err != nil {
			t.Fatal(err)
		}
		for _, r := range loadPo0Results() {
			if r.Kind != po0KindSuccess {
				t.Fatalf("第 %d 轮：%+v", i, r)
			}
		}
		limited = true
	}
	if data, _ := os.ReadFile(ggyAppLogPath); !strings.Contains(string(data), "限流，沿用") {
		t.Fatalf("%s", data)
	}
}

// add-v2 / add 粘整条链接；同 token 不同 serviceId 是两条；老文件不变
func TestPo0V2CustomCommand(t *testing.T) {
	po0TempState(t)
	run := func(args ...string) *po0State {
		t.Helper()
		out, err := po0Main(args)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if data, _ := json.Marshal(out); strings.Contains(string(data), po0TestToken) {
			t.Fatalf("输出带出了完整 token：%s", data)
		}
		p, err := loadPo0State()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	run("enable")
	run("add-v2", "4321", po0TestToken, "家")
	run("add-v2", "99", po0TestToken)
	p := run("add-v2", "4321", po0TestToken, "改备注")
	if len(p.Custom) != 2 || p.Custom[0].Note != "改备注" || p.Custom[0].Version != "v2" || len(p.ReportURLs) != 2 ||
		p.ReportURLs[0] != po0V2Prefix+"4321&token="+po0TestToken {
		t.Fatalf("%+v", p)
	}
	p = run("add", po0V2Prefix+"4321&token="+po0TestToken) // 整条链接：同一条
	if len(p.Custom) != 2 {
		t.Fatalf("%+v", p.Custom)
	}
	p = run("add", po0V2Prefix+"5&token="+po0TestToken+"&slot=1", "", "链接")
	if c := p.Custom[2]; c != (po0Custom{Version: "v2", ServiceID: 5, Token: po0TestToken + "@1", Note: "链接"}) {
		t.Fatalf("%+v", c)
	}
	p = run("add", "1.2.3.4", po0TestToken)
	if c := p.Custom[3]; c != (po0Custom{Address: "1.2.3.4", Token: po0TestToken}) {
		t.Fatalf("%+v", c)
	}
	data, _ := os.ReadFile(po0StatePath)
	// v2 的 address 照写空串；v1 的写法与以前逐字节相同
	for _, want := range []string{`{"address":"","token":"` + po0TestToken + `","note":"改备注","version":"v2","service_id":4321}`, `{"address":"1.2.3.4","token":"` + po0TestToken + `"}`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("po0.json 里没有 %s：%s", want, data)
		}
	}
	for _, args := range [][]string{
		{"add-v2"}, {"add-v2", "0", po0TestToken}, {"add-v2", "x", po0TestToken}, {"add-v2", "1", "nope"}, {"add"},
		{"add", po0V2Prefix + "5&token=" + po0TestToken, po0TestToken},
		{"add", "https://evil.example.com/firewall.php?serviceId=1&token=" + po0TestToken},
	} {
		if _, err := po0Main(args); err == nil || strings.Contains(err.Error(), po0TestToken) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// 老数据（没有新字段）存取后逐字节相同
func TestPo0V2LegacyStateUnchanged(t *testing.T) {
	po0TempState(t)
	legacy := `{"enabled":true,"custom":[{"address":"1.2.3.4","token":"` + po0TestToken + `@2","note":"n"}],` +
		`"panel":[{"key":"p#1","server_id":1,"name":"x","token":"` + po0PanelTokenA + `","slot":3,"url":"https://5.6.7.8/api/firewall/` + po0PanelTokenA + `/add?slot=3"}],` +
		`"panel_fetched_at":1,"panel_overrides":{"p#1":{"address":"9.9.9.9","slot":-1}},` +
		`"report_urls":["https://9.9.9.9/api/firewall/` + po0PanelTokenA + `/add","https://1.2.3.4/api/firewall/` + po0TestToken + `/add?slot=2"]}`
	if err := os.WriteFile(po0StatePath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := loadPo0State()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.save(); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(po0StatePath); string(data) != legacy {
		t.Fatalf("got  %s\nwant %s", data, legacy)
	}
}
