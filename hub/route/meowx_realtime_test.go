package route

import (
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/entryoverride"
	"github.com/metacubex/mihomo/component/panelrt"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

// 跑法：go test -tags with_gvisor ./hub/route/
func TestMeowxRealtimeRoutes(t *testing.T) {
	C.SetHomeDir(t.TempDir())
	defer panelrt.Stop()
	rt, entries := meowxRealtimeRouter(), meowxEntriesRouter()
	do := func(h http.Handler, method, body string) (int, string) {
		req := httptest.NewRequest(method, "/", strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		data, _ := io.ReadAll(w.Result().Body)
		return w.Code, string(data)
	}

	if code, body := do(rt, "PUT", `{"base":"ftp://x","token":"t"}`); code != http.StatusBadRequest || !strings.Contains(body, "message") {
		t.Fatalf("bad base: %d %s", code, body)
	}
	if code, body := do(rt, "PUT", `{not json`); code != http.StatusBadRequest {
		t.Fatalf("bad json: %d %s", code, body)
	}
	// 连不上的主控也能配上（后台退避重连），状态里不带凭证
	code, body := do(rt, "PUT", `{"channels":[{"base":"http://127.0.0.1:1","rt":"secret-rt"}],"hook":{"exec":["/etc/init.d/meowx","subscription_changed"]}}`)
	if code != http.StatusOK || strings.Contains(body, "secret-rt") {
		t.Fatalf("put: %d %s", code, body)
	}
	var st panelrt.StatusInfo
	if err := json.Unmarshal([]byte(body), &st); err != nil || len(st.Channels) != 1 || st.Channels[0].Auth != "rt" ||
		st.Hook == nil || len(st.Hook.Exec) != 2 {
		t.Fatalf("status = %s", body)
	}
	if code, body := do(rt, "GET", ""); code != http.StatusOK || !strings.Contains(body, `"base":"http://127.0.0.1:1"`) {
		t.Fatalf("get: %d %s", code, body)
	}
	if code, _ := do(rt, "DELETE", ""); code != http.StatusNoContent {
		t.Fatalf("delete: %d", code)
	}
	if code, body := do(rt, "GET", ""); code != http.StatusOK || !strings.Contains(body, `"channels":[]`) {
		t.Fatalf("get after delete: %d %s", code, body)
	}
	if code, body := do(entries, "GET", ""); code != http.StatusOK || !strings.Contains(body, `"entries":[]`) {
		t.Fatalf("entries: %d %s", code, body)
	}
	if code, body := do(entries, "DELETE", ""); code != http.StatusOK || !strings.Contains(body, `"cleared":0`) {
		t.Fatalf("clear entries: %d %s", code, body)
	}
}

// 管理员自选入口的三个接口（miaomiaowuC/Design/entry-pick.md §5）
func TestMeowxEntryPinRoutes(t *testing.T) {
	C.SetHomeDir(t.TempDir())
	defer panelrt.Stop()
	defer panelrt.ClearEntries("")
	entries := meowxEntriesRouter()
	do := func(method, target, body string) (int, string) {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		w := httptest.NewRecorder()
		entries.ServeHTTP(w, req)
		data, _ := io.ReadAll(w.Result().Body)
		return w.Code, string(data)
	}
	// 普通 GET 先把落盘的覆盖表读进来
	do("GET", "/", "")
	entryoverride.Apply("https://panel.example.com", entryoverride.ScopeUser, entryoverride.OriginSnapshot, entryoverride.Update{
		Server: "hk.test", IPs: []netip.Addr{netip.MustParseAddr("203.0.113.11")}, Rev: 1, ChainID: 7, Ports: entryoverride.PortList(50520),
		Candidates: []entryoverride.Candidate{
			{IP: netip.MustParseAddr("203.0.113.11"), Healthy: true, ExitMs: 38},
			{IP: netip.MustParseAddr("198.51.100.7"), Name: "深圳入口 C", Healthy: true, ExitMs: -1},
			{IP: netip.MustParseAddr("198.51.100.9"), Healthy: false, ExitMs: -1},
		}})
	if code, body := do("PUT", "/pin", `{"chainId":7}`); code != http.StatusBadRequest {
		t.Fatalf("missing ip: %d %s", code, body)
	}
	if code, body := do("PUT", "/pin", `{"chainId":7,"ip":"198.51.100.9"}`); code != http.StatusBadRequest || !strings.Contains(body, "message") {
		t.Fatalf("unhealthy: %d %s", code, body)
	}
	if code, body := do("PUT", "/pin", `{"chainId":7,"ip":"198.51.100.7"}`); code != http.StatusOK || !strings.Contains(body, `"pinned":{"ip":"198.51.100.7"`) {
		t.Fatalf("pin: %d %s", code, body)
	}
	code, body := do("GET", "/", "")
	if code != http.StatusOK || !strings.Contains(body, `"pinned":{"ip":"198.51.100.7"`) || !strings.Contains(body, `"candidates":[`) ||
		!strings.Contains(body, `"ips":["203.0.113.11"]`) {
		t.Fatalf("entries: %d %s", code, body)
	}
	if code, body := do("POST", "/probe", `{"chainId":0}`); code != http.StatusBadRequest {
		t.Fatalf("probe without chain: %d %s", code, body)
	}
	code, body = do("POST", "/probe", `{"chainId":7}`)
	var res []map[string]any
	if code != http.StatusOK || json.Unmarshal([]byte(body), &res) != nil || len(res) != 2 || res[0]["ip"] != "203.0.113.11" {
		t.Fatalf("probe: %d %s", code, body)
	}
	if code, body := do("DELETE", "/pin?chainId=x", ""); code != http.StatusBadRequest {
		t.Fatalf("bad chain: %d %s", code, body)
	}
	if code, body := do("DELETE", "/pin?chainId=7", ""); code != http.StatusOK || !strings.Contains(body, `"cleared":true`) {
		t.Fatalf("unpin: %d %s", code, body)
	}
	if code, body := do("DELETE", "/pin?chainId=7", ""); code != http.StatusOK || !strings.Contains(body, `"cleared":false`) {
		t.Fatalf("unpin again: %d %s", code, body)
	}
}
