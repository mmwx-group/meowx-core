package main

// panel local-rules（meowx_localrules.go）的测试：假主控用 meowx_mesh_relay_test.go 的 newFakeMaster
// （httptest + 真的 panelsecure 加解密），不连真实主控。
// 跑法：go test -tags with_gvisor -run 'LocalRules' .

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// 登录到假主控（panel.json 写进临时目录）
func localRulesLogin(t *testing.T, base, subBase string) {
	t.Helper()
	saved := panelStatePath
	t.Cleanup(func() { panelStatePath = saved })
	panelStatePath = filepath.Join(t.TempDir(), "panel.json")
	st := &panelState{Base: base, Token: "tok", SubBase: subBase}
	if err := st.save(); err != nil {
		t.Fatal(err)
	}
}

func localRulesJSON(t *testing.T, v any) string {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(buf.String())
}

// preview / sync：路径、方法对，请求里的字段原样到主控，主控的应答原样交回（success=false 的 200 也是）
func TestLocalRulesPreviewAndSync(t *testing.T) {
	master := newFakeMaster(t)
	localRulesLogin(t, master.srv.URL, "")
	// 应答带非 ASCII、尖括号与外壳不认识的字段：都要原样出去
	previewReply := `{"success":true,"subscription":{"ok":true,"name":"Pro","reason":""},"template":{"write":false,"filename":"","reason":""},` +
		`"main_group":"🚀 节点选择","groups":["🚀 节点选择","🤖 AI <x>"],` +
		`"rules":[{"match":"suffix","value":"openai.com","status":"ok","target":"🤖 AI <x>","line":"DOMAIN-SUFFIX,openai.com,🤖 AI <x>"}],` +
		`"counts":{"add":1,"update":0,"unchanged":0,"skip":0,"remove":1,"remote_total":7},"future_field":[1,2]}`
	refused := `{"success":false,"error":"套餐覆写没有开给这个账号","subscription":{"ok":false,"name":"Pro","reason":"套餐覆写没有开给这个账号"},"synced":[]}`
	master.extra = func(inner map[string]any) (int, any, bool) {
		switch fmt.Sprint(inner["method"], " ", inner["path"]) {
		case "POST /user/local-rules/preview":
			return 200, []byte(previewReply), true
		case "POST /user/local-rules/sync":
			return 200, []byte(refused), true
		}
		return 0, nil, false
	}

	request := `{"sub_key":"pkg:27","rules":[{"match":"suffix","value":"openai.com","action":"proxy","group":"🤖 AI <x>"},` +
		`{"match":"ip","value":"203.0.113.8","action":"direct"}],"remove":[{"match":"domain","value":"a.example"}],"on_missing":"main"}`
	out, err := localRulesMain([]string{"preview"}, strings.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	if got := localRulesJSON(t, out); got != previewReply {
		t.Fatalf("应答没有原样输出：\n%s\n%s", got, previewReply)
	}
	calls := master.take("/user/local-rules/preview")
	if len(calls) != 1 || calls[0]["method"] != "POST" {
		t.Fatalf("preview 调用：%+v", calls)
	}
	var want map[string]any
	_ = json.Unmarshal([]byte(request), &want)
	want["path"], want["method"] = "/user/local-rules/preview", "POST"
	if !reflect.DeepEqual(calls[0], want) {
		t.Fatalf("请求没有原样转发：\n%+v\n%+v", calls[0], want)
	}

	// sync：请求里没有 sub_key，用 --sub-key；两处都有以 --sub-key 为准。主控回 200 + success=false：原样交回、不算出错
	for _, body := range []string{`{"rules":[],"remove":[{"match":"domain","value":"a.example"}]}`, `{"sub_key":"pkg:1","rules":[],"remove":[{"match":"domain","value":"a.example"}]}`} {
		out, err = localRulesMain([]string{"sync", "--sub-key", "file:我的.yaml"}, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if got := localRulesJSON(t, out); got != refused {
			t.Fatalf("sync 应答：%s", got)
		}
		calls = master.take("/user/local-rules/sync")
		if len(calls) != 1 || calls[0]["sub_key"] != "file:我的.yaml" || calls[0]["on_missing"] != nil ||
			localRulesJSON(t, calls[0]["remove"]) != `[{"match":"domain","value":"a.example"}]` || localRulesJSON(t, calls[0]["rules"]) != `[]` {
			t.Fatalf("sync 调用：%+v", calls)
		}
	}
}

func TestLocalRulesList(t *testing.T) {
	master := newFakeMaster(t)
	localRulesLogin(t, master.srv.URL, "")
	reply := `{"success":true,"rules":[{"match":"suffix","value":"openai.com","action":"proxy","group":"🤖 AI"}],"main_group":"🚀 节点选择","attached":true}`
	var paths []string
	master.extra = func(inner map[string]any) (int, any, bool) {
		path, _ := inner["path"].(string)
		if inner["method"] == "GET" && strings.HasPrefix(path, "/user/local-rules?") {
			paths = append(paths, path)
			return 200, []byte(reply), true
		}
		return 0, nil, false
	}
	// 订阅键里的冒号、空格、中文、连着的点都要编码：主控的加密通道不收带空白与 ".." 的路径
	for _, key := range []string{"pkg:27", "file:a b..c...yaml", "file:我的订阅.yaml"} {
		paths = nil
		out, err := localRulesMain([]string{"list", "--sub-key", key}, strings.NewReader("不该读标准输入"))
		if err != nil {
			t.Fatal(key, err)
		}
		if got := localRulesJSON(t, out); got != reply {
			t.Fatalf("list 应答：%s", got)
		}
		if len(paths) != 1 || strings.Contains(paths[0], "..") || strings.ContainsAny(paths[0], " \t\\") || strings.Contains(paths[0], "//") {
			t.Fatalf("%q 的路径：%q", key, paths)
		}
		u, err := url.Parse(paths[0])
		if err != nil || u.Path != "/user/local-rules" || u.Query().Get("sub_key") != key {
			t.Fatalf("%q 的路径解不回来：%q", key, paths[0])
		}
	}
	if len(master.calls) != 3 {
		t.Fatalf("调用 %d 次", len(master.calls))
	}
	for _, c := range master.calls {
		if len(c) != 2 { // GET 只有 path / method（token、ts、nonce 假主控已去掉）
			t.Fatalf("list 不该带请求体：%+v", c)
		}
	}
}

// 不连主控就能判的：没登录、没给订阅键、不是这台主控的订阅、请求不对
func TestLocalRulesRefusedLocally(t *testing.T) {
	master := newFakeMaster(t)
	const noSubKey = "这份订阅没有带订阅标识：刷新一次订阅再试；仍然没有说明主控版本太旧"

	saved := panelStatePath
	panelStatePath = filepath.Join(t.TempDir(), "panel.json")
	for _, args := range [][]string{{"preview"}, {"sync", "--sub-key", "pkg:1"}, {"list", "--sub-key", "pkg:1"}} {
		if _, err := localRulesMain(args, strings.NewReader(`{"sub_key":"pkg:1","rules":[]}`)); err == nil || err.Error() != "登录主控后才能同步" {
			t.Errorf("没登录 %v：%v", args, err)
		}
	}
	panelStatePath = saved

	localRulesLogin(t, master.srv.URL, "https://Sub.Example.com:8443")
	cases := []struct {
		args  []string
		stdin string
		want  string
	}{
		{[]string{"preview"}, `{"rules":[]}`, noSubKey},
		{[]string{"sync"}, `{"sub_key":"  ","rules":[]}`, noSubKey},
		{[]string{"sync"}, `{"sub_key":27,"rules":[]}`, noSubKey},
		{[]string{"list"}, ``, noSubKey},
		{[]string{"list", "--sub-key", " "}, ``, noSubKey},
		{[]string{"preview", "--sub-key", "pkg:1"}, `[1,2]`, "请求不是有效的 JSON（标准输入要一个对象）"},
		{[]string{"preview", "--sub-key", "pkg:1"}, ``, "请求不是有效的 JSON（标准输入要一个对象）"},
		{[]string{"sync", "--sub-key", "pkg:1"}, `{"rules":["` + strings.Repeat("x", localRulesMaxRequest) + `"]}`, "请求太大（超过 1MB）"},
		{[]string{"sync", "--sub-key", "pkg:1", "--sub-url", "https://other.example/x/abc"}, `{"rules":[]}`, "当前在用的不是登录的这台主控的订阅"},
		{[]string{"list", "--sub-key", "pkg:1", "--sub-url", "https://other.example/x/abc", "--sub-url", "https://third.example"}, ``, "当前在用的不是登录的这台主控的订阅"},
	}
	for _, c := range cases {
		if _, err := localRulesMain(c.args, strings.NewReader(c.stdin)); err == nil || err.Error() != c.want {
			t.Errorf("%v：%v，要 %q", c.args, err, c.want)
		}
	}
	for _, args := range [][]string{{}, {"preview", "--sub-key"}, {"list", "pkg:1"}, {"sync", "--bogus", "1"}} {
		if _, err := localRulesMain(args, strings.NewReader(`{}`)); err == nil || !strings.HasPrefix(err.Error(), "usage: ") {
			t.Errorf("%v 该给用法：%v", args, err)
		}
	}
	if _, err := localRulesMain([]string{"push"}, strings.NewReader(`{}`)); err == nil || !strings.Contains(err.Error(), "unknown local-rules command") {
		t.Errorf("不认识的子命令：%v", err)
	}
	if len(master.calls) != 0 {
		t.Fatalf("这些情况不该连主控：%+v", master.calls)
	}

	// --sub-url：主机名等于主控地址或订阅域名（不看端口、大小写）就放行，认不出主机名的不算数
	master.extra = func(inner map[string]any) (int, any, bool) { return 200, map[string]any{"success": true}, true }
	for _, urls := range [][]string{
		{master.srv.URL + "/x/abc"},
		{"https://sub.example.com/x/abc"},
		{"https://other.example/x/abc", "HTTPS://SUB.EXAMPLE.COM"},
		{"", "不是地址"},
	} {
		args := []string{"list", "--sub-key", "pkg:1"}
		for _, u := range urls {
			args = append(args, "--sub-url", u)
		}
		if _, err := localRulesMain(args, strings.NewReader("")); err != nil {
			t.Errorf("--sub-url %q：%v", urls, err)
		}
	}
}

// 主控回 4xx / 5xx、应答不像样、连不上：换成一句给用户看的原因，带状态码
func TestLocalRulesErrors(t *testing.T) {
	master := newFakeMaster(t)
	localRulesLogin(t, master.srv.URL, "")
	cases := []struct {
		status int
		reply  any
		want   string
	}{
		// 旧主控没有这组接口：内层路由回纯文本 404
		{404, []byte("404 page not found\n"), "这台主控还不支持同步本地规则，请先更新主控"},
		{404, map[string]any{"error": "找不到这份订阅"}, "找不到这份订阅"},
		{401, map[string]any{"error": "unauthorized"}, "登录已失效，请重新登录主控账户"},
		{400, map[string]any{"error": "一次最多 1000 条规则"}, "一次最多 1000 条规则"},
		{500, map[string]any{"success": false, "error": "写入失败:磁盘满了", "synced": []any{}}, "写入失败:磁盘满了"},
		{405, []byte("方法不被允许\n"), "主控拒绝了这次请求（HTTP 405）"},
		{403, map[string]any{"error": "path not allowed"}, "path not allowed"},
	}
	for _, c := range cases {
		master.extra = func(inner map[string]any) (int, any, bool) { return c.status, c.reply, true }
		for _, args := range [][]string{{"preview"}, {"sync"}, {"list", "--sub-key", "pkg:27"}} {
			_, err := localRulesMain(args, strings.NewReader(`{"sub_key":"pkg:27","rules":[]}`))
			var le *localRulesError
			if !errors.As(err, &le) || le.Error() != c.want || le.HTTPStatus() != c.status {
				t.Errorf("HTTP %d %v：%v，要 %q", c.status, args, err, c.want)
			}
		}
	}
	// 2xx 但不是带 success 的 JSON 对象（反代的网页之类）：不当成主控的应答交回去
	for _, reply := range []any{[]byte("<html>ok</html>"), []byte(`[1]`), map[string]any{"rules": []any{}}, map[string]any{"success": "yes"}} {
		master.extra = func(inner map[string]any) (int, any, bool) { return 200, reply, true }
		if _, err := localRulesMain([]string{"list", "--sub-key", "pkg:27"}, nil); err == nil || err.Error() != "主控应答无法解析" {
			t.Errorf("应答 %s：%v", reply, err)
		}
	}

	// 连不上：找一个没人听的端口
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + l.Addr().String()
	l.Close()
	localRulesLogin(t, dead, "")
	_, err = localRulesMain([]string{"preview"}, strings.NewReader(`{"sub_key":"pkg:27","rules":[]}`))
	var le *localRulesError
	if err == nil || errors.As(err, &le) || !strings.HasPrefix(err.Error(), "连不上主控") {
		t.Fatalf("连不上：%v", err)
	}
}

// 经 panelMain 走一遍：标准输入读请求、标准输出一行 JSON、退出码
func TestLocalRulesExitCodeAndOutput(t *testing.T) {
	master := newFakeMaster(t)
	localRulesLogin(t, master.srv.URL, "")
	const reply = `{"success":true,"subscription":{"ok":true,"name":"<Pro>","reason":""},"synced":[{"match":"domain","value":"a.example"}]}`
	status := 200
	master.extra = func(inner map[string]any) (int, any, bool) {
		if status != 200 {
			return status, []byte("404 page not found\n"), true
		}
		return 200, []byte(reply + "\n"), true
	}
	run := func(stdin string, args ...string) (int, string) {
		t.Helper()
		dir := t.TempDir()
		in := filepath.Join(dir, "in")
		if err := os.WriteFile(in, []byte(stdin), 0o600); err != nil {
			t.Fatal(err)
		}
		inFile, err := os.Open(in)
		if err != nil {
			t.Fatal(err)
		}
		defer inFile.Close()
		outFile, err := os.Create(filepath.Join(dir, "out"))
		if err != nil {
			t.Fatal(err)
		}
		defer outFile.Close()
		savedIn, savedOut := os.Stdin, os.Stdout
		os.Stdin, os.Stdout = inFile, outFile
		code := panelMain(append([]string{"local-rules"}, args...))
		os.Stdin, os.Stdout = savedIn, savedOut
		data, _ := os.ReadFile(outFile.Name())
		return code, string(data)
	}

	if code, out := run(`{"sub_key":"pkg:27","rules":[{"match":"domain","value":"a.example","action":"reject"}]}`, "sync"); code != 0 || out != reply+"\n" {
		t.Fatalf("成功：退出码 %d，输出 %q", code, out)
	}
	if code, out := run(`{"rules":[]}`, "sync"); code != 1 || out != `{"error":"这份订阅没有带订阅标识：刷新一次订阅再试；仍然没有说明主控版本太旧","success":false}`+"\n" {
		t.Fatalf("没给订阅键：退出码 %d，输出 %q", code, out)
	}
	status = 404
	if code, out := run(`{"sub_key":"pkg:27","rules":[]}`, "preview"); code != 1 || out != `{"error":"这台主控还不支持同步本地规则，请先更新主控","http_status":404,"success":false}`+"\n" {
		t.Fatalf("主控太旧：退出码 %d，输出 %q", code, out)
	}
}
