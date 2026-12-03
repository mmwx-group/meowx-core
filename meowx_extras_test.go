package main

import (
	"os"
	"path/filepath"
	"testing"
)

// 用例逐条对照 MeowX App/Tests/NodeExtrasMatcherTests.swift
func extrasTestEntry(name, payload, typ, server string, port int) extrasEntry {
	e := extrasEntry{name: name, payload: map[string]any{"p": payload}, same: payload}
	e.key, e.hasKey = newExtrasKey(typ, server, port)
	return e
}

func extrasTestLocal(name, typ, server string, port int) extrasLocal {
	l := extrasLocal{name: name}
	l.key, l.hasKey = newExtrasKey(typ, server, port)
	return l
}

func extrasPick(m map[string]extrasEntry, name string) string {
	if e, ok := m[name]; ok {
		return e.same
	}
	return ""
}

func TestExtrasKeyNormalization(t *testing.T) {
	a, _ := newExtrasKey(" VLESS ", "Node.Example.com", 443)
	b, _ := newExtrasKey("vless", "node.example.com", 443)
	if a != b {
		t.Fatal("type / server 应不分大小写、去空白")
	}
	for _, c := range []struct {
		typ, server string
		port        int
	}{{"vless", "a.com", 0}, {"", "a.com", 443}, {"vless", " ", 443}} {
		if _, ok := newExtrasKey(c.typ, c.server, c.port); ok {
			t.Fatalf("三项缺一不应成键：%v", c)
		}
	}
}

func TestExtrasLocalsFromConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte(`proxies:
  - {name: a, type: vless, server: A.example.com, port: 443}
  - {name: m, type: mieru, server: 1.2.3.4, port-range: "20000-20100"}
  - {name: s, type: ss, server: 5.6.7.8, port: "8388"}
`), 0o644)
	got := extrasLocalsFromConfig(path)
	want := []extrasLocal{extrasTestLocal("a", "vless", "a.example.com", 443), extrasTestLocal("m", "mieru", "1.2.3.4", 20000), extrasTestLocal("s", "ss", "5.6.7.8", 8388)}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%d: got %v want %v", i, got[i], want[i])
		}
	}
}

func TestExtrasExactName(t *testing.T) {
	entries := []extrasEntry{{name: "香港 01", payload: map[string]any{"p": "gold"}, same: "gold"}}
	r := extrasResolve([]extrasLocal{extrasTestLocal("香港 01", "vless", "hk.example.com", 443)}, entries)
	if extrasPick(r, "香港 01") != "gold" {
		t.Fatal("名字相同应直接用（旧主控不带键也照常）")
	}
	if len(extrasResolve([]extrasLocal{extrasTestLocal("别的", "vless", "x.example.com", 443)}, entries)) != 0 {
		t.Fatal("名字、键都对不上不应显示")
	}
}

func TestExtrasRenamedNodes(t *testing.T) {
	entries := []extrasEntry{
		extrasTestEntry("香港 01", "gold", "vless", "hk.example.com", 443),
		extrasTestEntry("日本 01", "silver", "trojan", "jp.example.com", 2053),
	}
	r := extrasResolve([]extrasLocal{
		extrasTestLocal("「2」香港 01 87.5GB📊 30天⏳", "vless", "HK.example.com", 443),
		extrasTestLocal("东京精品线路", "trojan", "jp.example.com", 2053),
		extrasTestLocal("美国 01", "vless", "us.example.com", 443),
	}, entries)
	if extrasPick(r, "「2」香港 01 87.5GB📊 30天⏳") != "gold" || extrasPick(r, "东京精品线路") != "silver" || extrasPick(r, "美国 01") != "" {
		t.Fatalf("按键认改名节点失败：%v", r)
	}
}

func TestExtrasSameNameDifferentProtocols(t *testing.T) {
	entries := []extrasEntry{
		extrasTestEntry("香港 01", "from-vless", "vless", "hk.example.com", 443),
		extrasTestEntry("香港 01", "from-anytls", "anytls", "hk.example.com", 8443),
	}
	r := extrasResolve([]extrasLocal{
		extrasTestLocal("香港 01", "vless", "hk.example.com", 443),
		extrasTestLocal("香港 01 (2)", "anytls", "hk.example.com", 8443),
	}, entries)
	if extrasPick(r, "香港 01") != "from-vless" || extrasPick(r, "香港 01 (2)") != "from-anytls" {
		t.Fatalf("同名几个协议应取键相同的那条：%v", r)
	}
}

func TestExtrasCollidingKeys(t *testing.T) {
	parent := extrasTestEntry("香港 01", "host", "vless", "hk.example.com", 443)
	child := extrasTestEntry("香港 01-落地美国", "us-exit", "vless", "hk.example.com", 443)
	r := extrasResolve([]extrasLocal{
		extrasTestLocal("「2」香港 01 30天⏳", "vless", "hk.example.com", 443),
		extrasTestLocal("「2」香港 01-落地美国 30天⏳", "vless", "hk.example.com", 443),
	}, []extrasEntry{parent, child})
	if extrasPick(r, "「2」香港 01 30天⏳") != "host" || extrasPick(r, "「2」香港 01-落地美国 30天⏳") != "us-exit" {
		t.Fatalf("键撞了应按原名包含关系挑：%v", r)
	}
	if len(extrasResolve([]extrasLocal{extrasTestLocal("精品线路", "vless", "hk.example.com", 443)}, []extrasEntry{parent, child})) != 0 {
		t.Fatal("挑不出且内容不同不应显示")
	}
	same := []extrasEntry{parent, extrasTestEntry("香港 01-备用", "host", "vless", "hk.example.com", 443)}
	if extrasPick(extrasResolve([]extrasLocal{extrasTestLocal("精品线路", "vless", "hk.example.com", 443)}, same), "精品线路") != "host" {
		t.Fatal("内容相同用哪条都对")
	}
}

func TestExtrasEntriesFrom(t *testing.T) {
	obj := map[string]any{"success": true, "nodes": []any{
		map[string]any{"name": "香港 01", "medal": "gold", "routes": []any{}, "type": "vless", "server": "hk.example.com", "port": float64(443)},
		map[string]any{"name": "旧主控", "medal": "silver", "routes": []any{}},
		map[string]any{"name": "", "medal": "gold"},
	}}
	got, err := extrasEntriesFrom(obj, "medal", "routes")
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v %v", got, err)
	}
	if k, _ := newExtrasKey("vless", "hk.example.com", 443); !got[0].hasKey || got[0].key != k {
		t.Fatal("新版回包应带键")
	}
	if got[1].hasKey || got[1].payload["medal"] != "silver" {
		t.Fatal("旧版回包不带键也解得出")
	}
	if _, err := extrasEntriesFrom(map[string]any{"success": false, "error": "x"}); err == nil {
		t.Fatal("success=false 应报错")
	}
	// 按名字的索引叠上按本地认出的：本地读不到时只按名字
	idx := extrasIndex(nil, got)
	if idx["香港 01"].payload["medal"] != "gold" || idx["旧主控"].payload["medal"] != "silver" {
		t.Fatal("本地读不到时应按名字给")
	}
	idx = extrasIndex([]extrasLocal{extrasTestLocal("「2」香港 01 30天⏳", "vless", "hk.example.com", 443)}, got)
	if idx["「2」香港 01 30天⏳"].payload["medal"] != "gold" {
		t.Fatal("改名节点应按键认出")
	}
}
