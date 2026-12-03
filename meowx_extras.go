package main

// meowx-core panel extras [<config.yaml>]：节点的三网回程奖牌与解锁检测结论（同客户端的 ReturnRoutesStore / UnlocksStore，
// 认节点的规则同 MeowX App/Shared/Stores/NodeExtrasMatcher.swift、meowC lib/meowx/panel/node_match.dart）。
//
// 先问 /user/features，开着才拉 /user/return-routes、/user/unlocks（各拿各的：一个失败另一个照样给，failed 里写哪个没拿到）；
// 再按本地运行配置里的节点认（缺省 /etc/meowx/run/config.yaml）：名字相同的优先，对不上按 type / server / port
// （主控的套餐订阅会给节点改名）。输出：
//
//	{"success":true,"features":{"return_routes":true,"unlock_check":true},
//	 "nodes":{"本地节点名":{"medal":"gold","routes":[…],"unlocks":[…]}},"failed":["unlocks"]}
//
// 外壳（OpenWrt / 飞牛）负责缓存与节流：主控按需拉，别每次开页面都打。

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// 认节点的第二把钥匙：type / server / port（type、server 归一成小写、去空白）。三项缺一不成键
type extrasKey struct {
	typ    string
	server string
	port   int
}

func newExtrasKey(typ, server string, port int) (extrasKey, bool) {
	typ = strings.ToLower(strings.TrimSpace(typ))
	server = strings.ToLower(strings.TrimSpace(server))
	if typ == "" || server == "" || port <= 0 {
		return extrasKey{}, false
	}
	return extrasKey{typ, server, port}, true
}

// 本地订阅里的一个节点：名字 + 键
type extrasLocal struct {
	name   string
	key    extrasKey
	hasKey bool
}

// 主控回包里的一个节点条目：名字、键、要展示的内容（比较「内容是否相同」用它的 JSON）
type extrasEntry struct {
	name    string
	key     extrasKey
	hasKey  bool
	payload map[string]any
	same    string
}

// 运行配置里的节点。mieru 只写 port-range 时 port 为 0：取范围起点（主控给的也是范围的第一个端口）
func extrasLocalsFromConfig(path string) []extrasLocal {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if yaml.Unmarshal(data, &doc) != nil {
		return nil
	}
	out := make([]extrasLocal, 0, len(doc.Proxies))
	for _, p := range doc.Proxies {
		name, _ := p["name"].(string)
		if strings.TrimSpace(name) == "" {
			continue
		}
		typ, _ := p["type"].(string)
		server, _ := p["server"].(string)
		port := akileYAMLPort(p["port"])
		if port == 0 {
			if r, ok := p["port-range"].(string); ok {
				first, _, _ := strings.Cut(r, "-")
				if n, err := strconv.Atoi(strings.TrimSpace(first)); err == nil && n > 0 && n < 65536 {
					port = n
				}
			}
		}
		k, ok := newExtrasKey(typ, server, port)
		out = append(out, extrasLocal{name: name, key: k, hasKey: ok})
	}
	return out
}

// 主控回包 {success, nodes:[{name, type?, server?, port?, …内容}]} → 条目。fields：要展示的内容字段
func extrasEntriesFrom(obj map[string]any, fields ...string) ([]extrasEntry, error) {
	if ok, _ := obj["success"].(bool); !ok {
		return nil, panelServerError(obj, "主控没有给出结果")
	}
	list, _ := obj["nodes"].([]any)
	out := make([]extrasEntry, 0, len(list))
	for _, item := range list {
		m, _ := item.(map[string]any)
		name, _ := m["name"].(string)
		if m == nil || name == "" {
			continue
		}
		e := extrasEntry{name: name, payload: map[string]any{}}
		typ, _ := m["type"].(string)
		server, _ := m["server"].(string)
		port := 0
		if f, ok := m["port"].(float64); ok {
			port = int(f)
		}
		e.key, e.hasKey = newExtrasKey(typ, server, port)
		for _, f := range fields {
			if v, ok := m[f]; ok && v != nil {
				e.payload[f] = v
			}
		}
		if len(e.payload) == 0 {
			continue
		}
		if b, err := json.Marshal(e.payload); err == nil {
			e.same = string(b)
		}
		out = append(out, e)
	}
	return out, nil
}

// 给本地每个节点找主控那边对应的条目（规则同 NodeExtrasMatcher.resolve）：
//  1. 名字相同的优先；同名有多条（一个名字下几个协议）时取键也相同的那条，没有就取最后一条；
//  2. 名字对不上按键找：只有一条就是它；有多条时挑原名包含在本地名字里的、取原名最长的；
//     还挑不出：几条内容都一样就用第一条，不一样就不显示（宁可没有图标，也不显示别的节点的结论）。
func extrasResolve(locals []extrasLocal, entries []extrasEntry) map[string]extrasEntry {
	out := map[string]extrasEntry{}
	if len(locals) == 0 || len(entries) == 0 {
		return out
	}
	byName := map[string][]extrasEntry{}
	byKey := map[extrasKey][]extrasEntry{}
	for _, e := range entries {
		byName[e.name] = append(byName[e.name], e)
		if e.hasKey {
			byKey[e.key] = append(byKey[e.key], e)
		}
	}
	allSame := func(list []extrasEntry) bool {
		for _, e := range list[1:] {
			if e.same != list[0].same {
				return false
			}
		}
		return true
	}
	for _, l := range locals {
		if same := byName[l.name]; len(same) > 0 {
			pick := same[len(same)-1]
			for i := len(same) - 1; i >= 0; i-- {
				if l.hasKey && same[i].hasKey && same[i].key == l.key {
					pick = same[i]
					break
				}
			}
			out[l.name] = pick
			continue
		}
		if !l.hasKey {
			continue
		}
		candidates := byKey[l.key]
		if len(candidates) == 0 {
			continue
		}
		if len(candidates) == 1 {
			out[l.name] = candidates[0]
			continue
		}
		var contained []extrasEntry
		longest := 0
		for _, c := range candidates {
			if c.name != "" && strings.Contains(l.name, c.name) {
				contained = append(contained, c)
				if n := utf8.RuneCountInString(c.name); n > longest {
					longest = n
				}
			}
		}
		if len(contained) > 0 {
			var best []extrasEntry
			for _, c := range contained {
				if utf8.RuneCountInString(c.name) == longest {
					best = append(best, c)
				}
			}
			if len(best) == 1 || allSame(best) {
				out[l.name] = best[0]
				continue
			}
		}
		if allSame(candidates) {
			out[l.name] = candidates[0]
		}
	}
	return out
}

// 按名字的索引（后写的生效）叠上按本地节点认出来的：界面按本地节点名查。本地配置读不到时只有按名字的
func extrasIndex(locals []extrasLocal, entries []extrasEntry) map[string]extrasEntry {
	out := map[string]extrasEntry{}
	for _, e := range entries {
		out[e.name] = e
	}
	for name, e := range extrasResolve(locals, entries) {
		out[name] = e
	}
	return out
}

func panelExtras(args []string) (any, error) {
	st, err := loadPanelState()
	if err != nil {
		return nil, err
	}
	configPath := akileDefaultNodes
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		configPath = args[0]
	}
	feat, err := panelRPC(st.Base, "/user/features", "GET", st.Token, nil)
	if err != nil {
		return nil, err
	}
	if ok, _ := feat["success"].(bool); !ok {
		return nil, panelServerError(feat, "取主控功能开关失败（会话可能已失效，请重新登录）")
	}
	routesOn, _ := feat["return_routes"].(bool)
	unlocksOn, _ := feat["unlock_check"].(bool)
	locals := extrasLocalsFromConfig(configPath)
	nodes := map[string]map[string]any{}
	put := func(index map[string]extrasEntry) {
		for name, e := range index {
			n := nodes[name]
			if n == nil {
				n = map[string]any{}
				nodes[name] = n
			}
			for k, v := range e.payload {
				n[k] = v
			}
		}
	}
	failed := []string{}
	fetch := func(path string, fields ...string) {
		obj, err := panelRPC(st.Base, path, "GET", st.Token, nil)
		if err == nil {
			var entries []extrasEntry
			if entries, err = extrasEntriesFrom(obj, fields...); err == nil {
				// 解锁只留有结论的
				kept := entries[:0]
				for _, e := range entries {
					if list, ok := e.payload["unlocks"].([]any); ok && len(list) == 0 {
						continue
					}
					kept = append(kept, e)
				}
				put(extrasIndex(locals, kept))
				return
			}
		}
		failed = append(failed, strings.TrimPrefix(strings.ReplaceAll(path, "-", "_"), "/user/"))
	}
	if routesOn {
		fetch("/user/return-routes", "medal", "routes")
	}
	if unlocksOn {
		fetch("/user/unlocks", "unlocks")
	}
	if (routesOn || unlocksOn) && len(failed) == btoi(routesOn)+btoi(unlocksOn) {
		return nil, errors.New("取节点回程 / 解锁失败")
	}
	out := map[string]any{
		"success":  true,
		"features": map[string]any{"return_routes": routesOn, "unlock_check": unlocksOn},
		"nodes":    nodes,
	}
	if len(failed) > 0 {
		out["failed"] = failed
	}
	return out, nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
