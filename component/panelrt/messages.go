package panelrt

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/entryoverride"
)

// 主控 → 客户端的消息（规格 §2.2，扁平 JSON，type 判别）。rev 在入口消息里是毫秒时间戳（数字），
// 在订阅消息里是指纹（字符串），所以先按原样收下再分别解析。
type message struct {
	Type       string             `json:"type"`
	Domain     string             `json:"domain"`
	HealthyIPs []string           `json:"healthyIPs"`
	ChainID    json.RawMessage    `json:"chainId"`
	Rev        json.RawMessage    `json:"rev"`
	Reason     string             `json:"reason"`
	Ports      *[]json.RawMessage `json:"ports"` // 入口端口；没有这个字段（老主控）= 只比 server，[] = 不匹配任何节点
	Names      json.RawMessage    `json:"names"` // 入口服务器名称（IP → 名字）；收原样，形状不对只丢这个字段（parseNames）
	// 管理员自选入口（entry-pick.md §1）：入口组全部成员、组名、策略；只有管理员连接才有。收原样，形状不对只丢这个字段
	Candidates json.RawMessage `json:"candidates"`
	Group      json.RawMessage `json:"group"`
	Strategy   json.RawMessage `json:"strategy"`
	Ready      *bool           `json:"ready"`
	Entries    []snapshotEntry `json:"entries"`
	Subs       *[]rawSubRev    `json:"subs"` // 没有这个字段（旧主控）= 这个主控来的全部订阅
	// 主控直接给了标题的消息（任何不认识的 type，规格 miaomiaowuC Design/panel-notices.md）；收原样，不是字符串只当没有
	Title json.RawMessage `json:"title"`
	Body  json.RawMessage `json:"body"`
}

// textOf 字符串字段的值；不是字符串（或没有）回 ""。
func textOf(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

type snapshotEntry struct {
	Server  string             `json:"server"`
	ChainID json.RawMessage    `json:"chainId"`
	IPs     []string           `json:"ips"`
	Rev     json.RawMessage    `json:"rev"`
	Ports   *[]json.RawMessage `json:"ports"` // 同 message.Ports
	Names   json.RawMessage    `json:"names"` // 同 message.Names
	// 同 message.Candidates / Group / Strategy
	Candidates json.RawMessage `json:"candidates"`
	Group      json.RawMessage `json:"group"`
	Strategy   json.RawMessage `json:"strategy"`
}

type rawSubRev struct {
	Key string          `json:"key"`
	Rev json.RawMessage `json:"rev"`
}

// parseInt64 数字或数字字符串。
func parseInt64(raw json.RawMessage) (int64, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	s := string(raw)
	if raw[0] == '"' {
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, false
		}
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
		return n, true
	}
	if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
		return int64(f), true
	}
	return 0, false
}

// parseString 字符串或数字（订阅 rev 主控定为字符串，容一手数字）。
func parseString(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	if raw[0] == '"' {
		var s string
		_ = json.Unmarshal(raw, &s)
		return s
	}
	return string(raw)
}

func parseIPs(list []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(list))
	for _, s := range list {
		s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "["), "]")
		if ip, err := netip.ParseAddr(s); err == nil {
			out = append(out, ip.Unmap())
		}
	}
	return out
}

// parsePorts 入口端口（规格 §1）：没有字段 = 零值（只比 server）；有字段时取其中合法的端口（数字或数字字符串），
// 一个都没有也是「给了、为空」= 不匹配任何节点。
func parsePorts(raw *[]json.RawMessage) entryoverride.Ports {
	if raw == nil {
		return entryoverride.Ports{}
	}
	list := make([]uint16, 0, len(*raw))
	for _, r := range *raw {
		if n, ok := parseInt64(r); ok && n > 0 && n <= 65535 {
			list = append(list, uint16(n))
		}
	}
	return entryoverride.PortList(list...)
}

// parseNames 入口服务器名称（规格 §2.2，只给界面显示）：对象，IP → 名字。只有管理员账号的连接才有这个字段。
// 不是对象回 nil（只丢这个字段，整条消息照常处理）；值不是字符串的那一项跳过。键与名字的规范化在 entryoverride 里做。
func parseNames(raw json.RawMessage) map[string]string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	var out map[string]string
	for k, v := range obj {
		var name string
		if json.Unmarshal(v, &name) != nil || name == "" { // null 解出来也是空串
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[k] = name
	}
	return out
}

// parseCandidates 入口组全部成员（entry-pick.md §1）：数组，每项 {ip, name?, healthy, exitMs?}。
// 不是数组回 nil（只丢这个字段）；ip 不合法的那一项跳过；healthy 不是 true 的都算不健康；exitMs 不是非负数 = 不知道。
func parseCandidates(raw json.RawMessage) []entryoverride.Candidate {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '[' {
		return nil
	}
	var list []map[string]json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	out := make([]entryoverride.Candidate, 0, len(list))
	for _, item := range list {
		ips := parseIPs([]string{textOf(item["ip"])})
		if len(ips) == 0 {
			continue
		}
		c := entryoverride.Candidate{IP: ips[0], Name: textOf(item["name"]), ExitMs: -1}
		_ = json.Unmarshal(item["healthy"], &c.Healthy)
		if n, ok := parseInt64(item["exitMs"]); ok && n >= 0 && n < 1<<31 {
			c.ExitMs = int(n)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ack 回执（规格 §2.5）：应用完一个键的变更后发 {"type":"entry_ack","chainId","rev"}。
type ack struct {
	ChainID int64
	Rev     int64
}

// handleMessage 处理一条消息，回要发的回执（只有经 WS 收到时才发）。origin 为空 = 经 WS 推来的。
func (c *channel) handleMessage(m *message, origin string, received time.Time) []ack {
	switch m.Type {
	case "entry_failover":
		c.noteEvent(m.Type)
		if origin == "" {
			origin = entryoverride.OriginPush
		}
		rev, hasRev := parseInt64(m.Rev)
		if !hasRev {
			rev = received.UnixMilli() // 旧主控不带 rev：按收到的时间
		}
		chainID, _ := parseInt64(m.ChainID)
		ips, names := parseIPs(m.HealthyIPs), parseNames(m.Names)
		res := entryoverride.Apply(c.cfg.Base, c.scope, origin, entryoverride.Update{
			Server: m.Domain, IPs: ips, Ports: parsePorts(m.Ports), Names: names, Rev: rev, ChainID: chainID, Reason: m.Reason,
			Candidates: parseCandidates(m.Candidates), Group: textOf(m.Group), Strategy: textOf(m.Strategy)})
		// 推送来的、刚换上的才交给外壳通知（拉取来的、rev 不比手上大的不是刚发生的事）
		if origin == entryoverride.OriginPush && res.Applied {
			ev := NoticeEvent{Kind: "entry", Base: c.cfg.Base, Server: res.Server, IPs: make([]string, 0, len(ips)),
				Names: noticeNames(names, ips), Reason: strings.TrimSpace(m.Reason),
				IPsChanged: res.IPsChanged, PortsChanged: res.PortsChanged, InConfig: res.InConfig}
			seen := map[netip.Addr]bool{}
			for _, ip := range ips {
				if ip = ip.WithZone(""); !seen[ip] { // 同表里的写法：去重（parseIPs 已经 Unmap 过）
					seen[ip] = true
					ev.IPs = append(ev.IPs, ip.String())
				}
			}
			emitNotice(ev)
		}
		// 推送的决定本机已经在用了（刚换上，或者之前就收到过）才回执；旧主控不带 rev，不回。
		// 同 rev 补字段的（reason probe：只是某台入口的 healthy 变了，entry-pick.md §1）不回执
		if hasRev && res.Server != "" && res.Rev >= rev && !(m.Reason == "probe" && !res.Applied) {
			return []ack{{ChainID: chainID, Rev: rev}}
		}
	case "entry_snapshot":
		c.noteEvent(m.Type)
		if origin == "" {
			origin = entryoverride.OriginSnapshot
		}
		return c.applySnapshot(m.Ready != nil && *m.Ready, m.Entries, origin, received)
	case "po0_changed":
		c.noteEvent(m.Type)
		c.po0Changed()
	case "subscription_changed":
		c.noteEvent(m.Type)
		c.po0Changed()
		if m.Subs == nil {
			subs.changed(c.cfg.Base, "", parseString(m.Rev))
			return nil
		}
		for _, s := range *m.Subs {
			if s.Key != "" {
				subs.changed(c.cfg.Base, s.Key, parseString(s.Rev))
			}
		}
	case "sub_snapshot":
		c.noteEvent(m.Type)
		if m.Subs != nil {
			c.applySubSnapshot(*m.Subs)
		}
	default:
		// 不认识的 type：带标题的交给外壳发通知，其余照旧忽略
		if title := textOf(m.Title); title != "" && origin == "" {
			emitNotice(NoticeEvent{Kind: "text", Base: c.cfg.Base, Type: m.Type, Title: title, Body: textOf(m.Body)})
		}
	}
	return nil
}

func (c *channel) applySnapshot(ready bool, entries []snapshotEntry, origin string, asOf time.Time) []ack {
	list := make([]entryoverride.Update, 0, len(entries))
	for _, e := range entries {
		rev, ok := parseInt64(e.Rev)
		if !ok {
			rev = asOf.UnixMilli()
		}
		chainID, _ := parseInt64(e.ChainID)
		list = append(list, entryoverride.Update{Server: e.Server, IPs: parseIPs(e.IPs), Ports: parsePorts(e.Ports),
			Names: parseNames(e.Names), Rev: rev, ChainID: chainID,
			Candidates: parseCandidates(e.Candidates), Group: textOf(e.Group), Strategy: textOf(e.Strategy)})
	}
	results := entryoverride.ApplySnapshot(c.cfg.Base, c.scope, origin, ready, asOf, list)
	var acks []ack
	for _, r := range results {
		if r.Applied {
			acks = append(acks, ack{ChainID: r.ChainID, Rev: r.Rev})
		}
	}
	return acks
}

func (c *channel) applySubSnapshot(list []rawSubRev) {
	for _, s := range list {
		if s.Key != "" {
			subs.changed(c.cfg.Base, s.Key, parseString(s.Rev))
		}
	}
}
