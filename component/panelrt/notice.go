package panelrt

import (
	"net/netip"
	"strings"
	"sync"
)

// 主控通知的素材（规格 miaomiaowuC Design/panel-notices.md）：内核只把「刚发生的事」原样交给外壳，
// 文字、开关、节流（同一个键 5 分钟一次）与发系统通知都在外壳（meowC 的 Dart 一侧）。
//
//   - 入口切换：经 WS 推来的 entry_failover 换上了（rev 比手上的大）就交一条，带上「IP 变没变、端口变没变、键在不在当前配置里」，
//     通不通知由外壳按规格判断。连上时的快照（entry_snapshot）与拉取来的不交：那不是刚发生的事。
//   - 文字：主控直接给了标题的消息（不认识的 type，带非空 title），给以后新增的通知类型留的口子。
//
// 订阅变更不走这里：外壳重拉之后内容真换了才通知，见 SetSubscriptionCallback。

// NoticeEvent 交给外壳的一条通知素材。Kind = "entry" | "text" | "entry_pin_released" | "po0_changed"。
//
// po0_changed（po0-v2-clients.md §5）：主控的 po0 加白配置可能变了，外壳该重拉列表。不是系统通知；只用到 Base，在单独的协程里调。
//
// entry_pin_released（entry-pick.md §2 自动回退）：本机固定的入口不可用了，已回到跟随主控。不是系统通知：外壳在 App 内提示。
// 用到 Base、ChainID、IP、Name、Group、Cause（unhealthy | removed | deleted）、Following（现在跟着的入口：名字或 IP）、
// IPs（Following 对应的 IP）、At（毫秒）。
type NoticeEvent struct {
	Kind string `json:"kind"`
	Base string `json:"base"` // 来自哪个主控

	// Kind = "entry"
	Server       string            `json:"server,omitempty"` // 规范化后的入口键（节点 server）
	IPs          []string          `json:"ips"`              // 新的入口 IP；空 = 撤销覆盖、回到 DNS
	Names        map[string]string `json:"names,omitempty"`  // 入口服务器名称（IP → 名字，只含 IPs 里的）
	Reason       string            `json:"reason,omitempty"`
	IPsChanged   bool              `json:"ipsChanged"`
	PortsChanged bool              `json:"portsChanged"`
	InConfig     bool              `json:"inConfig"`

	// Kind = "entry_pin_released"
	ChainID   int64    `json:"chainId,omitempty"`
	IP        string   `json:"ip,omitempty"`
	Name      string   `json:"name,omitempty"`
	Group     string   `json:"group,omitempty"`
	Cause     string   `json:"cause,omitempty"`
	Following []string `json:"following,omitempty"`
	At        int64    `json:"at,omitempty"`

	// Kind = "text"
	Type  string `json:"type,omitempty"` // 消息原来的 type
	Title string `json:"title,omitempty"`
	Body  string `json:"body,omitempty"`
}

var (
	noticeMu sync.RWMutex
	noticeCb func(NoticeEvent)
)

// SetNoticeCallback 通知素材的回调（meowC 经桥接回 Dart）；在收消息的协程里调，别阻塞。nil = 取消。
func SetNoticeCallback(cb func(NoticeEvent)) {
	noticeMu.Lock()
	noticeCb = cb
	noticeMu.Unlock()
}

func emitNotice(ev NoticeEvent) {
	noticeMu.RLock()
	cb := noticeCb
	noticeMu.RUnlock()
	if cb != nil {
		cb(ev)
	}
}

// noticeNames 名称表按规范化后的 IP 文本重排，只留新集合里那些 IP 的（主控给的键可能带方括号、IPv4-mapped 写法）。
func noticeNames(raw map[string]string, ips []netip.Addr) map[string]string {
	if len(raw) == 0 || len(ips) == 0 {
		return nil
	}
	in := map[netip.Addr]bool{}
	for _, ip := range ips {
		in[ip] = true
	}
	var out map[string]string
	for k, name := range raw {
		ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(k), "["), "]"))
		if err != nil {
			continue
		}
		ip = ip.WithZone("").Unmap()
		if name = strings.TrimSpace(name); !in[ip] || name == "" {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[ip.String()] = name
	}
	return out
}
