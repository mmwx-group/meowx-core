package panelrt

import (
	"reflect"
	"sync"
	"testing"
	"time"
)

// 主控通知的素材（规格 miaomiaowuC Design/panel-notices.md）：推送来的、换上了的入口切换逐条交给外壳（带变没变、在不在配置里）；
// 连上时的快照、rev 不比手上大的重发不交；不认识的 type 带标题才交。
func TestRealtimeNoticeEvents(t *testing.T) {
	setup(t, "hk.test")
	var mu sync.Mutex
	var events []NoticeEvent
	SetNoticeCallback(func(ev NoticeEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	t.Cleanup(func() { SetNoticeCallback(nil) })
	got := func() []NoticeEvent {
		mu.Lock()
		defer mu.Unlock()
		return append([]NoticeEvent(nil), events...)
	}

	p := newFakePanel(t)
	p.tokens["good"] = true
	p.onConnect = func(c *fakeWS) {
		// 连上时的快照：不是刚发生的事
		_ = c.send(map[string]any{"type": "entry_snapshot", "ready": true, "entries": []any{
			map[string]any{"server": "hk.test", "chainId": 1, "ips": []string{"203.0.113.7"}, "rev": 100}}})
		// 推送：IP 真的变了；名称表里不在新集合里的那一项不带
		_ = c.send(map[string]any{"type": "entry_failover", "domain": "HK.test.", "healthyIPs": []string{"203.0.113.8", "203.0.113.8"},
			"chainId": 1, "rev": 200, "reason": " 入口故障 ", "names": map[string]any{"203.0.113.8": "香港 B", "203.0.113.7": "香港 A"}})
		// 同一组 IP 换了个 rev 的重发：交过去，但标着没变
		_ = c.send(map[string]any{"type": "entry_failover", "domain": "hk.test", "healthyIPs": []string{"203.0.113.8"}, "chainId": 1, "rev": 300})
		// rev 不比手上大：没换上，不交
		_ = c.send(map[string]any{"type": "entry_failover", "domain": "hk.test", "healthyIPs": []string{"203.0.113.9"}, "chainId": 1, "rev": 250})
		// 不在当前配置里的键
		_ = c.send(map[string]any{"type": "entry_failover", "domain": "other.test", "healthyIPs": []string{"203.0.113.1"}, "chainId": 2, "rev": 100})
		// 撤销覆盖
		_ = c.send(map[string]any{"type": "entry_failover", "domain": "hk.test", "healthyIPs": []string{}, "chainId": 1, "rev": 400})
		// 不认识的 type：带标题的交，不带的、标题不是字符串的忽略
		_ = c.send(map[string]any{"type": "dashboard_invalidate", "x": 1})
		_ = c.send(map[string]any{"type": "maintenance", "title": 5, "body": "x"})
		_ = c.send(map[string]any{"type": "maintenance", "title": " 维护通知 ", "body": "今晚 2 点重启"})
	}
	if err := Configure([]Channel{{Base: p.base, Token: "good"}}, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "notice events", func() bool { return len(got()) >= 5 })
	time.Sleep(50 * time.Millisecond)
	base := NormalizeBaseMust(t, p.base)
	want := []NoticeEvent{
		{Kind: "entry", Base: base, Server: "hk.test", IPs: []string{"203.0.113.8"}, Names: map[string]string{"203.0.113.8": "香港 B"},
			Reason: "入口故障", IPsChanged: true, InConfig: true},
		{Kind: "entry", Base: base, Server: "hk.test", IPs: []string{"203.0.113.8"}},
		{Kind: "entry", Base: base, Server: "other.test", IPs: []string{"203.0.113.1"}, IPsChanged: true},
		{Kind: "entry", Base: base, Server: "hk.test", IPs: []string{}, IPsChanged: true, InConfig: true},
		{Kind: "text", Base: base, Type: "maintenance", Title: "维护通知", Body: "今晚 2 点重启"},
	}
	if events := got(); !reflect.DeepEqual(events, want) {
		t.Fatalf("notice events =\n%+v\nwant\n%+v", events, want)
	}
}
