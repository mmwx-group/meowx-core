package panelrt

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// po0 加白配置变了（规格 miaomiaowuC/Design/po0-v2-clients.md §5）：推来的 po0_changed / subscription_changed 经通知回调与 hook 交出去，
// 30s（测试里 300ms）内合成一次、之后又变了再补一次；连上时的 sub_snapshot 不算；带 title 也不当成系统通知。
func TestPo0Changed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("exec hook test uses /bin/sh")
	}
	setup(t)
	saved := timing.subJitterMax
	timing.subJitterMax = 0
	t.Cleanup(func() { timing.subJitterMax = saved })
	po0.panels = map[string]*po0Pending{}
	out := filepath.Join(t.TempDir(), "hook.log")
	var mu sync.Mutex
	var events []NoticeEvent
	var posted []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["kind"] != "subscription_changed" {
			mu.Lock()
			posted = append(posted, body)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	SetNoticeCallback(func(ev NoticeEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	t.Cleanup(func() { SetNoticeCallback(nil) })
	counts := func() (notices, posts, execs int) {
		data, _ := os.ReadFile(out)
		mu.Lock()
		defer mu.Unlock()
		return len(events), len(posted), strings.Count(string(data), "po0_changed|po0_changed\n")
	}

	p := newFakePanel(t)
	p.tokens["good"] = true
	step := make(chan struct{})
	p.onConnect = func(c *fakeWS) {
		_ = c.send(map[string]any{"type": "sub_snapshot", "subs": []any{map[string]any{"key": "pkg:1", "rev": "r1"}}})
		<-step
		for i := 0; i < 3; i++ {
			_ = c.send(map[string]any{"type": "po0_changed", "title": "不该弹"})
		}
		<-step
		_ = c.send(map[string]any{"type": "subscription_changed", "subs": []any{map[string]any{"key": "pkg:1", "rev": "r2"}}})
	}
	hook := &Hook{
		Exec: []string{"/bin/sh", "-c", `printf '%s|%s\n' "$1" "$MEOWX_EVENT" >> "` + out + `"`, "meowx-hook"},
		URL:  srv.URL + "/api/internal/subscription-changed",
	}
	if err := Configure([]Channel{{Base: p.base, Token: "good"}}, hook); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if n, posts, execs := counts(); n+posts+execs != 0 {
		t.Fatalf("连上时的快照不该触发：%d %d %d", n, posts, execs)
	}

	start := time.Now()
	step <- struct{}{}
	waitFor(t, 3*time.Second, "first po0_changed", func() bool { n, posts, execs := counts(); return n >= 1 && posts >= 1 && execs >= 1 })
	time.Sleep(100 * time.Millisecond)
	if n, _, _ := counts(); n > 1 {
		t.Fatalf("最短间隔内通知了 %d 次", n)
	}
	// 第一次之后还有没合进去的（连发三条时第一条可能已经交出去了）或推来的订阅变更：满了最短间隔再补一次，只补一次
	step <- struct{}{}
	waitFor(t, 3*time.Second, "second po0_changed", func() bool { n, posts, execs := counts(); return n == 2 && posts == 2 && execs == 2 })
	if gap := time.Since(start); gap < timing.subMinInterval-20*time.Millisecond {
		t.Fatalf("第二次只隔了 %v", gap)
	}
	time.Sleep(timing.subMinInterval + 100*time.Millisecond)
	if n, posts, execs := counts(); n != 2 || posts != 2 || execs != 2 {
		t.Fatalf("多通知了：%d %d %d", n, posts, execs)
	}
	base := NormalizeBaseMust(t, p.base)
	mu.Lock()
	defer mu.Unlock()
	if want := (NoticeEvent{Kind: "po0_changed", Base: base}); !reflect.DeepEqual(events[0], want) {
		t.Fatalf("event = %+v", events[0])
	}
	if want := map[string]any{"kind": "po0_changed", "base": base}; !reflect.DeepEqual(posted[0], want) {
		t.Fatalf("hook body = %+v", posted[0])
	}
}

// 连发的几条落在随机等待里合成一次；停掉通道时取消排着的；只读凭证的通道不通知
func TestPo0ChangedCoalesceAndStop(t *testing.T) {
	setup(t)
	saved := timing.subJitterMax
	timing.subJitterMax = 0
	t.Cleanup(func() { timing.subJitterMax = saved })
	var mu sync.Mutex
	count := 0
	SetNoticeCallback(func(ev NoticeEvent) { mu.Lock(); count++; mu.Unlock() })
	t.Cleanup(func() { SetNoticeCallback(nil) })
	got := func() int { mu.Lock(); defer mu.Unlock(); return count }

	const base = "https://panel.example.com"
	n := &po0Notifier{panels: map[string]*po0Pending{base: {lastDelivered: time.Now().Add(-timing.subMinInterval / 2)}}}
	for i := 0; i < 3; i++ {
		n.changed(base)
	}
	time.Sleep(timing.subMinInterval + 100*time.Millisecond)
	if got() != 1 {
		t.Fatalf("通知了 %d 次", got())
	}
	n.changed(base)
	n.stop()
	time.Sleep(timing.subMinInterval + 100*time.Millisecond)
	if got() != 1 {
		t.Fatalf("停掉之后还通知：%d", got())
	}
	n.changed(base) // 停过之后还能再用
	waitFor(t, 3*time.Second, "after stop", func() bool { return got() == 2 })

	po0.panels = map[string]*po0Pending{}
	newChannel(Channel{Base: base, RT: "ro"}).handleMessage(&message{Type: "subscription_changed"}, "", time.Now())
	if len(po0.panels) != 0 {
		t.Fatal("rt 通道不该通知")
	}
}
