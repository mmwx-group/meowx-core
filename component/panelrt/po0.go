package panelrt

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"
)

// po0 加白配置变了（规格 miaomiaowuC/Design/po0-v2-clients.md §5）：主控推 {"type":"po0_changed"}（不带 token），内核不拉列表，
// 只叫外壳重拉一次 GET /user/po0-servers。推来的 subscription_changed 也算一次（节点变了，po0 那几台可能跟着变）；
// 连上时的 sub_snapshot 不算，否则每次重连都拉。
//
// 两条路都交：通知回调（meowC，NoticeEvent.Kind = "po0_changed"，只有 Base）和 PUT /meowx/realtime 配的 hook：
//   - Exec：参数末尾追加 "po0_changed"；环境变量 MEOWX_EVENT=po0_changed。
//   - URL：POST {"kind":"po0_changed","base"}。
//
// 节奏同订阅变更：通知前随机等 0–10s，同一个主控 30s 内至多通知一次——不丢：这期间又变了就等到 30s 满了再通知一次。
// 总开关关着不拉由外壳判断（内核不知道）。
type po0Notifier struct {
	mu     sync.Mutex
	panels map[string]*po0Pending // 主控 base
}

type po0Pending struct {
	timer         *time.Timer // 不为空 = 有一次通知在排队
	lastDelivered time.Time
}

var po0 = &po0Notifier{panels: map[string]*po0Pending{}}

// 只读凭证（rt）的通道没有登录，拉不了 po0 列表，不通知
func (c *channel) po0Changed() {
	if c.cfg.Token != "" {
		po0.changed(c.cfg.Base)
	}
}

func (n *po0Notifier) changed(base string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.panels[base]
	if st == nil {
		st = &po0Pending{}
		n.panels[base] = st
	}
	if st.timer != nil {
		return // 已经排着了
	}
	delay := randomJitter(timing.subJitterMax)
	if !st.lastDelivered.IsZero() {
		if wait := time.Until(st.lastDelivered.Add(timing.subMinInterval)); wait > delay {
			delay = wait
		}
	}
	var timer *time.Timer
	timer = time.AfterFunc(delay, func() {
		n.mu.Lock()
		if st.timer != timer {
			n.mu.Unlock()
			return // 已经取消
		}
		st.timer, st.lastDelivered = nil, time.Now()
		n.mu.Unlock()
		deliverPo0Changed(base)
	})
	st.timer = timer
}

// stop 取消排着的通知（停掉实时通道时）。
func (n *po0Notifier) stop() {
	n.mu.Lock()
	for _, st := range n.panels {
		if st.timer != nil {
			st.timer.Stop()
			st.timer = nil
		}
	}
	n.mu.Unlock()
}

func deliverPo0Changed(base string) {
	log.Infoln("[MeowX] 主控 %s 的 po0 加白配置可能变了，通知外壳重拉", hostOf(base))
	emitNotice(NoticeEvent{Kind: eventPo0Changed, Base: base})
	subs.mu.Lock()
	hook := subs.hook
	subs.mu.Unlock()
	if hook == nil {
		return
	}
	if len(hook.Exec) > 0 {
		go runPo0ExecHook(hook.Exec)
	}
	if hook.URL != "" {
		body, _ := json.Marshal(map[string]string{"kind": eventPo0Changed, "base": base})
		go postHookBody(hook.URL, body, "po0 配置变更")
	}
}

func runPo0ExecHook(args []string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], append(append([]string{}, args[1:]...), eventPo0Changed)...)
	cmd.Env = append(os.Environ(), "MEOWX_EVENT="+eventPo0Changed)
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Warnln("[MeowX] po0 配置变更回调 %s 失败：%s %s", args[0], err, strings.TrimSpace(string(out)))
	}
}
