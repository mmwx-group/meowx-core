package panelrt

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/entryoverride"
	"github.com/metacubex/mihomo/log"
)

// 管理员自选转发链入口（规格 miaomiaowuC/Design/entry-pick.md §2 / §5）：给控制接口（hub/route）与 meowC 桥接用的三个操作。
//
//	SetEntryPin(source, chainID, ip)   把这台设备固定到链的某个入口（只有健康的候选才行）
//	ClearEntryPin(source, chainID)     恢复跟随主控
//	ProbeEntries(ctx, source, chainID) 本机到各健康候选的 TCP 建连耗时（直连、2 秒超时、并发）
//
// source 为空 = 按 chainID 找（只有一个主控有这条链时）。自动回退的事件经 SetNoticeCallback（Kind entry_pin_released）。

// ProbeTimeout 每个候选的 TCP 建连超时。
const ProbeTimeout = 2 * time.Second

// ProbeEntryStateTimeout 探测时顺带向主控拉最新到出口延迟的时限（拉不到不影响探测结果）。
const ProbeEntryStateTimeout = 4 * time.Second

// ProbeBudget 一次 ProbeEntries 最长要多久（调用方给的 context 别比它短）。
const ProbeBudget = ProbeEntryStateTimeout + time.Second

// ProbeResult 一个候选的本机延迟；Ms 为 nil = 超时 / 连不上。ExitMs = 主控测的这台入口到出口的延迟
// （探测时顺带向主控拉了一次最新值；不知道为 nil）。
type ProbeResult struct {
	IP     string `json:"ip"`
	Ms     *int   `json:"ms,omitempty"`
	ExitMs *int   `json:"exitMs,omitempty"`
}

// probeDial 测延迟用的拨号：直连（与连主控同一个拨号器：绑物理网卡 / routing-mark / 安卓 protect，不进自己的 TUN、不经节点、不过规则）。
// 目标是 IP，不用解析。测试里换掉。
var probeDial = func(ctx context.Context, addr string) (net.Conn, error) {
	return dialer.DialContext(ctx, "tcp", addr)
}

func normalizeSource(source string) string {
	if source == "" {
		return ""
	}
	if b, err := NormalizeBase(source); err == nil {
		return b
	}
	return source
}

// SetEntryPin 见 entryoverride.SetPin。
func SetEntryPin(source string, chainID int64, ip string) (entryoverride.PinView, error) {
	ensureState()
	return entryoverride.SetPin(normalizeSource(source), chainID, ip)
}

// ClearEntryPin 见 entryoverride.ClearPin。回有没有删掉。
func ClearEntryPin(source string, chainID int64) bool {
	ensureState()
	return entryoverride.ClearPin(normalizeSource(source), chainID)
}

// ProbeEntries 本机到链 chainID 的每个健康候选（ip:入口端口）直连 TCP 建连，记建连耗时（毫秒，至少 1）；
// 2 秒没连上 / 连不上 Ms 为 nil。全部并发，按候选顺序回。
//
// 同时：这条链来自一个已登录（会话 / 用户 API token）的通道时，经加密 RPC 拉一次 GET /user/forward/entry-state
// （主控的到出口延迟变了不推，规格 entry-pick.md §1），按快照规则应用（同 rev 补上候选），每项带上最新的 ExitMs；
// 拉不到（旧主控、连不上、超时）就用记录里现有的值，不影响探测结果。只读凭证（rt）的通道拿不到候选，不拉。
func ProbeEntries(ctx context.Context, source string, chainID int64) ([]ProbeResult, error) {
	ensureState()
	src, targets, err := entryoverride.ProbeTargets(normalizeSource(source), chainID)
	if err != nil {
		return nil, err
	}
	out := make([]ProbeResult, len(targets))
	var wg sync.WaitGroup
	if ch := tokenChannel(src); ch != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rctx, cancel := context.WithTimeout(ctx, ProbeEntryStateTimeout)
			defer cancel()
			if err := ch.pullEntryState(rctx, time.Now()); err != nil {
				log.Debugln("[Entry] 探测时拉主控的到出口延迟失败（%s）：%s", ch.host(), err)
			}
		}()
	}
	for i, t := range targets {
		out[i].IP = t.IP.String()
		wg.Add(1)
		go func(i int, t entryoverride.ProbeTarget) {
			defer wg.Done()
			if ms, ok := probeOne(ctx, t.IP, t.Port); ok {
				out[i].Ms = &ms
			}
		}(i, t)
	}
	wg.Wait()
	exit := entryoverride.ChainExitMs(src, chainID)
	for i := range out {
		if ms, ok := exit[out[i].IP]; ok {
			out[i].ExitMs = &ms
		}
	}
	return out, nil
}

// tokenChannel 主控 base 上已登录的那条通道（管理员的候选只发给已登录的连接）；没有回 nil。
func tokenChannel(base string) *channel {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	for _, c := range mgr.channels {
		if c.cfg.Base == base && c.cfg.Token != "" {
			return c
		}
	}
	return nil
}

func probeOne(parent context.Context, ip netip.Addr, port uint16) (int, bool) {
	ctx, cancel := context.WithTimeout(parent, ProbeTimeout)
	defer cancel()
	start := time.Now()
	conn, err := probeDial(ctx, net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
	if err != nil {
		return 0, false
	}
	elapsed := time.Since(start)
	_ = conn.Close()
	ms := int(elapsed.Round(time.Millisecond) / time.Millisecond)
	if ms < 1 {
		ms = 1
	}
	return ms, true
}
