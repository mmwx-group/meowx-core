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

// ProbeResult 一个候选的本机延迟；Ms 为 nil = 超时 / 连不上。
type ProbeResult struct {
	IP string `json:"ip"`
	Ms *int   `json:"ms,omitempty"`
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
func ProbeEntries(ctx context.Context, source string, chainID int64) ([]ProbeResult, error) {
	ensureState()
	targets, err := entryoverride.ProbeTargets(normalizeSource(source), chainID)
	if err != nil {
		return nil, err
	}
	out := make([]ProbeResult, len(targets))
	var wg sync.WaitGroup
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
	return out, nil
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
