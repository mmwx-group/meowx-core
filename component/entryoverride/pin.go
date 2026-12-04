package entryoverride

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"
)

// 管理员自选转发链入口（规格 miaomiaowuC/Design/entry-pick.md）：
//
//   - 主控只给管理员连接的记录带 candidates（入口组全部成员 + 是否健康 + 到出口延迟）、group、strategy。
//     新 rev 没带 = 清掉；同 rev 带了（reason probe：只是某台的 healthy 变了）= 换上，不算变更。
//   - 本机固定（pins）：键（主控, chainId），一条链只有一个。只影响这台设备的新连接：Lookup 时这条记录的链有固定、
//     固定的 IP 在这条记录的 candidates 里 healthy:true → 只用它；否则照旧用主控的 ips。固定不改主控的覆盖本身。
//   - 自动回退：任何一次更新（推送、快照、拉取）之后，固定的 IP 在候选里 healthy:false / 不在候选里了 / 链没了
//     → 清掉固定、记一行日志、交给 SetPinReleaseHandler 注册的回调（界面弹提示）。清掉就没了，只回退一次。
//   - 落盘在覆盖表同目录的 entry-pins.json；记录过期 / 被清（退出登录、删掉主控的全部订阅）时固定跟着清，不提醒。

// Candidate 入口组的一个成员。
type Candidate struct {
	IP      netip.Addr
	Name    string
	Healthy bool
	ExitMs  int // 主控测的这台入口到出口的总延迟（毫秒）；< 0 = 不知道
}

// CandidateView 候选的 JSON 写法（与主控的线上格式相同）。
type CandidateView struct {
	IP      string `json:"ip"`
	Name    string `json:"name,omitempty"`
	Healthy bool   `json:"healthy"`
	ExitMs  *int   `json:"exitMs,omitempty"`
}

// PinView 本机固定（View.Pinned）。
type PinView struct {
	IP       string `json:"ip"`
	PinnedAt int64  `json:"pinnedAt"` // 毫秒
}

type pinKey struct {
	source  string
	chainID int64
}

type pin struct {
	source   string
	chainID  int64
	ip       netip.Addr
	pinnedAt time.Time
	// 固定时记下的入口名与组名：链被删掉、记录都没了时回退提示还写得出名字
	name  string
	group string
}

// 回退原因（PinRelease.Cause）
const (
	PinCauseUnhealthy = "unhealthy" // 主控判定异常
	PinCauseRemoved   = "removed"   // 已移出入口组
	PinCauseDeleted   = "deleted"   // 链已删除
)

// PinRelease 一次自动回退（交给界面提示）。
type PinRelease struct {
	Source  string
	ChainID int64
	IP      string
	Name    string // 固定的那台入口的名字（主控给了才有）
	Group   string
	Cause   string
	// Following 回退之后跟着主控在用的入口（「名称」或 IP），FollowIPs 是对应的 IP
	Following []string
	FollowIPs []string
	At        time.Time
}

var (
	pinHookMu  sync.RWMutex
	pinRelease func(PinRelease)
)

// SetPinReleaseHandler 注册自动回退的回调（component/panelrt 注册，转成给外壳的事件）；在应用更新的协程里调，别阻塞。nil = 取消。
func SetPinReleaseHandler(fn func(PinRelease)) {
	pinHookMu.Lock()
	pinRelease = fn
	pinHookMu.Unlock()
}

func emitPinReleases(list []PinRelease) {
	if len(list) == 0 {
		return
	}
	pinHookMu.RLock()
	fn := pinRelease
	pinHookMu.RUnlock()
	if fn == nil {
		return
	}
	for _, r := range list {
		fn(r)
	}
}

// MARK: - 候选的规范化

// normalizeCandidates 去掉无效 IP 与重复的（留第一个），名字去空白截长；一个都不剩回 nil（= 没有候选，界面不给选）。
func normalizeCandidates(in []Candidate) []Candidate {
	if len(in) == 0 {
		return nil
	}
	out := make([]Candidate, 0, len(in))
	seen := map[netip.Addr]bool{}
	for _, c := range in {
		if !c.IP.IsValid() {
			continue
		}
		c.IP = c.IP.WithZone("").Unmap()
		if seen[c.IP] {
			continue
		}
		seen[c.IP] = true
		c.Name = cleanLabel(c.Name)
		if c.ExitMs < 0 {
			c.ExitMs = -1
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// cleanLabel 组名 / 策略 / 入口名：去首尾空白、截到 MaxNameLength 个字符。
func cleanLabel(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > MaxNameLength {
		s = strings.TrimSpace(string(r[:MaxNameLength]))
	}
	return s
}

func candidatesJSON(list []Candidate) []CandidateView {
	if len(list) == 0 {
		return nil
	}
	out := make([]CandidateView, len(list))
	for i, c := range list {
		out[i] = CandidateView{IP: c.IP.String(), Name: c.Name, Healthy: c.Healthy}
		if c.ExitMs >= 0 {
			ms := c.ExitMs
			out[i].ExitMs = &ms
		}
	}
	return out
}

func candidatesFromJSON(list []CandidateView) []Candidate {
	if len(list) == 0 {
		return nil
	}
	out := make([]Candidate, 0, len(list))
	for _, v := range list {
		ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(v.IP), "["), "]"))
		if err != nil {
			continue
		}
		c := Candidate{IP: ip, Name: v.Name, Healthy: v.Healthy, ExitMs: -1}
		if v.ExitMs != nil {
			c.ExitMs = *v.ExitMs
		}
		out = append(out, c)
	}
	return normalizeCandidates(out)
}

func (e *entry) candidate(ip netip.Addr) (Candidate, bool) {
	for _, c := range e.candidates {
		if c.IP == ip {
			return c, true
		}
	}
	return Candidate{}, false
}

// MARK: - 生效与回退

// pinForLocked 这条记录的链现在生效的固定：固定的 IP 在这条记录的候选里且健康，否则 nil。
func (t *table) pinForLocked(e *entry) *pin {
	if len(t.pins) == 0 || e.chainID == 0 {
		return nil
	}
	p := t.pins[pinKey{e.source, e.chainID}]
	if p == nil {
		return nil
	}
	if c, ok := e.candidate(p.ip); ok && c.Healthy {
		return p
	}
	return nil
}

// chainEntriesLocked 一条链（主控, chainId）的全部记录（含撤销后留着记 rev 的空记录），按键排序。
func (t *table) chainEntriesLocked(source string, chainID int64) []*entry {
	var out []*entry
	for _, e := range t.entries {
		if e.chainID == chainID && e.source == source && chainID != 0 {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].server < out[j].server })
	return out
}

// pinCauseLocked 固定还成立回 ""，否则回回退原因。
func (t *table) pinCauseLocked(p *pin) string {
	list := t.chainEntriesLocked(p.source, p.chainID)
	if len(list) == 0 {
		return PinCauseDeleted
	}
	listed := false
	for _, e := range list {
		if c, ok := e.candidate(p.ip); ok {
			if c.Healthy {
				return ""
			}
			listed = true
		}
	}
	if listed {
		return PinCauseUnhealthy
	}
	return PinCauseRemoved
}

// checkPinsLocked 一次更新之后查全部固定，该回退的清掉、落盘，回要交给界面的回退。
func (t *table) checkPinsLocked(at time.Time, _ string) []PinRelease {
	if len(t.pins) == 0 {
		return nil
	}
	var out []PinRelease
	for k, p := range t.pins {
		cause := t.pinCauseLocked(p)
		if cause == "" {
			continue
		}
		delete(t.pins, k)
		r := PinRelease{Source: p.source, ChainID: p.chainID, IP: p.ip.String(), Cause: cause, At: at}
		r.Name, r.Group = t.ipNameLocked(p.source, p.chainID, p.ip), t.chainGroupLocked(p.source, p.chainID)
		if r.Name == "" {
			r.Name = p.name
		}
		if r.Group == "" {
			r.Group = p.group
		}
		r.Following, r.FollowIPs = t.followingLocked(p.source, p.chainID)
		out = append(out, r)
		// 名字带全角括号时后面不空格（规格 §4：「深圳入口 C（198.51.100.7）不可用」），只有 IP 时空一格
		label := ipLabel(r.Name, p.ip)
		if r.Name == "" {
			label += " "
		}
		log.Warnln("[Entry] chain %d：固定的入口 %s不可用（%s），回到跟随主控（%s）",
			p.chainID, label, causeText(cause), followText(r.Following))
	}
	if len(out) > 0 {
		t.savePinsLocked()
		sort.Slice(out, func(i, j int) bool { return out[i].ChainID < out[j].ChainID })
	}
	return out
}

// dropOrphanPinsLocked 链的记录都没了（过期 / 被清）的固定丢掉，不提醒。回丢掉的条数。
func (t *table) dropOrphanPinsLocked() int {
	n := 0
	for k, p := range t.pins {
		if len(t.chainEntriesLocked(p.source, p.chainID)) == 0 {
			delete(t.pins, k)
			n++
		}
	}
	return n
}

// clearPinsLocked 清掉来自这个主控的固定（source 为空清掉全部）。回清掉的条数。
func (t *table) clearPinsLocked(source string) int {
	n := 0
	for k, p := range t.pins {
		if source == "" || p.source == source {
			delete(t.pins, k)
			n++
		}
	}
	if n > 0 {
		t.savePinsLocked()
	}
	return n
}

func (t *table) ipNameLocked(source string, chainID int64, ip netip.Addr) string {
	for _, e := range t.chainEntriesLocked(source, chainID) {
		if c, ok := e.candidate(ip); ok && c.Name != "" {
			return c.Name
		}
		if name := e.names[ip]; name != "" {
			return name
		}
	}
	return ""
}

func (t *table) chainGroupLocked(source string, chainID int64) string {
	for _, e := range t.chainEntriesLocked(source, chainID) {
		if e.group != "" {
			return e.group
		}
	}
	return ""
}

// followingLocked 这条链现在主控在用的入口（各记录 ips 的并集，按记录键与主控给的顺序）：名字（没有就 IP）与 IP。
func (t *table) followingLocked(source string, chainID int64) (labels, ips []string) {
	seen := map[netip.Addr]bool{}
	for _, e := range t.chainEntriesLocked(source, chainID) {
		for _, ip := range e.ips {
			if seen[ip] {
				continue
			}
			seen[ip] = true
			name := t.ipNameLocked(source, chainID, ip)
			if name == "" {
				name = ip.String()
			}
			labels = append(labels, name)
			ips = append(ips, ip.String())
		}
	}
	return labels, ips
}

func ipLabel(name string, ip netip.Addr) string {
	if name == "" {
		return ip.String()
	}
	return name + "（" + ip.String() + "）"
}

func causeText(cause string) string {
	switch cause {
	case PinCauseUnhealthy:
		return "主控判定异常"
	case PinCauseRemoved:
		return "已移出入口组"
	default:
		return "链已删除"
	}
}

func followText(labels []string) string {
	if len(labels) == 0 {
		return "回到 DNS"
	}
	return strings.Join(labels, "、")
}

func chainText(group string, chainID int64) string {
	if group == "" {
		return "chain " + strconv.FormatInt(chainID, 10)
	}
	return group + "（chain " + strconv.FormatInt(chainID, 10) + "）"
}

// MARK: - 设置 / 解除

// 设置固定的错误
var (
	ErrNoChain       = errors.New("没有这条转发链的入口记录")
	ErrNoCandidates  = errors.New("这条链没有候选入口（只有管理员账号登录的连接才能选）")
	ErrNotCandidate  = errors.New("这个地址不是这条链的入口")
	ErrUnhealthy     = errors.New("这个入口现在被主控判定不可用")
	ErrAmbiguousLink = errors.New("几个主控都有这条链，要写明 source")
)

// resolveSourceLocked source 为空时：这个 chainId 只出现在一个主控的记录里就用它。
func (t *table) resolveSourceLocked(source string, chainID int64) (string, error) {
	if source != "" {
		if len(t.chainEntriesLocked(source, chainID)) == 0 {
			return "", ErrNoChain
		}
		return source, nil
	}
	found := ""
	for _, e := range t.entries {
		if e.chainID != chainID || chainID == 0 {
			continue
		}
		if found != "" && found != e.source {
			return "", ErrAmbiguousLink
		}
		found = e.source
	}
	if found == "" {
		return "", ErrNoChain
	}
	return found, nil
}

// SetPin 把这台设备固定到链（source, chainID）的入口 ipText。source 为空 = 按 chainID 找（只有一个主控有这条链时）。
// 只有记录带候选（管理员连接）、ipText 是健康的候选才行。只影响新连接，已经连着的不断开。
func SetPin(source string, chainID int64, ipText string) (PinView, error) {
	ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(ipText), "["), "]"))
	if err != nil {
		return PinView{}, ErrNotCandidate
	}
	ip = ip.WithZone("").Unmap()
	tbl.mu.Lock()
	src, err := tbl.resolveSourceLocked(source, chainID)
	if err != nil {
		tbl.mu.Unlock()
		return PinView{}, err
	}
	list := tbl.chainEntriesLocked(src, chainID)
	hasCandidates, listed, healthy := false, false, false
	for _, e := range list {
		if len(e.candidates) > 0 {
			hasCandidates = true
		}
		if c, ok := e.candidate(ip); ok {
			listed = true
			healthy = healthy || c.Healthy
		}
	}
	switch {
	case !hasCandidates:
		err = ErrNoCandidates
	case !listed:
		err = ErrNotCandidate
	case !healthy:
		err = ErrUnhealthy
	}
	if err != nil {
		tbl.mu.Unlock()
		return PinView{}, err
	}
	k := pinKey{src, chainID}
	if p := tbl.pins[k]; p != nil && p.ip == ip {
		view := PinView{IP: ip.String(), PinnedAt: p.pinnedAt.UnixMilli()}
		tbl.mu.Unlock()
		return view, nil
	}
	name, group := tbl.ipNameLocked(src, chainID, ip), tbl.chainGroupLocked(src, chainID)
	p := &pin{source: src, chainID: chainID, ip: ip, pinnedAt: now(), name: name, group: group}
	tbl.pins[k] = p
	tbl.savePinsLocked()
	tbl.mu.Unlock()
	log.Warnln("[Entry] %s：固定入口 %s，只在这台设备", chainText(group, chainID), ipLabel(name, ip))
	return PinView{IP: ip.String(), PinnedAt: p.pinnedAt.UnixMilli()}, nil
}

// ClearPin 恢复跟随主控（删掉链的固定）。source 为空 = 按 chainID 找。回有没有删掉。
func ClearPin(source string, chainID int64) bool {
	tbl.mu.Lock()
	var removed *pin
	for k, p := range tbl.pins {
		if p.chainID == chainID && (source == "" || p.source == source) {
			removed = p
			delete(tbl.pins, k)
			break
		}
	}
	if removed == nil {
		tbl.mu.Unlock()
		return false
	}
	tbl.savePinsLocked()
	following, _ := tbl.followingLocked(removed.source, chainID)
	tbl.mu.Unlock()
	log.Warnln("[Entry] chain %d：恢复跟随主控（%s）", chainID, followText(following))
	return true
}

// ProbeTarget 本机测入口延迟的一个目标。
type ProbeTarget struct {
	IP   netip.Addr
	Port uint16
}

// ProbeTargets 链（source, chainID）每个健康候选的 ip:入口端口（端口 = 这条链记录的入口端口里的第一个；
// 主控没给端口时取当前配置里用这个 server 的节点的端口），另回解析出的主控（source 为空时按 chainID 找到的）。
// 没有候选 / 不知道端口回错误。
func ProbeTargets(source string, chainID int64) (string, []ProbeTarget, error) {
	tbl.mu.Lock()
	src, err := tbl.resolveSourceLocked(source, chainID)
	if err != nil {
		tbl.mu.Unlock()
		return "", nil, err
	}
	list := tbl.chainEntriesLocked(src, chainID)
	var port uint16
	var keys []string
	seen := map[netip.Addr]bool{}
	var ipsList []netip.Addr
	for _, e := range list {
		if port == 0 && e.ports.Set && len(e.ports.List) > 0 {
			port = e.ports.List[0]
		}
		keys = append(keys, e.server)
		for _, c := range e.candidates {
			if c.Healthy && !seen[c.IP] {
				seen[c.IP] = true
				ipsList = append(ipsList, c.IP)
			}
		}
	}
	tbl.mu.Unlock()
	if len(ipsList) == 0 {
		return src, nil, ErrNoCandidates
	}
	if port == 0 {
		port = nodePortOf(keys)
	}
	if port == 0 {
		return src, nil, errors.New("不知道这条链的入口端口")
	}
	out := make([]ProbeTarget, len(ipsList))
	for i, ip := range ipsList {
		out[i] = ProbeTarget{IP: ip, Port: port}
	}
	return src, out, nil
}

// ChainExitMs 链（source, chainID）各候选现在记着的到出口延迟（主控测的，毫秒）：IP 规范文本 → 毫秒；不知道的不在表里。
func ChainExitMs(source string, chainID int64) map[string]int {
	tbl.mu.Lock()
	defer tbl.mu.Unlock()
	out := map[string]int{}
	for _, e := range tbl.chainEntriesLocked(source, chainID) {
		for _, c := range e.candidates {
			if _, ok := out[c.IP.String()]; !ok && c.ExitMs >= 0 {
				out[c.IP.String()] = c.ExitMs
			}
		}
	}
	return out
}

// nodePortOf 当前配置里 server 是这些键之一的节点的端口（取第一个非 0 的）。
func nodePortOf(keys []string) uint16 {
	hookMu.RLock()
	source := serverSource
	hookMu.RUnlock()
	if source == nil {
		return 0
	}
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	for _, s := range source() {
		if want[NormalizeKey(s.Host)] && s.Port != 0 {
			return s.Port
		}
	}
	return 0
}

// MARK: - 落盘

type pinFileEntry struct {
	Panel    string `json:"panel"` // 来自哪个主控（与覆盖记录的 source 同一写法）
	ChainID  int64  `json:"chainId"`
	IP       string `json:"ip"`
	PinnedAt int64  `json:"pinnedAt"`
	Name     string `json:"name,omitempty"`
	Group    string `json:"group,omitempty"`
}

type pinFile struct {
	Version int            `json:"version"`
	Pins    []pinFileEntry `json:"pins"`
}

func pinsPath(overridesPath string) string {
	if overridesPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(overridesPath), "entry-pins.json")
}

func readPins(path string) map[pinKey]*pin {
	out := map[pinKey]*pin{}
	if path == "" {
		return out
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var f pinFile
	if err := json.Unmarshal(data, &f); err != nil {
		log.Warnln("[Entry] 本机固定的入口无法解析：%s", err)
		return out
	}
	for _, fe := range f.Pins {
		ip, err := netip.ParseAddr(fe.IP)
		if err != nil || fe.ChainID == 0 {
			continue
		}
		p := &pin{source: fe.Panel, chainID: fe.ChainID, ip: ip.WithZone("").Unmap(), pinnedAt: time.UnixMilli(fe.PinnedAt),
			name: cleanLabel(fe.Name), group: cleanLabel(fe.Group)}
		out[pinKey{p.source, p.chainID}] = p
	}
	return out
}

func (t *table) savePinsLocked() {
	path := pinsPath(t.path)
	if path == "" {
		return
	}
	if len(t.pins) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			log.Warnln("[Entry] 删除本机固定的入口文件失败：%s", err)
		}
		return
	}
	f := pinFile{Version: 1, Pins: []pinFileEntry{}}
	for _, p := range t.pins {
		f.Pins = append(f.Pins, pinFileEntry{Panel: p.source, ChainID: p.chainID, IP: p.ip.String(), PinnedAt: p.pinnedAt.UnixMilli(),
			Name: p.name, Group: p.group})
	}
	sort.Slice(f.Pins, func(i, j int) bool {
		if f.Pins[i].Panel != f.Pins[j].Panel {
			return f.Pins[i].Panel < f.Pins[j].Panel
		}
		return f.Pins[i].ChainID < f.Pins[j].ChainID
	})
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return
	}
	if err := writeFileAtomic(path, data); err != nil {
		log.Warnln("[Entry] 本机固定的入口写盘失败：%s", err)
	}
}
