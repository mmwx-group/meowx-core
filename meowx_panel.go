package main

// MeowX OpenWrt 版的主控账户：用主控网页「扫码登录」弹窗里复制的登录链接登录（路由器没有扫码环境、也装不了客户端，
// 只能在浏览器里管理）。由 LuCI 经 rpcd 调用，输出一行 JSON：
//
//	meowx-core panel login 'miaomiaowu://login?host=…&code=…'
//	meowx-core panel status | profile | subscriptions | firewall | report | logout
//	meowx-core panel po0 status | enable | disable | fetch | add <地址> <token> [备注] | add-v2 <serviceId> <token> [备注] |
//	                     note <序号> [备注] | remove <序号> |
//	                     edit <序号> [version=v1|v2] [address=…] [service_id=…] [token=…] [slot=…] [note=…]
//	                                                       （结果与备注见 meowx_po0result.go；v2 见 meowx_po0v2.go。add 的地址也认
//	                                                       整条 v1 / v2 上报链接，这时 token 留空。fetch 之后上报地址变没变看
//	                                                       po0.json 的 report_urls）
//	meowx-core panel po0 panel-set <键> [version=v1|v2] [address=…] [service_id=…] [token=…] [slot=…] [enabled=1|0] | panel-reset <键>
//	                                                       （主控下发的 po0 在本机修改，见 meowx_po0override.go）
//	meowx-core panel ggy status | enable | disable | add <token 或分享链接> [备注] | note <序号> [备注] | remove <序号> | report（meowx_ggy.go）
//	meowx-core panel akile status | enable | disable | setkey … | clearkey | nodes … | rules … | add … | remove … | report [--timer]
//	                                                       （AkileCDN 白名单，meowx_akile.go）
//	meowx-core panel mesh status | sites … | enroll … | devices | view | delete … | relay … | paths … | tick …（喵窝，meowx_mesh.go / meowx_mesh_relay.go）
//	meowx-core panel speedtest-grant <payload_hash>（测速榜上传凭证，外壳的测速页上传前要）
//	meowx-core panel realtime-config（打印 {"base","token"}，外壳原样 PUT 给内核的 /meowx/realtime 接上实时通道）
//	meowx-core panel extras [<config.yaml>]（节点的三网回程奖牌与解锁结论，按本地运行配置的节点名给出，meowx_extras.go）
//	meowx-core panel local-rules preview | sync | list（把外壳的「本地规则」同步到主控，请求走标准输入，meowx_localrules.go）
//
// 加密信道与 iOS / Android 客户端同一套（主控 /api/secure/cert + /api/secure/rpc）：许可证服务用 Ed25519 签发的主控证书
// → 每次请求一把临时 X25519 密钥 + HKDF-SHA256 派生收发两把 key → ChaCha20-Poly1305。
// 账户状态存 /etc/meowx/panel.json（0600，只有 root 读得到）。

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/panelsecure"
)

var panelStatePath = "/etc/meowx/panel.json"

type panelState struct {
	Base      string `json:"base"`
	Token     string `json:"token"`
	Username  string `json:"username,omitempty"`
	Avatar    string `json:"avatar,omitempty"`
	ReportURL string `json:"report_url,omitempty"`
	LoginAt   int64  `json:"login_at,omitempty"`
	// 主控「订阅地址」（订阅域名，scheme + 主机）：外壳据此认出挂在订阅域名上的本主控订阅（拉订阅时带 X-MeowX-Mesh）。
	// 登录与列账户订阅时更新；老的 panel.json 没有，外壳退回只认主控域名
	SubBase string `json:"sub_base,omitempty"`
}

// 访问主控与上报白名单都必须直连（主控只把来源 IP 加白；走代理会把节点的 IP 加进去，同客户端「上报必须直连」）。
// 路由器开着透明代理时，路由器自己发出的流量也会被送进内核，只有 meowx 服务 cgroup 里的进程会被防火墙规则放行
// （见 hijack.ut 的 router 链）——所以子命令一启动就把自己挪进那个 cgroup。DNS 也不能走 dnsmasq：它的上游查询
// 同样会被劫持，fake-ip 下拿到的是假地址；直接问公共 DNS，都不行才退回系统解析。
var panelHTTP = &http.Client{
	Timeout:   20 * time.Second,
	Transport: &http.Transport{Proxy: nil, DialContext: panelDial, TLSHandshakeTimeout: 10 * time.Second, ForceAttemptHTTP2: true},
}

var panelDNSServers = []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53"}

func panelDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if ip := net.ParseIP(host); ip != nil {
		return dialer.DialContext(ctx, network, addr)
	}
	var ips []net.IPAddr
	for _, server := range panelDNSServers {
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", server)
		}}
		lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ips, err = resolver.LookupIPAddr(lctx, host)
		cancel()
		if err == nil && len(ips) > 0 {
			break
		}
	}
	if len(ips) == 0 {
		// 都问不到（比如上游 UDP 53 被封）：退回系统解析
		systemResolver := &net.Resolver{PreferGo: true}
		if ips, err = systemResolver.LookupIPAddr(ctx, host); err != nil {
			return nil, err
		}
	}
	var lastErr error
	for _, ip := range panelDialOrder(ips) {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// IPv4 在前、IPv6 在后（各自保持解析结果的顺序）。解析结果按 RFC 6724 排，路由器有 IPv6 时 IPv6 在前；
// 主控的 IPv6 线路（CDN、运营商）不通时常常是 TCP 连上了、TLS 握手时被重置（2026-11-29 用户实报 OpenWrt 登录
// 「read: connection reset by peer」，本机地址是 IPv6），这时不会再换下一个地址试。主控与白名单本来就按 IPv4 加白，先走 IPv4
func panelDialOrder(ips []net.IPAddr) []net.IPAddr {
	out := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			out = append(out, ip)
		}
	}
	for _, ip := range ips {
		if ip.IP.To4() == nil {
			out = append(out, ip)
		}
	}
	return out
}

// 挪进 meowx 服务的 cgroup（名字取 /etc/config/meowx 的 routing.cgroup_name，缺省 meowx）。服务没在跑时这些目录不存在，
// 那时也没有透明代理，什么都不用做。
func panelBypassProxy() {
	name := "meowx"
	if data, err := os.ReadFile("/etc/config/meowx"); err == nil {
		if m := regexp.MustCompile(`option\s+'?cgroup_name'?\s+'?([A-Za-z0-9_.-]+)'?`).FindSubmatch(data); m != nil {
			name = string(m[1])
		}
	}
	pid := []byte(strconv.Itoa(os.Getpid()))
	if parent := "/sys/fs/cgroup/services/" + name; panelIsDir(parent) {
		child := parent + "/panel"
		_ = os.Mkdir(child, 0o755)
		_ = os.WriteFile(child+"/cgroup.procs", pid, 0o644)
	}
	if v1 := "/sys/fs/cgroup/net_cls/" + name; panelIsDir(v1) {
		_ = os.WriteFile(v1+"/cgroup.procs", pid, 0o644)
	}
}

func panelIsDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

func panelMain(args []string) int {
	if v := os.Getenv("MEOWX_PANEL_STATE"); v != "" {
		panelStatePath = v
	}
	if v := os.Getenv("MEOWX_PO0_STATE"); v != "" {
		po0StatePath = v
	}
	if v := os.Getenv("MEOWX_GGY_RESULTS"); v != "" {
		ggyResultPath = v
	}
	if v := os.Getenv("MEOWX_PO0_RESULTS"); v != "" {
		po0ResultPath = v
	}
	if v := os.Getenv("MEOWX_APP_LOG"); v != "" {
		ggyAppLogPath = v
	}
	if v := os.Getenv("MEOWX_AKILE_RESULT"); v != "" {
		akileResultPath = v
	}
	if v := os.Getenv("MEOWX_AKILE_API"); v != "" {
		akileAPIBase = v // 只给联调用：指到本机的假接口（别拿真 Key 对着 cdnapi.akile.ai 试，PUT 会真的改掉白名单）
	}
	panelBypassProxy()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: meowx-core panel login <link> | status | profile | subscriptions | firewall | report | logout | po0 … | ggy … | akile … | mkcloud … | mesh … | speedtest-grant <payload_hash> | realtime-config | extras [<config.yaml>] | local-rules preview|sync|list …")
		return 2
	}
	var out any
	var err error
	switch args[0] {
	case "login":
		if len(args) < 2 {
			err = errors.New("missing login link")
		} else {
			out, err = panelLogin(args[1])
		}
	case "status":
		out, err = panelStatus()
	case "profile":
		out, err = panelProfile()
	case "subscription-fetch":
		return subscriptionFetch(args[1:], os.Stdin, os.Stdout, panelHTTP)
	case "subscriptions":
		out, err = panelSubscriptions()
	case "firewall":
		out, err = panelFirewall()
	case "report":
		out, err = panelReport()
	case "po0":
		out, err = po0Main(args[1:])
	case "ggy":
		out, err = ggyMain(args[1:])
	case "mkcloud":
		out, err = mkcloudMain(args[1:], os.Stdin)
	case "akile":
		out, err = akileMain(args[1:])
	case "mesh":
		out, err = meshMain(args[1:])
	case "speedtest-grant":
		if len(args) < 2 {
			err = errors.New("missing payload_hash")
		} else {
			out, err = panelSpeedTestGrant(args[1])
		}
	case "realtime-config":
		out, err = panelRealtimeConfig()
	case "extras":
		out, err = panelExtras(args[1:])
	case "local-rules":
		out, err = localRulesMain(args[1:], os.Stdin)
	case "logout":
		err = os.Remove(panelStatePath)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		// 主控下发的 po0 列表跟着账号走、退出就清；开关、自己添加的与对主控那几台的本机修改是本机偏好，留着（同客户端）
		if po, e := loadPo0State(); e == nil && len(po.Panel) > 0 {
			po.Panel, po.PanelFetchedAt = nil, 0
			_ = po.save()
		}
		out = map[string]any{"success": true}
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err != nil {
		fail := map[string]any{"success": false, "error": err.Error()}
		// 喵窝管理接口的业务状态码（401 / 403 / 409 / 429 / 502…），外壳按它决定要不要重查状态、保不保留本机身份
		var he interface{ HTTPStatus() int }
		if errors.As(err, &he) && he.HTTPStatus() != 0 {
			fail["http_status"] = he.HTTPStatus()
		}
		// 设备中继接口的错误码（invalid_port / share_not_allowed / device_relay_disabled…），页面按它提示具体字段
		var ce interface{ ErrorCode() string }
		if errors.As(err, &ce) && ce.ErrorCode() != "" {
			fail["error_code"] = ce.ErrorCode()
		}
		_ = enc.Encode(fail)
		return 1
	}
	_ = enc.Encode(out)
	return 0
}

// ---------- 登录 ----------

// 登录链接 = miaomiaowu://login?host=<主控 base>&code=<一次性码>（与客户端扫的二维码同一串；host 可能不带 scheme）
func parseLoginLink(raw string) (base, code string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "miaomiaowu" || u.Host != "login" {
		return "", "", errors.New("不是妙妙屋的登录链接")
	}
	host := strings.TrimSpace(u.Query().Get("host"))
	code = u.Query().Get("code")
	if host == "" || code == "" {
		return "", "", errors.New("登录链接不完整")
	}
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}
	b, err := url.Parse(host)
	if err != nil || b.Host == "" || (b.Scheme != "https" && b.Scheme != "http") {
		return "", "", errors.New("登录链接里的主控地址无效")
	}
	return b.Scheme + "://" + b.Host, code, nil
}

func panelLogin(link string) (any, error) {
	base, code, err := parseLoginLink(link)
	if err != nil {
		return nil, err
	}
	obj, err := panelRPC(base, "/login/qr", "POST", "", map[string]any{"code": code})
	if err != nil {
		return nil, err
	}
	token, _ := obj["token"].(string)
	if token == "" {
		return nil, panelServerError(obj, "登录失败（登录链接已用过或已过期，请在主控上重新复制）")
	}
	st := &panelState{Base: base, Token: token, LoginAt: time.Now().Unix()}
	st.applyProfile(obj)
	// 白名单上报地址跟着账号走：登录时就取，拿不到不影响登录
	if fw, err := panelRPC(base, "/user/firewall-token", "GET", token, nil); err == nil {
		st.ReportURL, _ = fw["report_url"].(string)
	}
	// 订阅域名同样跟着账号走：拿不到不影响登录
	if cfg, err := panelRPC(base, "/user/config", "GET", token, nil); err == nil {
		raw, _ := cfg["subscription_url"].(string)
		st.SubBase = panelSubscriptionBase(raw, base)
	}
	if err := st.save(); err != nil {
		return nil, err
	}
	return map[string]any{"success": true, "username": st.Username, "avatar": st.Avatar, "base": st.Base}, nil
}

// 昵称优先、没有用用户名；主控上传的头像是站内路径，补成绝对地址（同客户端 AccountProfile）
func (st *panelState) applyProfile(obj map[string]any) {
	if nick, _ := obj["nickname"].(string); nick != "" {
		st.Username = nick
	} else if name, _ := obj["username"].(string); name != "" {
		st.Username = name
	}
	if avatar, _ := obj["avatar_url"].(string); avatar != "" {
		if strings.HasPrefix(avatar, "/") {
			avatar = st.Base + avatar
		}
		st.Avatar = avatar
	}
}

func panelStatus() (any, error) {
	st, err := loadPanelState()
	if err != nil {
		return map[string]any{"success": true, "logged_in": false}, nil
	}
	out := map[string]any{"success": true, "logged_in": true, "username": st.Username, "avatar": st.Avatar,
		"base": st.Base, "report_url": st.ReportURL != ""}
	if st.SubBase != "" {
		out["sub_base"] = st.SubBase
	}
	return out, nil
}

// 向主控重取昵称与头像（只在用户点刷新时调，同客户端）
func panelProfile() (any, error) {
	st, err := loadPanelState()
	if err != nil {
		return nil, err
	}
	obj, err := panelRPC(st.Base, "/user/profile", "GET", st.Token, nil)
	if err != nil {
		return nil, err
	}
	if name, _ := obj["username"].(string); name == "" {
		return nil, panelServerError(obj, "取账户信息失败（会话可能已失效，请重新登录）")
	}
	st.applyProfile(obj)
	if err := st.save(); err != nil {
		return nil, err
	}
	return map[string]any{"success": true, "username": st.Username, "avatar": st.Avatar}, nil
}

// ---------- 测速榜上传凭证 ----------

var speedTestHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// 测速榜上传凭证（规格 miaomiaowuC/Design/speedtest-board.md §4，同客户端 speedTestGrant）：主控代已登录用户向许可证服务要一张
// 绑定 payload_hash（上传正文字节的 sha256）的一次性凭证，5 分钟有效；带着它上传的结果归到这个主控的许可证名下。
// 外壳的测速页拿不到就匿名上传——没登录、主控旧、没许可证、限流、连不上都一样，不打扰用户。
func panelSpeedTestGrant(hash string) (any, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !speedTestHashPattern.MatchString(hash) {
		return nil, errors.New("payload_hash 无效")
	}
	st, err := loadPanelState()
	if err != nil {
		return nil, err
	}
	obj, err := panelRPC(st.Base, "/user/speedtest/grant", "POST", st.Token, map[string]any{"payload_hash": hash})
	if err != nil {
		return nil, err
	}
	grant, _ := obj["grant"].(string)
	if ok, _ := obj["success"].(bool); !ok || grant == "" {
		return nil, panelServerError(obj, "主控没有给出上传凭证")
	}
	out := map[string]any{"success": true, "grant": grant}
	if exp, _ := obj["expires_at"].(string); exp != "" {
		out["expires_at"] = exp
	}
	return out, nil
}

// ---------- 实时通道 ----------

// panelRealtimeConfig 给外壳接实时通道用（规格 miaomiaowuC/Design/entry-realtime.md §7）：只打印 {"base","token"}，
// 外壳原样 PUT 给内核的 /meowx/realtime（内核自己取证书验签、连 /api/secure/ws）。token 只走标准输出，不写日志。
// 没登录时同别的子命令回 {"success":false,"error":…}、退出码 1。
func panelRealtimeConfig() (any, error) {
	st, err := loadPanelState()
	if err != nil {
		return nil, err
	}
	return map[string]any{"base": st.Base, "token": st.Token}, nil
}

// ---------- 账户订阅 ----------

func panelSubscriptions() (any, error) {
	st, err := loadPanelState()
	if err != nil {
		return nil, err
	}
	// 订阅令牌（不是会话 token）：没有短链的旧式订阅要用它拼 /api/clash/subscribe
	subToken := ""
	if obj, err := panelRPC(st.Base, "/user/token", "GET", st.Token, nil); err == nil {
		subToken, _ = obj["token"].(string)
	}
	// 订阅链接挂在主控「订阅地址」（订阅域名）上，没配才用登录的主控地址
	subBase := st.Base
	if obj, err := panelRPC(st.Base, "/user/config", "GET", st.Token, nil); err == nil {
		raw, _ := obj["subscription_url"].(string)
		subBase = panelSubscriptionBase(raw, st.Base)
		if subBase != st.SubBase {
			st.SubBase = subBase
			_ = st.save()
		}
	}
	raw, err := panelRPCRaw(st.Base, "/subscriptions", "GET", st.Token, nil)
	if err != nil {
		return nil, err
	}
	var root any
	_ = json.Unmarshal(raw, &root)
	var items []any
	switch v := root.(type) {
	case []any:
		items = v
	case map[string]any:
		for _, k := range []string{"subscriptions", "items", "data"} {
			if arr, ok := v[k].([]any); ok {
				items = arr
				break
			}
		}
		if items == nil {
			if msg, _ := v["error"].(string); msg != "" {
				return nil, errors.New(msg)
			}
		}
	}
	list := make([]map[string]any, 0, len(items))
	for _, it := range items {
		m, _ := it.(map[string]any)
		if m == nil {
			continue
		}
		filename, _ := m["filename"].(string)
		path, _ := m["subscription_path"].(string)
		path = strings.TrimSpace(path)
		name, _ := m["name"].(string)
		if name == "" {
			name = filename
		}
		link := panelSubscriptionLink(subBase, path, filename, subToken)
		if link == "" {
			continue
		}
		entry := map[string]any{"name": name, "url": link, "filename": filename, "path": path}
		for _, k := range []string{"expire_at", "traffic_used", "traffic_total"} {
			if v, ok := m[k]; ok {
				entry[k] = v
			}
		}
		list = append(list, entry)
	}
	return map[string]any{"success": true, "base": st.Base, "subscriptions": list}, nil
}

// panelSubscriptionBase 订阅链接用的主机：主控「订阅地址」（/api/user/config 的 subscription_url，可能不带 scheme），
// 没配或写得不对用 fallback（登录的主控地址）。主控网页给用户复制的订阅链接就是这样拼的（useSubscriptionBaseURL）；
// 以前一律用登录的主控地址，配了订阅域名、而主控域名上拉不到订阅时，导入账户订阅报 HTTP 404，
// 网页上复制的链接手动粘贴却能用（飞牛 NAS 版 #1716）。只取 scheme + 主机（含端口），同网页 new URL(path, base)。
func panelSubscriptionBase(raw, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fallback
	}
	return u.Scheme + "://" + u.Host
}

// panelSubscriptionLink 一份账户订阅的导入地址；拼不出来（缺订阅令牌）回空。
// subscription_path 只有是短链（/x/{code}）时才自带凭证；主控关掉短链接（或这份订阅没有短码）时给的是
// /api/clash/subscribe?filename=…、/api/user/package-subscribe?assignment_id=… / ?merged=1，要补 token=<订阅令牌>
// （主控网页 buildSubscriptionURL 同样这么拼）。不补的话主控按令牌无效回「订阅已过期」的占位配置（同客户端的修复）
func panelSubscriptionLink(base, path, filename, subToken string) string {
	if path != "" {
		u, err := url.Parse(base)
		if err != nil {
			return ""
		}
		p, err := url.Parse(path)
		if err != nil {
			return ""
		}
		full := u.ResolveReference(p)
		q := full.Query()
		if !strings.HasPrefix(full.Path, "/x/") && q.Get("token") == "" {
			if subToken == "" {
				return ""
			}
			q.Set("token", subToken)
			full.RawQuery = q.Encode()
		}
		return full.String()
	}
	if subToken != "" && filename != "" {
		return base + "/api/clash/subscribe?" + url.Values{"token": {subToken}, "filename": {filename}, "t": {"clash"}}.Encode()
	}
	return ""
}

// ---------- 客户端 IP 白名单 ----------

// 重新取上报地址（主控上换了 token 时）
func panelFirewall() (any, error) {
	st, err := loadPanelState()
	if err != nil {
		return nil, err
	}
	obj, err := panelRPC(st.Base, "/user/firewall-token", "GET", st.Token, nil)
	if err != nil {
		return nil, err
	}
	report, _ := obj["report_url"].(string)
	if report == "" {
		return nil, panelServerError(obj, "主控没有给出白名单上报地址")
	}
	st.ReportURL = report
	if err := st.save(); err != nil {
		return nil, err
	}
	return map[string]any{"success": true}, nil
}

// 上报客户端 IP 白名单：主控 report_url（登录了才有）+ 开着 po0 时的各台 po0（主控下发的 + 自己添加的）。
// IPv4 / IPv6 各报一次（同客户端：白名单一开，没列进名单的 v6 源同样被拦；只有 v4 的网络里 v6 那发失败不算错）。
// po0 用自签证书，只对它跳过证书校验，且要带 Content-Type: application/json；403 = token 无效（这是 v1；v2 见 meowx_po0v2.go）。
// 最后是开着 GGY 加白时的各个 token（与主控账户无关、没登录也报；只走 IPv4、照常校验证书，见 meowx_ggy.go）。
func panelReport() (any, error) {
	var results []map[string]any
	st, _ := loadPanelState()
	if st != nil && st.ReportURL != "" {
		results = append(results, reportTarget("panel", st.ReportURL, false)...)
	}
	po, _ := loadPo0State()
	if po.Enabled {
		if st != nil && (time.Now().Unix()-po.PanelFetchedAt > 6*3600 || po.panelLegacy()) {
			// 列表 6 小时没刷新就顺带重取（管理员可能在主控加减了 po0）；老版本存的条目没有键、改不了，也重取一遍
			_, _ = po0Fetch(st, po)
		}
		urls := po.reportURLs()
		names := po.reportNames()
		saved := loadPo0Results()
		now := time.Now().Unix()
		for _, u := range urls {
			out, r := reportTargetResult("po0", u, true)
			if name := names[u]; name != "" && po0IsV2URL(u) {
				for _, o := range out {
					o["name"] = name // v2 的主机全都一样，日志按名字分
				}
			}
			key := po0ResultKey(u)
			if prev, ok := saved[key]; po0KeepOnRateLimit(r, prev, ok, now) {
				// 被限流、上一轮的「已加白」还够新：结果不动，日志记成沿用（不算失败）
				minutes := (now - prev.At + 59) / 60
				for _, o := range out {
					o["ok"], o["kept"] = true, fmt.Sprintf("限流，沿用 %d 分钟前的结果", minutes)
					delete(o, "error")
				}
				results = append(results, out...)
				continue
			}
			results = append(results, out...)
			if r != nil {
				r.At = now
				saved[key] = *r
			}
		}
		savePo0Results(saved, urls)
	}
	// 主控与 po0 的结果写进插件日志（GGY / AkileCDN 各自写）：以前一行不记，加白时好时坏查不出是哪一环（#1779）
	ggyLog(reportLogLines(results))
	if ggy := loadGGYConfig(); ggy.Enabled && len(ggy.Tokens) > 0 {
		results = append(results, ggyReport(ggy.Tokens)...)
	}
	ok := false
	for _, r := range results {
		if r["ok"] == true {
			ok = true
		}
	}
	return map[string]any{"success": ok || len(results) == 0, "results": results}, nil
}

func reportTarget(kind, target string, po0 bool) []map[string]any {
	out, _ := reportTargetResult(kind, target, po0)
	return out
}

// 同 reportTarget，po0 另外回这台 po0 的判定结果（IPv4 / IPv6 两发里挑一个，见 po0PickResult；时间由调用方填）。
// po0 的 ok = 判定为「已加白」：200 但防火墙没开 / 名单里没有本机都不算成功，写进日志的是具体原因
func reportTargetResult(kind, target string, po0 bool) ([]map[string]any, *po0Result) {
	u, err := url.Parse(target)
	if err != nil {
		if po0 {
			r := po0Result{Kind: po0KindFailed, Message: redactPo0Tokens(err.Error())}
			return []map[string]any{{"kind": kind, "ok": false, "error": r.Message}}, &r
		}
		return []map[string]any{{"kind": kind, "ok": false, "error": err.Error()}}, nil
	}
	v2 := po0 && po0IsV2URL(target)
	families := []string{"tcp4", "tcp6"}
	if v2 {
		families = []string{"tcp4"}
	} else if ip := net.ParseIP(u.Hostname()); ip != nil {
		if ip.To4() != nil {
			families = []string{"tcp4"}
		} else {
			families = []string{"tcp6"}
		}
	}
	var out []map[string]any
	var judged []po0Result
	slot := po0SlotFromURL(target)
	label := ""
	if po0 {
		label = po0URLLabel(u) // 同一台 po0 可能有几个 token：日志里按「地址 + 脱敏 token」分开
	}
	for _, family := range families {
		res := map[string]any{"kind": kind, "host": u.Host, "family": family}
		if label != "" {
			res["token"] = label
		}
		var status int
		var body []byte
		var err error
		if v2 {
			res["service_id"] = po0ServiceIDFromURL(target)
			status, body, err = reportPo0V2(target) // 成功应答里回显完整 token，原文不进日志
		} else {
			status, body, err = reportOnce(target, family, po0)
		}
		if po0 {
			var r po0Result
			if err != nil {
				r = po0Result{Kind: po0KindFailed, Message: redactPo0Tokens(reportErrorText(err)), Slot: slot}
			} else {
				if v2 {
					r = judgePo0V2Response(status, body, slot)
				} else {
					r = judgePo0Response(status, body, slot)
				}
				r.Message = redactPo0Tokens(r.Message)
			}
			judged = append(judged, r)
			res["po0_kind"] = r.Kind
			switch r.Kind {
			case po0KindSuccess:
				res["ok"] = true
			case po0KindFailed:
				res["ok"], res["error"] = false, r.Message
			default:
				res["ok"], res["error"] = false, po0ResultText(r)
			}
			out = append(out, res)
			continue
		}
		switch {
		case err != nil:
			res["ok"], res["error"] = false, reportErrorText(err)
		case status == http.StatusOK:
			res["ok"] = true
		default:
			res["ok"], res["error"] = false, fmt.Sprintf("HTTP %d", status)
		}
		out = append(out, res)
	}
	if r, ok := po0PickResult(judged); ok {
		return out, &r
	}
	return out, nil
}

// http.Client 的错误是 `Post "<地址>": <原因>`，上报地址里带着完整 token（主控 /api/fw/<token>/add、po0 /api/firewall/<token>/add）：
// 只留原因，这段文字会进日志与界面
func reportErrorText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return err.Error()
}

// 每台目标一行（同 GGY 的写法）：IPv4 / IPv6 有一发成功就算成功——只有 IPv4 的网络里 IPv6 那发失败不算错，
// 不然每 10 分钟记一行假失败；都失败才写原因。po0 v2 的主机全都一样：有名字写名字，没有写 serviceId + 脱敏 token
func reportLogLines(results []map[string]any) []string {
	type target struct {
		kind, host string
		ok         []string
		errs       []string
		kept       string // po0 被限流、沿用上一轮结果时的说明
		head       string // po0 v2 的 200 应答开头
	}
	var order []*target
	byKey := map[string]*target{}
	for _, r := range results {
		kind, _ := r["kind"].(string)
		if kind != "panel" && kind != "po0" {
			continue
		}
		host, _ := r["host"].(string)
		if token, _ := r["token"].(string); token != "" {
			host += " " + token
		}
		key, show := kind+"|"+host, host
		if id, _ := r["service_id"].(int64); id != 0 {
			key += "|" + strconv.FormatInt(id, 10) // 名字可能重复，分行按 serviceId
			token, _ := r["token"].(string)
			if show, _ = r["name"].(string); show == "" {
				show = fmt.Sprintf("serviceId %d %s", id, token)
			}
		}
		t := byKey[key]
		if t == nil {
			t = &target{kind: kind, host: show}
			byKey[key] = t
			order = append(order, t)
		}
		if head, _ := r["head"].(string); head != "" {
			t.head = head
		}
		family := "IPv4"
		if f, _ := r["family"].(string); f == "tcp6" {
			family = "IPv6"
		}
		if kept, _ := r["kept"].(string); kept != "" {
			t.kept = kept
		} else if ok, _ := r["ok"].(bool); ok {
			t.ok = append(t.ok, family)
		} else {
			e, _ := r["error"].(string)
			if e == "" {
				e = "未知错误"
			}
			t.errs = append(t.errs, family+" "+e)
		}
	}
	lines := make([]string, 0, len(order))
	for _, t := range order {
		name := "主控白名单 " + t.host
		if t.kind == "po0" {
			name = "po0 加白 " + t.host
		}
		if len(t.ok) > 0 {
			lines = append(lines, name+"：成功（"+strings.Join(t.ok, "、")+"）")
		} else if t.kept != "" {
			lines = append(lines, name+"："+t.kept)
		} else {
			lines = append(lines, name+"：失败（"+strings.Join(t.errs, "；")+"）")
		}
		if t.head != "" {
			lines = append(lines, name+" 的应答："+t.head)
		}
	}
	return lines
}

// 一次上报：回状态码与应答开头（最多 64KB；po0 的 200 应答带着整份白名单，要拿来判定）
func reportOnce(target, family string, po0 bool) (int, []byte, error) {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return panelDial(ctx, family, addr)
		},
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if po0 {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport}
	req, err := http.NewRequest("POST", target, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Length", "0")
	if po0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, body, nil
}

// ---------- po0 加白（同客户端「po0 加白」：主控下发的 + 自己添加的，总开关缺省关）----------

var po0StatePath = "/etc/meowx/po0.json"

type po0Custom struct {
	Address   string `json:"address"` // v2 没有地址时写空串，字段必须在
	Token     string `json:"token"`
	Note      string `json:"note,omitempty"`    // 备注（只存本机，不进上报请求；老文件没有 = 没有备注）
	Version   string `json:"version,omitempty"` // v2 才写；老文件没有 = v1
	ServiceID int64  `json:"service_id,omitempty"`
}

func (c po0Custom) reportURL() string {
	if c.Version == po0VersionV2 {
		return po0V2ReportURL(po0V2Endpoint, c.ServiceID, c.Token)
	}
	return po0ReportURL(c.Address, c.Token)
}

// 按编辑框提交的字段改自己添加的一条（名字=值，同 panel-set）：没给的字段保持原值；token 留空 = 不改（界面只有脱敏写法），
// 不带 @槽位（槽位单独一栏，留空 = 不带槽位）；地址与 serviceId 只在选中的版本下校验，另一种的值留着（切回去还在）
func po0EditCustom(c po0Custom, fields []string) (po0Custom, error) {
	secret, slotText := splitPo0Token(c.Token)
	var slot *int
	if n, err := strconv.Atoi(slotText); err == nil {
		slot = &n
	}
	version := po0VersionV1
	if c.Version == po0VersionV2 {
		version = po0VersionV2
	}
	for _, f := range fields {
		if v, ok := strings.CutPrefix(f, "version="); ok {
			if version = strings.TrimSpace(v); version != po0VersionV1 && version != po0VersionV2 {
				return c, errors.New("接口版本只能是 v1 或 v2")
			}
		}
	}
	for _, f := range fields {
		name, value, ok := strings.Cut(f, "=")
		if !ok {
			return c, fmt.Errorf("参数要写成 名字=值：%q", f)
		}
		value = strings.TrimSpace(value)
		switch name {
		case "version":
		case "address":
			if a := normalizePo0Address(value); a != "" {
				c.Address = a
			} else if version == po0VersionV1 {
				return c, errors.New("地址不合法：填 IP 或域名，可带端口")
			}
		case "service_id":
			if n, ok := po0ParseServiceID(value); ok {
				c.ServiceID = n
			} else if version == po0VersionV2 {
				return c, errors.New("serviceId 不合法：应为正整数")
			}
		case "token":
			if value == "" {
				continue
			}
			if !po0SecretPattern.MatchString(value) {
				return c, errors.New("token 不合法：应为 pgnfw_ 开头，不带 @槽位（槽位单独填）")
			}
			secret = value
		case "slot":
			switch value {
			case "", "none", "-1":
				slot = nil
			default:
				n, err := strconv.Atoi(value)
				if err != nil || n < 0 || n > 99 || strings.TrimLeft(value, "0123456789") != "" {
					return c, errors.New("槽位应为 0–99 的整数，留空 = 不带槽位")
				}
				slot = &n
			}
		case "note":
			note, err := normalizeNote(value)
			if err != nil {
				return c, err
			}
			c.Note = note
		default:
			return c, fmt.Errorf("不认识的参数 %q", name)
		}
	}
	c.Token = po0TokenWithSlot(secret, slot)
	c.Version = "" // v1 不写，同老数据
	if version == po0VersionV2 {
		c.Version = po0VersionV2
		if c.ServiceID == 0 {
			return c, errors.New("请填写 serviceId（正整数）")
		}
	} else if c.Address == "" {
		return c, errors.New("请填写上报地址")
	}
	return c, nil
}

// 主控下发的一台 po0（GET /user/po0-servers 的一条，原样存着：本机修改要拿主控原值作参照、恢复时也要它）。
// 老版本只存 name / url（没有 key），见 po0State.panelLegacy
type po0PanelServer struct {
	Key      string `json:"key,omitempty"` // <主控主机名>#<server_id>，本机修改按它记（po0PanelKey）
	ServerID int64  `json:"server_id,omitempty"`
	Name     string `json:"name,omitempty"`
	Address  string `json:"address,omitempty"` // 管理员配的加白地址（可能没有；配了时 url 按它拼）
	Token    string `json:"token,omitempty"`   // pgnfw_…，不含 @槽位
	Slot     *int   `json:"slot,omitempty"`
	URL      string `json:"url"` // v1 上报地址；没有 v1 地址时为空
	// 接口版本（规格 po0-v2-clients.md §2.1）：v2 才写，没有 = v1；service_id / url_v2 主控填了就给，version 是 v1 时也可能有
	Version   string `json:"version,omitempty"`
	ServiceID int64  `json:"service_id,omitempty"`
	URLV2     string `json:"url_v2,omitempty"`
}

type po0State struct {
	Enabled        bool             `json:"enabled"`
	Custom         []po0Custom      `json:"custom,omitempty"`
	Panel          []po0PanelServer `json:"panel,omitempty"`
	PanelFetchedAt int64            `json:"panel_fetched_at,omitempty"`
	// 对主控下发的那几台的本机修改（{键: 覆盖}，meowx_po0override.go）：退出登录、关掉总开关都不清
	PanelOverrides map[string]po0Override `json:"panel_overrides,omitempty"`
	// 实际上报的地址（主控下发的在前、自己添加的在后，去重；本机关掉的那几台不在里面）：mixin 据此给每台 po0 加直连规则
	ReportURLs []string `json:"report_urls,omitempty"`
}

func loadPo0State() (*po0State, error) {
	po := &po0State{}
	data, err := os.ReadFile(po0StatePath)
	if err != nil {
		return po, err
	}
	_ = json.Unmarshal(data, po)
	return po, nil
}

func (po *po0State) reportURLs() []string {
	var out []string
	add := func(u string) {
		for _, x := range out {
			if x == u {
				return
			}
		}
		out = append(out, u)
	}
	if !po.Enabled {
		return nil
	}
	for _, s := range po.Panel {
		if u := po0EffectiveURL(s, po.override(s.Key)); u != "" {
			add(u)
		}
	}
	for _, c := range po.Custom {
		if u := c.reportURL(); u != "" {
			add(u)
		}
	}
	return out
}

// 上报地址 → 名字（主控给的名字 / 自己写的备注，没有的不在里面），写日志用
func (po *po0State) reportNames() map[string]string {
	names := map[string]string{}
	add := func(u, name string) {
		if names[u] == "" && name != "" {
			names[u] = name
		}
	}
	for _, s := range po.Panel {
		add(po0EffectiveURL(s, po.override(s.Key)), s.Name)
	}
	for _, c := range po.Custom {
		add(c.reportURL(), c.Note)
	}
	return names
}

func (po *po0State) save() error {
	po.ReportURLs = po.reportURLs()
	data, err := json.Marshal(po)
	if err != nil {
		return err
	}
	tmp := po0StatePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, po0StatePath); err != nil {
		return err
	}
	// 上报列表变了（删了服务器、关了总开关、主控列表换了）：对应的结果一起删
	savePo0Results(loadPo0Results(), po.ReportURLs)
	return nil
}

func po0Main(args []string) (any, error) {
	po, _ := loadPo0State()
	cmd := "status"
	if len(args) > 0 {
		cmd = args[0]
	}
	reportNow := false
	switch cmd {
	case "status":
	case "enable":
		po.Enabled = true
		if st, err := loadPanelState(); err == nil {
			_, _ = po0Fetch(st, po)
		}
	case "disable":
		// 关掉：不拉列表、列表清空（同客户端）；自己添加的留着，下次打开接着用
		po.Enabled = false
		po.Panel = nil
		po.PanelFetchedAt = 0
	case "fetch":
		st, err := loadPanelState()
		if err != nil {
			return nil, err
		}
		if _, err := po0Fetch(st, po); err != nil {
			return nil, err
		}
	case "add", "add-v2":
		// add 的地址参数也认整条上报链接（这时 token 留空或不给）
		var entry po0Custom
		isLink := false
		if cmd == "add" && len(args) > 1 {
			var err error
			if entry, isLink, err = po0ParseLink(args[1]); err != nil {
				return nil, err
			}
		}
		if len(args) < 3 && !isLink {
			if cmd == "add-v2" {
				return nil, errors.New("用法：po0 add-v2 <serviceId> <token> [备注]")
			}
			return nil, errors.New("用法：po0 add <地址> <token> [备注]")
		}
		note := ""
		if len(args) > 3 {
			var err error
			if note, err = normalizeNote(args[3]); err != nil {
				return nil, err
			}
		}
		if isLink {
			if len(args) > 2 && strings.TrimSpace(args[2]) != "" {
				return nil, errors.New("链接里已经带了 token，token 留空")
			}
		} else {
			if cmd == "add-v2" {
				id, ok := po0ParseServiceID(args[1])
				if !ok {
					return nil, errors.New("serviceId 不合法：应为正整数")
				}
				entry.Version, entry.ServiceID = po0VersionV2, id
			} else if entry.Address = normalizePo0Address(args[1]); entry.Address == "" {
				return nil, errors.New("地址不合法：填 IP 或域名，可带端口")
			}
			if entry.Token = strings.TrimSpace(args[2]); !isValidPo0Token(entry.Token) {
				return nil, errors.New("token 不合法：应为 pgnfw_ 开头")
			}
		}
		// 只有上报地址（含 token、v2 还含 serviceId）一样才算重复、不重复加；同一地址不同 token 要保留成另一条。
		// po0 的加白地址可能相同而 token 不同（几份套餐共用一台 po0），得用不同 token 各报一次；
		// reportURLs() 按含 token 的完整上报 URL 去重，两条都会报。以前只按地址去重、把 token 换掉，少报了。
		exists := false
		for i, c := range po.Custom {
			if c.reportURL() == entry.reportURL() {
				exists = true
				if note != "" {
					po.Custom[i].Note = note // 重复添加时带了备注：只更新备注
				}
				break
			}
		}
		if !exists {
			if len(po.Custom) >= 16 {
				return nil, errors.New("最多 16 台") // 同客户端 UserOverridesStore.maxEntries
			}
			entry.Note = note
			po.Custom = append(po.Custom, entry)
		}
	case "note":
		// 改备注（空 = 清除）：只改本机存的备注，不触发上报
		if len(args) < 2 {
			return nil, errors.New("用法：po0 note <序号> [备注]")
		}
		i, err := strconv.Atoi(args[1])
		if err != nil || i < 0 || i >= len(po.Custom) {
			return nil, errors.New("没有这一项")
		}
		note := ""
		if len(args) > 2 {
			if note, err = normalizeNote(args[2]); err != nil {
				return nil, err
			}
		}
		po.Custom[i].Note = note
	case "edit":
		// 改自己添加的一条（同客户端的「修改 po0 服务器」）：没给的字段不变，token 留空 = 不改。上报地址变了且开着总开关：让外壳立刻报一次
		if len(args) < 2 {
			return nil, errors.New("用法：po0 edit <序号> [version=v1|v2] [address=…] [service_id=…] [token=…] [slot=…] [note=…]")
		}
		i, err := strconv.Atoi(args[1])
		if err != nil || i < 0 || i >= len(po.Custom) {
			return nil, errors.New("没有这一项")
		}
		next, err := po0EditCustom(po.Custom[i], args[2:])
		if err != nil {
			return nil, err
		}
		before, after := po.Custom[i].reportURL(), next.reportURL()
		for j, c := range po.Custom {
			if j != i && c.reportURL() == after {
				if next.Version == po0VersionV2 {
					return nil, errors.New("这个 serviceId 与 token 已经添加过")
				}
				return nil, errors.New("这个地址与 token 已经添加过")
			}
		}
		po.Custom[i] = next
		reportNow = po.Enabled && after != before
	case "remove":
		if len(args) < 2 {
			return nil, errors.New("用法：po0 remove <序号>")
		}
		i, err := strconv.Atoi(args[1])
		if err != nil || i < 0 || i >= len(po.Custom) {
			return nil, errors.New("没有这一项")
		}
		po.Custom = append(po.Custom[:i], po.Custom[i+1:]...)
	case "panel-set", "panel-reset":
		// 改 / 恢复主控下发的一台（meowx_po0override.go）。有效上报地址变了且开着总开关：让外壳立刻报一次
		if len(args) < 2 {
			return nil, errors.New("用法：po0 panel-set <键> [version=v1|v2] [address=…] [service_id=…] [token=…] [slot=…] [enabled=1|0] | po0 panel-reset <键>")
		}
		s := po.panelServer(args[1])
		if s == nil {
			return nil, errors.New("主控下发的列表里没有这一台（列表可能刚更新过），刷新后再试")
		}
		before := po0EffectiveURL(*s, po.override(s.Key))
		var o *po0Override
		if cmd == "panel-set" {
			var err error
			if o, err = po0BuildOverride(*s, po.override(s.Key), args[2:]); err != nil {
				return nil, err
			}
		}
		po.setOverride(s.Key, o)
		after := po0EffectiveURL(*s, po.override(s.Key))
		reportNow = po.Enabled && after != "" && after != before
	default:
		return nil, fmt.Errorf("unknown po0 command %q", cmd)
	}
	if cmd != "status" {
		if err := po.save(); err != nil {
			return nil, err
		}
	}
	// 界面只拿脱敏的 token（完整的只在路由器上）；每台带上一次上报的结果（没有 = 还没报过）与上报用的槽位
	results := loadPo0Results()
	withResult := func(m map[string]any, reportURL string) map[string]any {
		m["slot"] = po0SlotFromURL(reportURL)
		if reportURL != "" && po.Enabled {
			if r, ok := results[po0ResultKey(reportURL)]; ok {
				m["result"] = r
			}
		}
		return m
	}
	custom := make([]map[string]any, 0, len(po.Custom))
	for _, c := range po.Custom {
		row := map[string]any{"address": c.Address, "token": maskPo0Token(c.Token), "note": c.Note, "version": po0VersionV1}
		if c.Version == po0VersionV2 {
			row["version"] = po0VersionV2
		}
		if c.ServiceID != 0 {
			row["service_id"] = c.ServiceID // v1 的也给：改过版本又切回来时编辑框里还在
		}
		custom = append(custom, withResult(row, c.reportURL()))
	}
	// 主控登记的每台带有效值、主控原值与本机修改（po0PanelRow）；结果按有效上报地址取，本机关掉的那台没有结果
	panel := make([]map[string]any, 0, len(po.Panel))
	for _, s := range po.Panel {
		o := po.override(s.Key)
		row := withResult(po0PanelRow(s, o), po0EffectiveURL(s, o))
		_, _, row["slot"] = po0EffectiveFields(s, o)
		panel = append(panel, row)
	}
	out := map[string]any{"success": true, "enabled": po.Enabled, "custom": custom, "panel": panel,
		"report_count": len(po.reportURLs()), "fetched_at": po.PanelFetchedAt}
	if cmd == "panel-set" || cmd == "panel-reset" || cmd == "edit" {
		out["report_now"] = reportNow
	}
	return out, nil
}

// GET /user/po0-servers：该用户可访问节点所在的那几台 po0（url 已按主控的「加白地址」拼好）
func po0Fetch(st *panelState, po *po0State) (bool, error) {
	obj, err := panelRPC(st.Base, "/user/po0-servers", "GET", st.Token, nil)
	if err != nil {
		return false, err
	}
	if ok, _ := obj["success"].(bool); !ok {
		return false, panelServerError(obj, "取 po0 服务器列表失败")
	}
	servers, _ := obj["servers"].([]any)
	po.Panel = po0ParsePanelServers(servers, po0PanelHost(st.Base))
	po.PanelFetchedAt = time.Now().Unix()
	return true, po.save()
}

// 地址规范化（三端与主控同一套）：去掉 http(s):// 与结尾的 /；剩下必须是 host 或 host:port——host 为四段 IPv4、
// IPv6（带端口写成 [v6]:port）或域名，port 1–65535（去前导 0）；host 小写，IPv6 一律带方括号。不合法返回 ""。
func normalizePo0Address(raw string) string {
	s := strings.TrimSpace(raw)
	for _, scheme := range []string{"https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(s), scheme) {
			s = s[len(scheme):]
		}
	}
	s = strings.TrimRight(s, "/")
	if s == "" || strings.ContainsAny(s, "/?#@ \t%") {
		return ""
	}
	var host, port string
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return ""
		}
		host = s[1:end]
		rest := s[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return ""
			}
			port = rest[1:]
			if port == "" {
				return ""
			}
		}
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil || !strings.Contains(host, ":") {
			return ""
		}
	case strings.Count(s, ":") >= 2:
		if ip := net.ParseIP(s); ip == nil || ip.To4() != nil {
			return ""
		}
		host = s
	default:
		parts := strings.Split(s, ":")
		if len(parts) > 2 {
			return ""
		}
		host = parts[0]
		if len(parts) == 2 {
			port = parts[1]
			if port == "" {
				return ""
			}
		}
		if !isDottedQuad(host) && !isDomainName(host) {
			return ""
		}
	}
	host = strings.ToLower(host)
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		if len(port) > 5 {
			return ""
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strings.TrimLeft(port, "0123456789") != "" {
			return ""
		}
		return host + ":" + strconv.Itoa(n)
	}
	return host
}

func isDottedQuad(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) < 1 || len(p) > 3 || strings.TrimLeft(p, "0123456789") != "" || (len(p) > 1 && p[0] == '0') {
			return false
		}
		if n, _ := strconv.Atoi(p); n > 255 {
			return false
		}
	}
	return true
}

func isDomainName(host string) bool {
	if host == "" || len(host) > 253 || strings.TrimLeft(host, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

var po0TokenPattern = regexp.MustCompile(`^pgnfw_[A-Za-z0-9_-]{4,200}(@[0-9]{1,2})?$`)

func isValidPo0Token(token string) bool { return po0TokenPattern.MatchString(strings.TrimSpace(token)) }

func splitPo0Token(token string) (string, string) {
	if i := strings.Index(token, "@"); i >= 0 {
		return token[:i], token[i+1:]
	}
	return token, ""
}

// 上报地址 → 脱敏的 token（含 @槽位），写日志时区分同一台 po0 上的几个 token；认不出来返回空
func po0URLLabel(u *url.URL) string {
	if raw := u.String(); po0IsV2URL(raw) {
		return maskPo0Token(po0TokenWithSlot(u.Query().Get("token"), po0SlotFromURL(raw)))
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "pgnfw_") && i+1 < len(parts) {
			token := p
			if slot := u.Query().Get("slot"); slot != "" {
				token += "@" + slot
			}
			return maskPo0Token(token)
		}
	}
	return ""
}

// 上报地址：https://<地址>/api/firewall/<token 去掉 @槽位>/add[?slot=N]（与主控同一拼法）
func po0ReportURL(address, token string) string {
	address = normalizePo0Address(address)
	if address == "" || !isValidPo0Token(token) {
		return ""
	}
	secret, slot := splitPo0Token(strings.TrimSpace(token))
	u := "https://" + address + "/api/firewall/" + secret + "/add"
	if slot != "" {
		u += "?slot=" + slot
	}
	return u
}

// 脱敏：pgnfw_•••• + 密钥最后 4 位（不足 8 位不露）+ 槽位
func maskPo0Token(token string) string {
	secret, slot := splitPo0Token(strings.TrimSpace(token))
	body := strings.TrimPrefix(secret, "pgnfw_")
	tail := ""
	if len(body) >= 8 {
		tail = body[len(body)-4:]
	}
	out := "pgnfw_••••" + tail
	if slot != "" {
		out += "@" + slot
	}
	return out
}

// ---------- 加密 RPC ----------

func panelServerError(obj map[string]any, fallback string) error {
	if msg, _ := obj["error"].(string); msg != "" {
		return errors.New(msg)
	}
	return errors.New(fallback)
}

func panelRPC(base, path, method, token string, payload map[string]any) (map[string]any, error) {
	raw, err := panelRPCRaw(base, path, method, token, payload)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("主控应答无法解析：%v", err)
	}
	return obj, nil
}

// 一次加密 RPC：内层 JSON 带 path / method / token / ts / nonce（主控把 path 映射到 /api + path）。
// 信封 = 临时公钥(32) ‖ nonce(12) ‖ 密文+tag；应答整体是 nonce(12) ‖ 密文+tag，成功和出错都是密文。
// 加解密与客户端、内核的实时通道同一套（component/panelsecure）。
func panelRPCRaw(base, path, method, token string, payload map[string]any) ([]byte, error) {
	out, _, err := panelRPCRawStatus(base, path, method, token, payload)
	return out, err
}

// panelRPCRawStatus 同 panelRPCRaw，另带回业务 HTTP 状态码（加密 RPC 保留业务接口的状态码：401 / 403 / 409 / 502…，
// 喵窝管理接口按它分别提示）
func panelRPCRawStatus(base, path, method, token string, payload map[string]any) ([]byte, int, error) {
	masterPub, err := panelMasterKey(base)
	if err != nil {
		return nil, 0, err
	}
	inner := map[string]any{}
	for k, v := range payload {
		inner[k] = v
	}
	inner["path"] = path
	inner["method"] = method
	if token != "" {
		inner["token"] = token
	}
	inner["ts"] = time.Now().Unix()
	nonceID := make([]byte, 16)
	_, _ = rand.Read(nonceID)
	inner["nonce"] = hex.EncodeToString(nonceID)
	plain, err := json.Marshal(inner)
	if err != nil {
		return nil, 0, err
	}

	envelope, keyS2C, err := panelsecure.SealRPC(masterPub, plain)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequest("POST", base+"/api/secure/rpc", bytes.NewReader(envelope))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := panelHTTP.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("连不上主控：%v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	out, err := panelsecure.OpenRPC(keyS2C, body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("主控应答无法解密（HTTP %d）", resp.StatusCode)
	}
	return out, resp.StatusCode, nil
}

// 取主控证书并用许可证公钥验签：域名必须与主控地址一致、没过期（同客户端 MasterCert.verified）
func panelMasterKey(base string) (*ecdh.PublicKey, error) {
	return panelsecure.FetchMasterKey(panelHTTP, base)
}

// ---------- 状态文件 ----------

func loadPanelState() (*panelState, error) {
	data, err := os.ReadFile(panelStatePath)
	if err != nil {
		return nil, errors.New("还没有登录主控账户")
	}
	var st panelState
	if err := json.Unmarshal(data, &st); err != nil || st.Base == "" || st.Token == "" {
		return nil, errors.New("还没有登录主控账户")
	}
	return &st, nil
}

func (st *panelState) save() error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(panelStatePath), 0o755); err != nil {
		return err
	}
	tmp := panelStatePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, panelStatePath)
}
