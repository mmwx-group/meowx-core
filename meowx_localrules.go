package main

// 把「本地规则」同步到主控（规格 miaomiaowuC Design/local-rules.md §3）。给没有自己主控客户端的外壳
// （OpenWrt / 飞牛 / Docker）用：规则的存储、生成、校验都在外壳，这里只替它经加密通道发请求、把主控的应答交回去。
//
//	meowx-core panel local-rules preview [--sub-key <订阅键>] [--sub-url <订阅地址>]… < 请求.json    只算不写
//	meowx-core panel local-rules sync    [--sub-key <订阅键>] [--sub-url <订阅地址>]… < 请求.json    真的写入
//	meowx-core panel local-rules list     --sub-key <订阅键>  [--sub-url <订阅地址>]…                主控上现有的这组规则
//
// 请求（标准输入）：{"sub_key"?: "pkg:27", "rules": [...], "remove": [...], "on_missing": "skip"|"main"}，原样转给主控。
// 订阅键 = 当前在用的那份订阅的应答头 mmwx-sub-key，由外壳拉订阅时存下（OpenWrt：uci meowx.<订阅段>.sub_key；
// 飞牛：订阅档的 sub_key）。内核不知道外壳现在用的是哪份订阅，所以必须由调用方给：--sub-key，或请求里的 sub_key
// （两处都有以 --sub-key 为准）。
// --sub-url 可选、可写多个：当前订阅的地址（订阅地址、应答头 mmwx-realtime-url 都行）。给了就核对它是不是登录的这台
// 主控的（主机名等于主控地址或主控的订阅域名，有一个对上就算）：不同主控的订阅键会撞（都叫 pkg:27），不核对会写到别人那份上。
//
// 输出一行 JSON，退出码同别的 panel 子命令：
//   - 主控回了 2xx：应答原样输出，退出码 0。里面的 success 可能是 false（比如 sync 时 subscription.ok=false），
//     原因在应答的 error / subscription.reason 里，由外壳显示；
//   - 其余（没登录、没给订阅键、连不上、主控回 4xx / 5xx）：{"success":false,"error":"<给用户看的一句话>"}，退出码 1；
//     主控回了状态码的另带 http_status。404 = 主控太旧，401 = 登录失效。

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// 请求上限：主控那边内层请求体最多 1MB（rules / remove 各 1000 条远到不了）
const localRulesMaxRequest = 1 << 20

// localRulesError 主控回的业务错误：带状态码（panelMain 输出 http_status）
type localRulesError struct {
	status int
	msg    string
}

func (e *localRulesError) Error() string   { return e.msg }
func (e *localRulesError) HTTPStatus() int { return e.status }

func localRulesMain(args []string, stdin io.Reader) (any, error) {
	const usage = "usage: meowx-core panel local-rules preview|sync [--sub-key <订阅键>] [--sub-url <订阅地址>]… < 请求.json | list --sub-key <订阅键> [--sub-url <订阅地址>]…"
	if len(args) == 0 {
		return nil, errors.New(usage)
	}
	cmd := args[0]
	if cmd != "preview" && cmd != "sync" && cmd != "list" {
		return nil, fmt.Errorf("unknown local-rules command %q", cmd)
	}
	subKey := ""
	var subURLs []string
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		switch {
		case rest[i] == "--sub-key" && i+1 < len(rest):
			subKey = strings.TrimSpace(rest[i+1])
			i++
		case rest[i] == "--sub-url" && i+1 < len(rest):
			subURLs = append(subURLs, rest[i+1])
			i++
		default:
			return nil, errors.New(usage)
		}
	}
	st, err := loadPanelState()
	if err != nil {
		return nil, errors.New("登录主控后才能同步")
	}
	if !localRulesSubBelongs(st, subURLs) {
		return nil, errors.New("当前在用的不是登录的这台主控的订阅")
	}
	const noSubKey = "这份订阅没有带订阅标识：刷新一次订阅再试；仍然没有说明主控版本太旧"
	if cmd == "list" {
		if subKey == "" {
			return nil, errors.New(noSubKey)
		}
		// 主控的加密通道不收带 ".." 的路径（防逃出白名单），订阅文件名里可能有
		query := strings.ReplaceAll(url.QueryEscape(subKey), "..", ".%2E")
		return localRulesCall(st, "/user/local-rules?sub_key="+query, "GET", nil)
	}

	data, err := io.ReadAll(io.LimitReader(stdin, localRulesMaxRequest+1))
	if err != nil {
		return nil, fmt.Errorf("读不到请求：%v", err)
	}
	if len(data) > localRulesMaxRequest {
		return nil, errors.New("请求太大（超过 1MB）")
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(data, &body); err != nil || body == nil {
		return nil, errors.New("请求不是有效的 JSON（标准输入要一个对象）")
	}
	if subKey == "" {
		_ = json.Unmarshal(body["sub_key"], &subKey)
		if subKey = strings.TrimSpace(subKey); subKey == "" {
			return nil, errors.New(noSubKey)
		}
	}
	// 各字段的值原样转发（不解析规则）；信封自己的字段（path / method / token / ts / nonce）由 panelRPCRawStatus 填
	payload := make(map[string]any, len(body))
	for k, v := range body {
		payload[k] = v
	}
	delete(payload, "rt") // 加密通道的订阅只读凭证字段，不是这个接口的
	payload["sub_key"] = subKey
	return localRulesCall(st, "/user/local-rules/"+cmd, "POST", payload)
}

// localRulesSubBelongs 调用方给了当前订阅的地址时：有一个的主机名等于登录的主控地址或它的订阅域名才算这台主控的。
// 一个地址都没给（或都认不出主机名）= 调用方自己核对过，不拦。
func localRulesSubBelongs(st *panelState, subURLs []string) bool {
	mine := map[string]bool{}
	for _, base := range []string{st.Base, st.SubBase} {
		if h := localRulesHost(base); h != "" {
			mine[h] = true
		}
	}
	given := 0
	for _, raw := range subURLs {
		h := localRulesHost(raw)
		if h == "" {
			continue
		}
		if mine[h] {
			return true
		}
		given++
	}
	return given == 0
}

// 主机名（小写、不带端口、IPv6 不带方括号）；认不出回空
func localRulesHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// localRulesCall 发一次加密 RPC。主控回 2xx 且是带 success 的 JSON 对象：原样交回（success=false 也是，原因在应答里）；
// 其余换成一句给用户看的原因。
func localRulesCall(st *panelState, path, method string, payload map[string]any) (any, error) {
	raw, status, err := panelRPCRawStatus(st.Base, path, method, st.Token, payload)
	if err != nil {
		if status >= 400 {
			return nil, &localRulesError{status: status, msg: localRulesErrorText(status, "")}
		}
		return nil, err
	}
	var obj map[string]any
	parsed := json.Unmarshal(raw, &obj) == nil && obj != nil
	if status >= 400 {
		msg, _ := obj["error"].(string)
		return nil, &localRulesError{status: status, msg: localRulesErrorText(status, msg)}
	}
	if _, ok := obj["success"].(bool); !parsed || !ok {
		return nil, errors.New("主控应答无法解析")
	}
	return json.RawMessage(raw), nil
}

// localRulesErrorText 主控回 4xx / 5xx 时给用户看的一句话。serverMsg 是应答里的 error（可能为空）。
//
//	401  登录失效（同别的子命令的说法；主控这时回的 error 是英文的 unauthorized，不用它）
//	404  主控太旧、没有这组接口（内层路由回的是纯文本 404，没有 error）；有 error 的 404 照主控说的
func localRulesErrorText(status int, serverMsg string) string {
	serverMsg = strings.TrimSpace(serverMsg)
	switch {
	case status == 401:
		return "登录已失效，请重新登录主控账户"
	case serverMsg != "":
		return serverMsg
	case status == 404:
		return "这台主控还不支持同步本地规则，请先更新主控"
	}
	return fmt.Sprintf("主控拒绝了这次请求（HTTP %d）", status)
}
