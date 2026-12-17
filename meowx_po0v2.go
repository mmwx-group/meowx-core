package main

// po0 加白 v2（带 serviceId 的接口，规格 miaomiaowuC/Design/po0-v2-clients.md）。版本写在上报地址里：从列表到去重、结果、
// 直连规则传的仍是「有效上报地址」这一个字符串，发请求时按地址的形状认版本（po0IsV2URL）。
//
//	v1：POST https://<地址>/api/firewall/<token>/add[?slot=N]，自签证书不校验，IPv4 / IPv6 各一次
//	v2：GET  https://console.po0.io/…/firewall.php?action=add&serviceId=<n>&token=<token>[&slot=N]，照常校验证书、只走 IPv4
//
// 只打选中的那个版本，失败不换另一个版本。

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	po0VersionV1 = "v1"
	po0VersionV2 = "v2"

	po0V2Host = "console.po0.io"
	// 主控没给 url_v2 时、以及自己添加的 v2 用它
	po0V2Endpoint = "https://" + po0V2Host + "/modules/servers/penguin/api/firewall.php"

	po0V2AuthText = "token 或 serviceId 不对"
)

// 上报地址是不是 v2：按形状认、不按域名认（路径以 /firewall.php 结尾，查询串里有 serviceId 与 token），其余都是 v1
func po0IsV2URL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.HasSuffix(u.Path, "/firewall.php") {
		return false
	}
	q := u.Query()
	return q.Has("serviceId") && q.Has("token")
}

// v2 上报地址。参数顺序固定 action, serviceId, token, slot：各端与主控按整条地址去重，要逐字节一致，不能用 url.Values.Encode（按字母序）。
// token 可带 @槽位；serviceId / token 不合法返回 ""
func po0V2ReportURL(endpoint string, serviceID int64, token string) string {
	if serviceID <= 0 || !isValidPo0Token(token) {
		return ""
	}
	secret, slot := splitPo0Token(strings.TrimSpace(token))
	u := endpoint + "?action=add&serviceId=" + strconv.FormatInt(serviceID, 10) + "&token=" + secret
	if slot != "" {
		u += "&slot=" + slot
	}
	return u
}

// serviceId 的上限：再大的整数在 JSON / JS 里存不准
const po0MaxServiceID = 1<<53 - 1

// serviceId：只收数字，正整数
func po0ParseServiceID(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.TrimLeft(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > po0MaxServiceID {
		return 0, false
	}
	return n, true
}

// 主控给的 service_id：数字或数字字符串；不是正整数 = 没有（0）。不走 po0JSONInt：mips / arm 上 int 只有 32 位
func po0JSONServiceID(v any) int64 {
	switch x := v.(type) {
	case float64:
		if n := int64(x); x > 0 && x <= po0MaxServiceID && float64(n) == x {
			return n
		}
	case string:
		if n, ok := po0ParseServiceID(x); ok {
			return n
		}
	}
	return 0
}

// v2 上报地址里的 serviceId；没有 / 不合法返回 0
func po0ServiceIDFromURL(raw string) int64 {
	u, err := url.Parse(raw)
	if err != nil {
		return 0
	}
	n, _ := po0ParseServiceID(u.Query().Get("serviceId"))
	return n
}

// ---------- 粘整条链接 ----------

// 粘进来的整条链接拆成一条自己添加的 po0（token 带 @槽位）；不是链接返回 ok = false，是链接但不合法返回错误。
// v2 只收 https://console.po0.io/…/firewall.php，参数顺序不限、多余的忽略；v1 是 https://<地址>/api/firewall/<token>/add[?slot=N]
func po0ParseLink(raw string) (c po0Custom, ok bool, err error) {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "/firewall.php") && !strings.Contains(s, "/api/firewall/") {
		return c, false, nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return c, true, errors.New("链接不合法") // url.Parse 的错误里带着整条链接（含 token），不往外带
	}
	q := u.Query()
	token := ""
	if strings.HasSuffix(u.Path, "/firewall.php") {
		if u.Scheme != "https" || !strings.EqualFold(u.Host, po0V2Host) {
			return c, true, errors.New("v2 链接只收 https://" + po0V2Host + "/…/firewall.php")
		}
		n, valid := po0ParseServiceID(q.Get("serviceId"))
		if !valid {
			return c, true, errors.New("链接里的 serviceId 缺失或不合法")
		}
		c.Version, c.ServiceID, token = po0VersionV2, n, strings.TrimSpace(q.Get("token"))
	} else {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) != 4 || parts[0] != "api" || parts[1] != "firewall" || parts[3] != "add" {
			return c, true, errors.New("链接不合法")
		}
		if c.Address = normalizePo0Address(u.Host); c.Address == "" {
			return c, true, errors.New("地址不合法：填 IP 或域名，可带端口")
		}
		token = parts[2]
	}
	if !isValidPo0Token(token) {
		return c, true, errors.New("链接里的 token 缺失或不合法")
	}
	if q.Has("slot") {
		n, e := strconv.Atoi(q.Get("slot"))
		if e != nil || n < 0 || n > 99 || strings.TrimLeft(q.Get("slot"), "0123456789") != "" {
			return c, true, errors.New("链接里的槽位应为 0–99 的整数")
		}
		secret, _ := splitPo0Token(token)
		token = po0TokenWithSlot(secret, &n)
	}
	c.Token = token
	return c, true, nil
}

// ---------- 上报与判定 ----------

// v2 的一次上报：就是 GGY 那条请求（GET、校验证书、只走 IPv4，ggyHTTPClient）。不跟跳转：每轮只发一次，
// 也不把带 token 的地址经 Referer 带给别的主机
func reportPo0V2(target string) (int, []byte, error) {
	client := ggyHTTPClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := ggyGet(client, target, "MeowX") // 在 Cloudflare 后面，不带 User-Agent 可能被拦；各端都带 MeowX
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil && resp.StatusCode == http.StatusOK {
		return 0, nil, err
	}
	return resp.StatusCode, body, nil
}

// v2 的应答 → 结果（规格 §3）。应答是 {"code","message",…}，名单字段可能包在 data 里；401 / 403 的正文是 JSON 才算 token 的问题，
// 不是 JSON 的是 Cloudflare 拦截页。200 而 code / success 说失败的按失败算，其余 200 与限流同 v1
func judgePo0V2Response(status int, body []byte, slot *int) po0Result {
	if status == http.StatusTooManyRequests {
		return judgePo0Response(status, nil, slot)
	}
	obj := po0V2Object(body)
	message, _ := obj["message"].(string)
	message = ggySnippet([]byte(redactPo0Tokens(message)))
	res := po0Result{Kind: po0KindFailed, Slot: slot}

	code := status
	if status == http.StatusOK {
		if obj == nil {
			res.Message = "应答无法解析"
			return res
		}
		success, hasSuccess := obj["success"].(bool)
		if n := po0JSONInt(obj["code"]); n != nil && *n >= 400 {
			code = *n
		} else if !hasSuccess || success {
			return judgePo0Object(obj, slot)
		}
	}
	switch {
	case (code == http.StatusUnauthorized || code == http.StatusForbidden) && obj == nil:
		res.Message = fmt.Sprintf("HTTP %d（被 Cloudflare 拦截）", code)
	case code == http.StatusForbidden && slot != nil:
		res = judgePo0Response(code, nil, slot)
		res.CurrentIP, _ = obj["currentIp"].(string)
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		res.Kind, res.Message = po0KindInvalidToken, po0V2AuthText
	case status == http.StatusOK && message != "":
		res.Message = message
	case status == http.StatusOK && code >= 400:
		res.Message = fmt.Sprintf("code %d", code)
	case status == http.StatusOK:
		res.Message = "po0 回了失败"
	default:
		res.Message = fmt.Sprintf("HTTP %d", status)
		if message != "" {
			res.Message += "：" + message
		}
	}
	return res
}

// 正文的 JSON 对象（不是对象返回 nil）。有 data 对象、且顶层没有 whitelist / currentIp 时，名单那几个字段从 data 里取；
// code / success / message 以顶层为准，顶层没有才看 data
func po0V2Object(body []byte) map[string]any {
	obj := po0JSONObject(body)
	data, _ := obj["data"].(map[string]any)
	if data == nil || obj["whitelist"] != nil || obj["currentIp"] != nil {
		return obj
	}
	for k, v := range data {
		if v != nil && (obj[k] == nil || k == "enabled" || k == "limit") {
			obj[k] = v
		}
	}
	return obj
}
