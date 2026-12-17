package route

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/component/panelrt"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

// MeowX：主控实时通道与入口覆盖表的控制接口（规格 miaomiaowuC/Design/entry-realtime.md §7），给内核以独立程序运行的外壳
// （OpenWrt 版、飞牛 NAS 版）用；安卓 / Windows / Linux 客户端经桥接直接调 component/panelrt 的同一套函数，不走这里。
//
//	PUT    /meowx/realtime   panelrt.Config：{"channels":[{"base","token"|"rt"}],"hook":{"exec":[…]}|{"url":"…"},"subs":[{"base","key","rev"}]}
//	                         或单个 {"base","token"|"rt","hook":…}；空正文 / 空列表 = 停掉。回当前状态；参数不对 400 + {"message"}
//	                         可选 "entryIcon": true|false = 节点小标开关（缺省关，不写不改；见 entryoverride.SetProxyIcon）
//	GET    /meowx/realtime   各通道状态（panelrt.StatusInfo）
//	DELETE /meowx/realtime   停掉全部通道（入口覆盖表留着）
//	GET    /meowx/entries    当前入口覆盖表 {"entries":[…]}（entryoverride.View；"ports" 没有 = 主控没给、只比 server，[] = 不匹配任何节点；
//	                         "names" = 入口服务器名称 IP → 名字，只有管理员账号的连接才有，一个都没有时不出这个字段；
//	                         "nodes" = 当前配置里用到这条覆盖的节点名，一个都没有时 []）
//	                         管理员连接的记录另带（miaomiaowuC/Design/entry-pick.md §5）："candidates" = 入口组全部成员
//	                         [{"ip","name"?,"healthy","exitMs"?}]、"group"、"strategy"、"pinned" = 本机固定 {"ip","pinnedAt"}（没固定不出）
//	DELETE /meowx/entries    清掉入口覆盖（?source=<主控地址> 只清那个主控的；退出登录、删掉那个主控的全部订阅时用）
//	PUT    /meowx/entries/pin    {"chainId":7,"ip":"…","source"?:"<主控地址>"} 本机固定到这个入口 → {"pinned":{"ip","pinnedAt"}}；
//	                             不是健康的候选 / 没有候选 / 没有这条链 400 + {"message"}
//	DELETE /meowx/entries/pin?chainId=7[&source=…]   恢复跟随主控 → {"cleared":true|false}
//	POST   /meowx/entries/probe  {"chainId":7,"source"?:…} 本机直连各健康候选的 TCP 建连耗时 → [{"ip","ms","exitMs"}]
//	                             （ms 缺 = 超时；exitMs = 主控测的到出口延迟，缺 = 不知道。链来自已登录的通道时顺带经加密 RPC
//	                             拉一次 entry-state 换上最新值，拉不到用记录里的；最长约 5 秒）
//	固定的入口自动回退时，PUT /meowx/realtime 配的 hook 也调一次：exec 末尾追加 "entry_pin_released" 与 JSON 正文
//	（环境变量 MEOWX_EVENT=entry_pin_released、MEOWX_EVENT_JSON），url 收到同一份 JSON（kind = entry_pin_released），
//	见 panelrt.PinReleasedPayload
//	主控的 po0 加白配置可能变了时同一个 hook 再调：exec 末尾追加 "po0_changed"（环境变量 MEOWX_EVENT=po0_changed），
//	url 收到 {"kind":"po0_changed","base"}；30 秒内至多一次，外壳据此重拉 panel po0 fetch
func meowxRealtimeRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		render.JSON(w, r, panelrt.Status())
	})
	r.Put("/", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}
		if err := panelrt.ApplyJSON(body); err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError(err.Error()))
			return
		}
		render.JSON(w, r, panelrt.Status())
	})
	r.Delete("/", func(w http.ResponseWriter, r *http.Request) {
		panelrt.Stop()
		render.NoContent(w, r)
	})
	return r
}

func meowxEntriesRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		render.JSON(w, r, render.M{"entries": panelrt.Entries()})
	})
	r.Delete("/", func(w http.ResponseWriter, r *http.Request) {
		n := panelrt.ClearEntries(r.URL.Query().Get("source"))
		render.JSON(w, r, render.M{"cleared": n})
	})
	r.Put("/pin", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChainID int64  `json:"chainId"`
			IP      string `json:"ip"`
			Source  string `json:"source"`
		}
		if err := decodeEntryBody(r, &body); err != nil || body.ChainID == 0 || strings.TrimSpace(body.IP) == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("要写 chainId 与 ip"))
			return
		}
		pin, err := panelrt.SetEntryPin(body.Source, body.ChainID, body.IP)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError(err.Error()))
			return
		}
		render.JSON(w, r, render.M{"pinned": pin})
	})
	r.Delete("/pin", func(w http.ResponseWriter, r *http.Request) {
		chainID, err := strconv.ParseInt(r.URL.Query().Get("chainId"), 10, 64)
		if err != nil || chainID == 0 {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("要写 chainId"))
			return
		}
		render.JSON(w, r, render.M{"cleared": panelrt.ClearEntryPin(r.URL.Query().Get("source"), chainID)})
	})
	r.Post("/probe", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChainID int64  `json:"chainId"`
			Source  string `json:"source"`
		}
		if err := decodeEntryBody(r, &body); err != nil || body.ChainID == 0 {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("要写 chainId"))
			return
		}
		results, err := panelrt.ProbeEntries(r.Context(), body.Source, body.ChainID)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError(err.Error()))
			return
		}
		render.JSON(w, r, results)
	})
	return r
}

func decodeEntryBody(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}
