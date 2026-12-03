package route

import (
	"sync/atomic"

	"github.com/metacubex/mihomo/component/selfports"
)

// MeowX：控制接口（external-controller 与它的 TLS 版）的端口登记给 component/selfports
// （喵窝入站转接不转到这些端口：别的设备不该经喵窝操控内核）。ReCreateServer 时按配置记下。
var selfControllerPorts atomic.Pointer[[]uint16]

func init() {
	selfports.Register(func() []uint16 {
		if p := selfControllerPorts.Load(); p != nil {
			return *p
		}
		return nil
	})
}

func noteSelfControllerPorts(cfg *Config) {
	ports := selfports.PortsOf(cfg.Addr, cfg.TLSAddr)
	selfControllerPorts.Store(&ports)
}
