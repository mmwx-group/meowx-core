package dns

import (
	"sync/atomic"

	"github.com/metacubex/mihomo/component/selfports"
)

// MeowX：DNS 监听端口登记给 component/selfports（喵窝入站转接不转到这个端口）。
// ReCreateServer 返回时记下当时的监听地址（address 本身没有锁，不直接读它）。
var selfListenPort atomic.Uint32

func init() {
	selfports.Register(func() []uint16 {
		if p := selfListenPort.Load(); p != 0 {
			return []uint16{uint16(p)}
		}
		return nil
	})
}

func noteSelfListenPort() {
	var port uint32
	if ports := selfports.PortsOf(address); len(ports) > 0 {
		port = uint32(ports[0])
	}
	selfListenPort.Store(port)
}
