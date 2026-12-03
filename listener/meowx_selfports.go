package listener

import (
	"net"

	"github.com/metacubex/mihomo/component/selfports"
)

// MeowX：把代理入站此刻监听的端口登记给 component/selfports（喵窝入站转接不转到这些端口）。
// 每次现取：端口会被界面 / 接口在运行中改掉。各监听器各自有锁，逐个短暂持锁读。
func init() {
	selfports.Register(selfListenPorts)
}

func selfListenPorts() []uint16 {
	var addrs []string
	addrList := func(list []net.Addr) {
		for _, a := range list {
			addrs = append(addrs, a.String())
		}
	}

	httpMux.Lock()
	if httpListener != nil {
		addrs = append(addrs, httpListener.Address())
	}
	httpMux.Unlock()

	socksMux.Lock()
	if socksListener != nil {
		addrs = append(addrs, socksListener.Address())
	}
	socksMux.Unlock()

	redirMux.Lock()
	if redirListener != nil {
		addrs = append(addrs, redirListener.Address())
	}
	redirMux.Unlock()

	tproxyMux.Lock()
	if tproxyListener != nil {
		addrs = append(addrs, tproxyListener.Address())
	}
	tproxyMux.Unlock()

	mixedMux.Lock()
	if mixedListener != nil {
		addrs = append(addrs, mixedListener.Address())
	}
	mixedMux.Unlock()

	ssMux.Lock()
	if shadowSocksListener != nil {
		addrList(shadowSocksListener.AddrList())
	}
	ssMux.Unlock()

	vmessMux.Lock()
	if vmessListener != nil {
		addrList(vmessListener.AddrList())
	}
	vmessMux.Unlock()

	tuicMux.Lock()
	if tuicListener != nil {
		addrList(tuicListener.AddrList())
	}
	tuicMux.Unlock()

	tunnelMux.Lock()
	for _, l := range tunnelTCPListeners {
		addrs = append(addrs, l.Address())
	}
	for _, l := range tunnelUDPListeners {
		addrs = append(addrs, l.Address())
	}
	tunnelMux.Unlock()

	inboundMux.Lock()
	for _, l := range inboundListeners {
		addrs = append(addrs, l.Address())
	}
	inboundMux.Unlock()

	return selfports.PortsOf(addrs...)
}
