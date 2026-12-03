// Package selfports MeowX：内核自己正在监听的端口（代理入站、控制接口、DNS…）。
//
// 喵窝「允许别的设备访问这台电脑」（adapter/outbound 的 tailscale 入站转接）用它拒绝转到这些端口：
// 别的设备不该经喵窝把这台电脑当代理用、或者操控内核。各个包在自己的 init 里登记一个来源，
// 每次问都现取（端口会在运行中改），不缓存。
package selfports

import (
	"net"
	"strconv"
	"strings"
	"sync"
)

var (
	mu      sync.RWMutex
	sources []func() []uint16
)

// Register 登记一个来源：返回它此刻监听着的端口（不分 TCP / UDP、不分绑在哪个地址上）。
func Register(source func() []uint16) {
	mu.Lock()
	sources = append(sources, source)
	mu.Unlock()
}

// Contains 此刻有没有哪个来源在监听 port。
func Contains(port uint16) bool {
	if port == 0 {
		return false
	}
	mu.RLock()
	defer mu.RUnlock()
	for _, source := range sources {
		for _, p := range source() {
			if p == port {
				return true
			}
		}
	}
	return false
}

// PortsOf 从监听地址里取端口：「host:port」，多个地址用逗号隔开；取不出来的（空串、unix 路径、端口 0）跳过。
func PortsOf(addrs ...string) []uint16 {
	var out []uint16
	for _, list := range addrs {
		for _, addr := range strings.Split(list, ",") {
			_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
			if err != nil {
				continue
			}
			port, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil || port == 0 {
				continue
			}
			out = append(out, uint16(port))
		}
	}
	return out
}
