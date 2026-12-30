package miu

import (
	"net"
	"syscall"
	"unsafe"
)

var wsaPoll = syscall.NewLazyDLL("ws2_32.dll").NewProc("WSAPoll")

// Winsock streams can be blocking even when Go uses overlapped I/O.
// Poll without waiting, then check the queued byte count to tell data
// (including unconsumed TLS tickets) apart from EOF without consuming it.
func connAlive(c net.Conn) (alive, pending bool) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return true, false
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return false, false
	}
	err = rc.Read(func(fd uintptr) bool {
		const pollReadNormal = 0x0100
		const fionread = 0x4004667f
		p := struct {
			socket          uintptr
			events, revents int16
		}{socket: fd, events: pollReadNormal}
		n, _, _ := wsaPoll.Call(uintptr(unsafe.Pointer(&p)), 1, 0)
		switch {
		case n == 0:
			alive = true
		case n == 1 && p.revents == pollReadNormal:
			var count, returned uint32
			err := syscall.WSAIoctl(syscall.Handle(fd), fionread, nil, 0,
				(*byte)(unsafe.Pointer(&count)), 4, &returned, nil, 0)
			pending = err == nil && count > 0
			alive = pending
		}
		return true
	})
	return alive && err == nil, pending
}
