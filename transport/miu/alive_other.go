//go:build !(windows || linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package miu

import "net"

// This platform cannot check idle sockets without consuming data. The stream
// may retry an empty OPEN, but never replays application data.
func connAlive(net.Conn) (alive, pending bool) { return true, false }
