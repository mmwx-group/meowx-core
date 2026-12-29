package miu

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	udpDNSCacheLimit = 256
	udpDNSCacheTTL   = 60 * time.Second
)

type cachedUDPAddr struct {
	addr    *net.UDPAddr
	expires time.Time
}

type laneDataReader struct {
	l      *lane
	eof    bool
	update func()
	count  *trafficCounter
}

func (r *laneDataReader) Read(p []byte) (int, error) {
	for !r.eof {
		if r.l.pending() {
			r.update()
			n, err := r.l.readPayload(p)
			if r.count != nil {
				r.count.addUp(n, false)
			}
			return n, err
		}
		typ, _, err := r.l.next()
		if err != nil {
			return 0, err
		}
		switch typ {
		case frData, frGhostData:
		case frEnd, frReset:
			r.eof = true
		default:
			return 0, fmt.Errorf("miu: unexpected frame type %d in a UDP stream", typ)
		}
	}
	return 0, io.EOF
}

func (s *Server) serveUDP(ctx context.Context, l *lane, user string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The timeout can expire while ListenPacket is still opening the socket.
	// Synchronize publication and close a late result without starting the pumps.
	var mu sync.Mutex
	var active net.PacketConn
	timer := newActivityTimer(s.cfg.StreamTimeout, func() {
		cancel()
		mu.Lock()
		pc := active
		mu.Unlock()
		if pc != nil {
			_ = pc.Close()
		}
		l.close()
	})
	defer timer.stop()

	var traffic trafficCounter
	up := &laneDataReader{l: l, update: timer.update, count: &traffic}
	r := bufio.NewReader(up)
	finish := func() error {
		if err := l.writeFrame(frEnd, nil); err != nil {
			return err
		}
		_, err := io.Copy(io.Discard, r)
		return err
	}

	var isConnect [1]byte
	_, err := io.ReadFull(r, isConnect[:])
	var host string
	var port uint16
	if err == nil {
		host, port, err = socksAddr.read(r)
	}
	if err != nil {
		if up.eof {
			return finish()
		}
		return err
	}
	access := Access{User: user, Network: "udp", Target: joinHostPort(host, port), Remote: l.conn.RemoteAddr()}
	if s.cfg.OnAccess != nil {
		s.cfg.OnAccess(access)
	}
	if s.cfg.OnClose != nil {
		defer func() { s.cfg.OnClose(access, traffic.snapshot()) }()
	}
	pc, err := s.cfg.ListenPacket(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.logf("miu: UDP socket: %v", err)
		return finish()
	}
	defer pc.Close()
	mu.Lock()
	active = pc
	mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}

	var peer *net.UDPAddr
	resolved := make(map[string]cachedUDPAddr)
	resolve := func(host string, port uint16) *net.UDPAddr {
		key := joinHostPort(host, port)
		now := time.Now()
		if entry, ok := resolved[key]; ok && now.Before(entry.expires) {
			return entry.addr
		}
		a, err := net.ResolveUDPAddr("udp", key)
		if err != nil {
			s.logf("miu: resolve %s: %v", key, err)
			return nil // do not cache transient DNS failures permanently
		}
		if len(resolved) >= udpDNSCacheLimit {
			// Bounded memory: clear expired or reset table when full.
			for k, v := range resolved {
				if now.After(v.expires) {
					delete(resolved, k)
				}
			}
			if len(resolved) >= udpDNSCacheLimit {
				resolved = make(map[string]cachedUDPAddr)
			}
		}
		resolved[key] = cachedUDPAddr{addr: a, expires: now.Add(udpDNSCacheTTL)}
		return a
	}
	if isConnect[0] != 0 {
		if peer = resolve(host, port); peer == nil {
			return finish()
		}
	}

	rng := newMorphRng()
	downMorph := newStreamMorph(&rng)
	down := make(chan error, 1)
	go func() {
		err := udpDownlink(l, &downMorph, pc, peer, timer.update, &traffic)
		if err != nil {
			l.close()
		}
		down <- err
	}()

	var uerr error
	payload := make([]byte, 0xffff)
	for {
		to := peer
		if peer == nil {
			host, port, err := uotAddr.read(r)
			if err != nil {
				uerr = err
				break
			}
			to = resolve(host, port)
		}
		var size [2]byte
		if _, uerr = io.ReadFull(r, size[:]); uerr != nil {
			break
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if _, uerr = io.ReadFull(r, payload[:n]); uerr != nil {
			break
		}
		if to != nil {
			_, _ = pc.WriteTo(payload[:n], to)
		}
	}
	pc.Close()
	if !up.eof {
		l.close()
		<-down
		return uerr
	}
	return <-down
}

func udpDownlink(l *lane, morph *streamMorph, pc net.PacketConn, peer *net.UDPAddr, update func(), traffic *trafficCounter) error {
	buf := make([]byte, 0xffff)
	var pkt, frames []byte
	for failures := 0; ; {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if failures++; errors.Is(err, net.ErrClosed) || failures > 16 {
				return l.writeFrame(frEnd, nil)
			}
			continue
		}
		failures = 0
		src, ok := udpAddrPort(from)
		if !ok {
			continue
		}
		if peer != nil {
			if want, _ := udpAddrPort(peer); src != want {
				continue
			}
			pkt = append(binary.BigEndian.AppendUint16(pkt[:0], uint16(n)), buf[:n]...)
		} else if pkt, err = appendUoTPacket(pkt[:0], src.Addr().String(), src.Port(), buf[:n]); err != nil {
			continue
		}
		update()
		frames = appendData(frames[:0], pkt)
		if err := l.writeStreamPacket(morph, frames, false); err != nil {
			return err
		}
		traffic.addDown(len(pkt), false)
	}
}

func udpAddrPort(a net.Addr) (netip.AddrPort, bool) {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		ap, err := netip.ParseAddrPort(a.String())
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), err == nil
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port()), ap.IsValid()
}
