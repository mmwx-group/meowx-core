package outbound

import (
	"net"
	"sync"
	"time"

	"github.com/metacubex/quic-go"
)

const unansweredQUIC = 5 * time.Second

// Only stop offering the old connection to new callers. An unanswered request
// is evidence of a path problem, not a reason to tear down concurrent streams.
type quicLease struct {
	mu      sync.Mutex
	conn    *quic.Conn
	probe   quicProbe
	users   int
	retired bool
	close   func() error
}

type quicProbe struct {
	since       time.Time
	sent, acked uint64
}

// This runs at stream admission, not on the packet path. Repeated requests
// must not keep extending the window. A quiet connection has nothing to prove.
func (p *quicProbe) stalled(now time.Time, sent, acked uint64) bool {
	if p.since.IsZero() || p.acked != acked || sent == p.sent {
		p.since, p.sent, p.acked = now, sent, acked
		return false
	}
	return now.Sub(p.since) >= unansweredQUIC
}

func (l *quicLease) bind(c *quic.Conn) {
	l.mu.Lock()
	l.conn = c
	l.probe = quicProbe{}
	l.mu.Unlock()
}

func (l *quicLease) acquire() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired {
		return false
	}
	if c := l.conn; c != nil {
		if c.Context().Err() != nil {
			return false
		}
		var sent, acked uint64
		// Downstream builds can replace the bundled quic-go. On those versions
		// use receive progress rather than requiring an extra API.
		if stats, ok := any(c).(interface{ AckProgress() (uint64, uint64) }); ok {
			sent, acked = stats.AckProgress()
		} else {
			stats := c.ConnectionStats()
			sent, acked = stats.PacketsSent, stats.PacketsReceived
		}
		if l.probe.stalled(time.Now(), sent, acked) {
			return false
		}
	}
	l.users++
	return true
}

func (l *quicLease) release() {
	l.mu.Lock()
	l.users--
	last := l.retired && l.users == 0
	l.mu.Unlock()
	if last {
		_ = l.close()
	}
}

func (l *quicLease) retire() error {
	l.mu.Lock()
	last := !l.retired && l.users == 0
	l.retired = true
	l.mu.Unlock()
	if last {
		return l.close()
	}
	return nil
}

// The lease includes streams still opening and UDP associations. Upstream
// preserves optional protocol interfaces (in particular early writes).
type leasedStream struct {
	net.Conn
	lease *quicLease
	once  sync.Once
}

func (c *leasedStream) Upstream() any { return c.Conn }
func (c *leasedStream) Close() error {
	var err error
	c.once.Do(func() { err = c.Conn.Close(); c.lease.release() })
	return err
}

type leasedPacket struct {
	net.PacketConn
	lease *quicLease
	once  sync.Once
}

func (c *leasedPacket) Upstream() any { return c.PacketConn }
func (c *leasedPacket) Close() error {
	var err error
	c.once.Do(func() { err = c.PacketConn.Close(); c.lease.release() })
	return err
}
