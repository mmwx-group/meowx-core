package miu

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Idle lane retention and pool sizing: steady-state 4 warm lanes across click gaps, burst pool
	// swept after 20s to avoid AnyTLS/v2 long-lived oversized socket anomalies.
	defaultLaneIdle = 20 * time.Second
	warmLaneIdle    = 120 * time.Second
	warmLanes       = 4
	maxIdleLanes    = 32

	abortDrain       = 3 * time.Second
	laneBurstWindow  = 10 * time.Second
	defaultMinIdle   = 1
	preauthLaneTTL   = 55 * time.Second
	firstPayloadWait = 10 * time.Millisecond

	// retireBulkBytes retires a lane cleanly once a single bulk stream has transferred at least this much,
	// preventing anomalous "new TLS handshake right after a huge file download on the same socket" traces.
	retireBulkBytes = 16 << 20

	// Randomized reconnect backoff bounds after active RST / handshake failure.
	dialBackoffBase = 100 * time.Millisecond
	dialBackoffMax  = 1600 * time.Millisecond
)

// ErrClientClosed is returned by a Client that has been closed.
var ErrClientClosed = errors.New("miu: client closed")

// ClientConfig configures a Client. PSK and Dial are required.
type ClientConfig struct {
	// PSK is the pre-shared key, used as a UTF-8 string (surrounding whitespace trimmed) matching the server.
	PSK string
	// Dial opens a connection to the server and completes the outer handshake on it. Ghost RAW is enabled
	// automatically when the returned connection is a TLS 1.3 connection sitting directly on TCP.
	Dial func(ctx context.Context) (net.Conn, error)
	// DialUDP must use the same direct route and socket protection as Dial.
	// Nil leaves the existing UoT-only behavior intact.
	DialUDP func(context.Context, string, string) (net.Conn, error)
	// LaneIdle is how long idle lanes beyond the newest four are kept (default 20s).
	LaneIdle time.Duration
	// MinIdle is how many idle lanes are kept warm during back-to-back bursts (default 1).
	MinIdle int
	// MaxIdle caps the burst idle lane pool (default 32; swept down to 4 warm lanes after LaneIdle).
	MaxIdle int
	// DisableReuse dials each stream separately when the underlying route may change on each dial.
	DisableReuse bool
	// RawMode selects Ghost RAW behavior: RawAuto/RawBoth (default), RawDownOnly, or RawOff.
	RawMode RawMode
	// DisableRaw forces RawOff (kept for backward compatibility with mihomo and v2 callers).
	DisableRaw bool
	// StrictRawAbort unconditionally tears down any outer TCP connection whose stream entered Ghost
	// RAW and was aborted mid-stream, even without an inner TLS alert. Default false preserves warm
	// lane reuse on normal user range-request cancels while tearing down immediately on inner alerts.
	StrictRawAbort bool
}

// Client opens streams to one server over a bounded, lifecycle-managed pool of lanes.
type Client struct {
	cfg  ClientConfig
	cred userCred

	mu           sync.Mutex
	network      uint64
	idle         []idleLane
	pending      int
	lastOpen     time.Time
	sweepTimer   *time.Timer
	closed       bool
	dialFails    atomic.Int32
	backoffUntil atomic.Int64
}

type idleLane struct {
	l     *lane
	since time.Time
	used  bool
}

func NewClient(cfg ClientConfig) (*Client, error) {
	cred, err := deriveUserCred("", cfg.PSK)
	if err != nil {
		return nil, err
	}
	if cfg.Dial == nil {
		return nil, errors.New("miu: no dialer")
	}
	if cfg.LaneIdle <= 0 {
		cfg.LaneIdle = defaultLaneIdle
	}
	if cfg.MinIdle <= 0 {
		cfg.MinIdle = defaultMinIdle
	}
	if cfg.MaxIdle <= 0 {
		cfg.MaxIdle = maxIdleLanes
	}
	return &Client{cfg: cfg, cred: cred}, nil
}

// TLSDialer returns a ClientConfig.Dial that connects to address ("host:port" or "[ipv6/mask]:port")
// over TCP and performs a TLS 1.3 handshake with cfg. Session ticket resumption (ClientSessionCache)
// is enabled automatically when cfg.ClientSessionCache is nil, matching real browser behavior.
func TLSDialer(address string, cfg *tls.Config) func(ctx context.Context) (net.Conn, error) {
	return TLSDialerMultiSNI(address, cfg, nil)
}

// TLSDialerMultiSNI is TLSDialer with optional multi-SNI striping across serverNames (all covered by
// the server's certificate) and optional IPv6 prefix rotation (e.g. "[2001:db8:abcd:1234::/64]:443").
func TLSDialerMultiSNI(address string, cfg *tls.Config, serverNames []string) func(ctx context.Context) (net.Conn, error) {
	if cfg == nil {
		cfg = &tls.Config{}
	}
	base := cfg.Clone()
	base.MinVersion = tls.VersionTLS13
	base.DynamicRecordSizingDisabled = true
	pool, poolErr := ParseEndpointPool(address)
	if poolErr == nil && pool.IsPrefix() {
		// Never reuse TLS 1.3 session tickets across rotated IPv6 addresses: cleartext pre_shared_key
		// ticket identities would let a passive observer link consecutive rotated destination IPs.
		base.ClientSessionCache = nil
	} else if base.ClientSessionCache == nil && !base.SessionTicketsDisabled {
		base.ClientSessionCache = tls.NewLRUClientSessionCache(64)
	}
	if len(base.NextProtos) == 0 {
		base.NextProtos = []string{"h2", "http/1.1"}
	}
	if poolErr == nil && base.ServerName == "" && !pool.IsPrefix() {
		base.ServerName = pool.DefaultSNI()
	}
	var names []string
	for _, n := range serverNames {
		if n != "" {
			names = append(names, n)
		}
	}
	var idx atomic.Uint32
	idx.Store(uint32(fastRandIntn(1024)))
	netDialer := &net.Dialer{Timeout: defaultDialTimeout, KeepAlive: -1}
	return func(ctx context.Context) (net.Conn, error) {
		if poolErr != nil {
			return nil, poolErr
		}
		targetAddr, err := pool.Resolve()
		if err != nil {
			return nil, err
		}
		c := base
		if len(names) > 0 {
			c = base.Clone()
			c.ServerName = names[int(idx.Add(1))%len(names)]
		}
		d := &tls.Dialer{NetDialer: netDialer, Config: c}
		return d.DialContext(ctx, "tcp", targetAddr)
	}
}

// ---- the lane pool ----

func (c *Client) waitDialBackoff(ctx context.Context) error {
	until := c.backoffUntil.Load()
	if until == 0 {
		return nil
	}
	wait := time.Until(time.Unix(0, until))
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) recordDialResult(ctx context.Context, network uint64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if network != c.network {
		return
	}
	if ok {
		c.dialFails.Store(0)
		c.backoffUntil.Store(0)
		return
	}
	// Local caller cancellation is not a network/censor disruption.
	if ctx.Err() != nil {
		return
	}
	fails := c.dialFails.Add(1)
	shift := fails - 1
	if shift > 4 {
		shift = 4
	}
	base := dialBackoffBase << uint(shift)
	if base > dialBackoffMax {
		base = dialBackoffMax
	}
	// Randomized jitter in [0.5*base, 1.5*base] breaks sub-millisecond robotic RST-reconnect bursts.
	delay := base/2 + time.Duration(fastRandFloat64()*float64(base))
	c.backoffUntil.Store(time.Now().Add(delay).UnixNano())
}

func (c *Client) dial(ctx context.Context) (*lane, error) {
	if err := c.waitDialBackoff(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	network := c.network
	c.mu.Unlock()
	conn, err := c.cfg.Dial(ctx)
	if err != nil {
		c.recordDialResult(ctx, network, false)
		return nil, err
	}
	// A custom dialer may return a lazy TLS client, or negotiate TLS 1.2.
	// Finish the handshake before inspecting the negotiated version and exporter.
	if hc, ok := conn.(interface{ HandshakeContext(context.Context) error }); ok {
		if err := hc.HandshakeContext(ctx); err != nil {
			conn.Close()
			c.recordDialResult(ctx, network, false)
			return nil, err
		}
	}
	ver, isTLS := tlsConnVersion(conn)
	if isTLS && ver != tls.VersionTLS13 {
		conn.Close()
		c.recordDialResult(ctx, network, false)
		return nil, errors.New("miu: outer TLS 1.3 required")
	}
	ekm, exported := channelBindingForWrite(conn, time.Now())
	if isTLS && !exported {
		conn.Close()
		c.recordDialResult(ctx, network, false)
		return nil, errors.New("miu: TLS exporter unavailable")
	}
	c.recordDialResult(ctx, network, true)

	rawMode := resolveRawMode(c.cfg.RawMode, c.cfg.DisableRaw)
	l := newLane(conn, false, rawMode)
	l.client = c
	l.network = network
	hello, err := buildClientHello(c.cred, ekm, l.capFlags())
	if err != nil {
		conn.Close()
		return nil, err
	}
	// Held back until the lane's first write: pre-warmed unused lanes stay completely silent like
	// browser preconnect sockets, and cold lanes merge auth with OPEN + initial payload.
	l.prefix = hello
	l.unauthed.Store(true)
	l.preauthTTL = l.rng.jitter(preauthLaneTTL, 0.8)
	l.idleScale = 0.8 + 0.2*l.rng.float64()
	l.event("dial")
	return l, nil
}

func (c *Client) ttl(l *lane, rank int) time.Duration {
	if l.unauthed.Load() {
		return l.preauthTTL
	}
	d := c.cfg.LaneIdle
	if rank < warmLanes && d < warmLaneIdle {
		d = warmLaneIdle
	}
	if peer := time.Duration(l.peerIdle.Load()) * time.Second; peer > 0 {
		margin := peer / 4
		if margin > 5*time.Second {
			margin = 5 * time.Second
		}
		if peer-margin < d {
			d = peer - margin
		}
	}
	if l.idleScale > 0 && d > 10*time.Second {
		d = time.Duration(float64(d) * l.idleScale)
	}
	return d
}

// Idle time starts at put, while the absolute lifetime starts at dial.
func (c *Client) expiresAt(it idleLane, rank int) time.Time {
	start := it.since
	if it.l.unauthed.Load() {
		// Returning an unopened stream does not restart the server handshake timer.
		start = it.l.born
	}
	idleEnd := start.Add(c.ttl(it.l, rank))
	if end := it.l.born.Add(it.l.maxLife); end.Before(idleEnd) {
		return end
	}
	return idleEnd
}

func (c *Client) takeIdle(now time.Time) (*lane, bool) {
	for {
		c.mu.Lock()
		n := len(c.idle)
		if n == 0 {
			c.mu.Unlock()
			return nil, false
		}
		it := c.idle[n-1]
		c.idle = c.idle[:n-1]
		c.mu.Unlock()

		if it.l.retired() {
			it.l.close()
			continue
		}
		alive, pending := connAlive(it.l.sock)
		if pending && it.l.unauthed.Load() {
			pending = false // unread post-handshake TLS session tickets on a fresh pre-warmed lane
		}
		if now.Before(c.expiresAt(it, 0)) && alive && !pending {
			it.l.resetStreamTaint()
			return it.l, it.used
		}
		it.l.close()
	}
}

func (c *Client) get(ctx context.Context) (l *lane, pooled, used bool, err error) {
	now := time.Now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, false, false, ErrClientClosed
	}
	c.mu.Unlock()
	if c.cfg.DisableReuse {
		l, err = c.dial(ctx)
		return l, false, false, err
	}
	l, used = c.takeIdle(now)

	c.mu.Lock()
	// A reset may have arrived while takeIdle was checking the socket.
	var stale *lane
	if l != nil && l.network != c.network {
		stale, l = l, nil
	}
	burst := !c.lastOpen.IsZero() && now.Sub(c.lastOpen) <= laneBurstWindow
	c.lastOpen = now
	warm := 0
	// Circuit-breaker: suppress speculative pre-warming whenever recent outer dials are failing.
	if burst && !c.closed && c.dialFails.Load() == 0 {
		if warm = c.cfg.MinIdle - len(c.idle) - c.pending; warm < 0 {
			warm = 0
		}
		c.pending += warm
	}
	c.mu.Unlock()
	if stale != nil {
		stale.close()
	}
	for i := 0; i < warm; i++ {
		go func() {
			dctx, cancel := context.WithTimeout(context.Background(), defaultDialTimeout)
			nl, derr := c.dial(dctx)
			cancel()
			c.mu.Lock()
			c.pending--
			c.mu.Unlock()
			if derr == nil {
				c.put(nl, false)
			}
		}()
	}

	if l != nil {
		l.event("reuse")
		return l, true, used, nil
	}
	l, err = c.dial(ctx)
	return l, false, false, err
}

func (c *Client) put(l *lane, used bool) {
	if used {
		l.streamCount.Add(1)
	}
	if c.cfg.DisableReuse || l.retired() {
		l.close()
		return
	}
	l.resetStreamTaint()

	var evict *lane
	now := time.Now()
	c.mu.Lock()
	if c.closed || l.network != c.network {
		c.mu.Unlock()
		l.close()
		return
	}
	if len(c.idle) >= c.cfg.MaxIdle {
		evict = c.idle[0].l
		c.idle = c.idle[1:]
	}
	c.idle = append(c.idle, idleLane{l: l, since: now, used: used})
	c.armSweepLocked(now)
	c.mu.Unlock()
	if evict != nil {
		evict.close()
	}
}

// armSweepLocked schedules a single shared sweep timer at the earliest expiration among pooled lanes,
// eliminating v2's unbounded timer accumulation under high short-stream RPS. Caller holds c.mu.
func (c *Client) armSweepLocked(now time.Time) {
	if len(c.idle) == 0 || c.closed {
		if c.sweepTimer != nil {
			c.sweepTimer.Stop()
		}
		return
	}
	earliest := time.Hour
	for i, it := range c.idle {
		rem := c.expiresAt(it, len(c.idle)-1-i).Sub(now)
		if rem < earliest {
			earliest = rem
		}
	}
	if earliest < 10*time.Millisecond {
		earliest = 10 * time.Millisecond
	} else {
		earliest += 10 * time.Millisecond
	}
	if c.sweepTimer == nil {
		c.sweepTimer = time.AfterFunc(earliest, c.sweep)
	} else {
		c.sweepTimer.Reset(earliest)
	}
}

func (c *Client) sweep() {
	now := time.Now()
	c.mu.Lock()
	keep := c.idle[:0]
	var stale []*lane
	for i, it := range c.idle {
		if !it.l.retired() && now.Before(c.expiresAt(it, len(c.idle)-1-i)) {
			keep = append(keep, it)
		} else {
			stale = append(stale, it.l)
		}
	}
	c.idle = keep
	c.armSweepLocked(now)
	c.mu.Unlock()
	for _, l := range stale {
		l.close()
	}
}

// Leave newer dials, streams returned since this request began, and all
// other network generations alone. Never close a socket while holding mu.
func (c *Client) discardIdleBefore(network uint64, before time.Time) {
	c.mu.Lock()
	if network != c.network {
		c.mu.Unlock()
		return
	}
	var stale []*lane
	keep := c.idle[:0]
	for _, it := range c.idle {
		if it.since.After(before) {
			keep = append(keep, it)
		} else {
			stale = append(stale, it.l)
		}
	}
	for i := len(keep); i < len(c.idle); i++ {
		c.idle[i] = idleLane{}
	}
	c.idle = keep
	c.armSweepLocked(time.Now())
	c.mu.Unlock()
	for _, l := range stale {
		l.close()
	}
}

// ResetNetwork invalidates idle lanes as well as lanes still dialing or
// draining. Active streams finish normally and cannot repopulate the pool.
func (c *Client) ResetNetwork() { c.closeIdle(true) }

// CloseIdle closes the lanes currently in the idle pool.
func (c *Client) CloseIdle() { c.closeIdle(false) }

func (c *Client) closeIdle(reset bool) {
	c.mu.Lock()
	if reset {
		c.network++
		c.lastOpen = time.Time{}
		c.dialFails.Store(0)
		c.backoffUntil.Store(0)
	}
	idle := c.idle
	c.idle = nil
	if c.sweepTimer != nil {
		c.sweepTimer.Stop()
	}
	c.mu.Unlock()
	for _, it := range idle {
		it.l.close()
	}
}

// Close closes idle lanes and makes the client refuse new streams.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	if c.sweepTimer != nil {
		c.sweepTimer.Stop()
	}
	c.mu.Unlock()
	c.CloseIdle()
	return nil
}

// DialContext opens a stream to address ("host:port"; domain names are resolved by the server).
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, net.UnknownNetworkError(network)
	}
	host, port, err := splitHostPort(address)
	if err != nil {
		return nil, err
	}
	open, err := socksAddr.append(nil, host, port)
	if err != nil {
		return nil, err
	}
	return c.open(ctx, appendFrame(nil, frOpen, open), HostPort(address), false)
}
