package miu

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultIdleTimeout      = 180 * time.Second
	defaultStreamTimeout    = 300 * time.Second
	defaultHandshakeTimeout = 60 * time.Second
	defaultDialTimeout      = 10 * time.Second
	fallbackDrainTimeout    = 30 * time.Second
	fallbackMaxIdleTimeout  = 60 * time.Second

	pskMinLen   = 16
	upQueue     = 16
	rawReadSize = 128 << 10
)

var rawPool = sync.Pool{New: func() any { b := make([]byte, rawReadSize); return &b }}
var peekPool = sync.Pool{New: func() any { b := make([]byte, maxSeg); return &b }}

// ErrAuth is returned by Server.Serve when a connection fails channel-bound authentication.
var ErrAuth = errors.New("miu: auth failed: unknown token")

// User is one account of a server.
type User struct {
	Name string
	PSK  string
}

// Access describes one stream a server is about to open.
type Access struct {
	User    string
	Network string
	Target  string
	Remote  net.Addr
}

// Traffic reports payload bytes carried by a stream in each direction, and how many travelled in Ghost RAW.
// TCP uploads include only bytes successfully written to the destination.
type Traffic struct {
	Up, Down       int64
	RawUp, RawDown int64
}

type trafficCounter struct {
	up, down, rawUp, rawDown atomic.Int64
}

func (t *trafficCounter) addUp(n int, raw bool) {
	t.up.Add(int64(n))
	if raw {
		t.rawUp.Add(int64(n))
	}
}

func (t *trafficCounter) addDown(n int, raw bool) {
	t.down.Add(int64(n))
	if raw {
		t.rawDown.Add(int64(n))
	}
}

func (t *trafficCounter) snapshot() Traffic {
	return Traffic{Up: t.up.Load(), Down: t.down.Load(), RawUp: t.rawUp.Load(), RawDown: t.rawDown.Load()}
}

// ServerConfig configures a Server. Only Users is required.
type ServerConfig struct {
	Users            []User
	IdleTimeout      time.Duration
	StreamTimeout    time.Duration
	HandshakeTimeout time.Duration
	// Fallback is the address ("host:port" or "unix:/path/to/sock") of a web server that handles any
	// connection failing authentication (including TLS 1.2 probes), forwarding already-read bytes and
	// relaying full responses cleanly.
	Fallback     string
	RawMode      RawMode
	DisableRaw   bool
	Dial         func(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket func(ctx context.Context) (net.PacketConn, error)
	OnAccess     func(Access)
	OnClose      func(Access, Traffic)
	Logf         func(format string, args ...any)
}

// Server serves authenticated Miu v3 lanes.
type Server struct {
	cfg    ServerConfig
	users  map[[authUIDLen]byte]userCred
	replay *nonceReplayFilter
}

func NewServer(cfg ServerConfig) (*Server, error) {
	s := &Server{
		cfg:    cfg,
		users:  make(map[[authUIDLen]byte]userCred),
		replay: newNonceReplayFilter(),
	}
	if len(cfg.Users) == 0 {
		return nil, errors.New("miu: no users")
	}
	for _, u := range cfg.Users {
		cred, err := deriveUserCred(u.Name, u.PSK)
		if err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Name, err)
		}
		if other, dup := s.users[cred.uid]; dup {
			return nil, fmt.Errorf("miu: users %q and %q share a psk", other.name, u.Name)
		}
		s.users[cred.uid] = cred
	}
	if s.cfg.IdleTimeout <= 0 {
		s.cfg.IdleTimeout = defaultIdleTimeout
	}
	if s.cfg.StreamTimeout <= 0 {
		s.cfg.StreamTimeout = defaultStreamTimeout
	}
	if s.cfg.HandshakeTimeout <= 0 {
		s.cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	if s.cfg.Dial == nil {
		d := &net.Dialer{Timeout: defaultDialTimeout}
		s.cfg.Dial = d.DialContext
	}
	if s.cfg.ListenPacket == nil {
		s.cfg.ListenPacket = func(ctx context.Context) (net.PacketConn, error) {
			return (&net.ListenConfig{}).ListenPacket(ctx, "udp", "")
		}
	}
	return s, nil
}

func (s *Server) logf(format string, args ...any) {
	if s.cfg.Logf != nil {
		s.cfg.Logf(format, args...)
	}
}

// Serve serves one lane until closed, idle timeout, or ctx cancellation.
func (s *Server) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.HandshakeTimeout))

	// Complete any lazy TLS handshake up front so we can distinguish TLS 1.2 active probes from
	// TLS 1.3 Miu clients before reading a single byte of application data.
	ver, hasVer := tlsConnVersion(conn)
	if !hasVer {
		if hc, ok := conn.(interface{ HandshakeContext(context.Context) error }); ok {
			hctx, cancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout)
			herr := hc.HandshakeContext(hctx)
			cancel()
			if herr != nil {
				return fmt.Errorf("miu: handshake: %w", herr)
			}
			ver, hasVer = tlsConnVersion(conn)
		}
	}
	// Transparent TLS 1.2 fallback: real Nginx/Caddy servers accept TLS 1.2 probes and serve the
	// fallback site rather than revealing a proxy with Alert(70) protocol_version. Miu clients always
	// negotiate TLS 1.3, so any TLS 1.2 connection goes straight to Fallback with zero wait.
	if hasVer && ver != tls.VersionTLS13 {
		s.notAClient(ctx, conn, nil)
		return ErrAuth
	}

	var h [authHead]byte
	n, err := readAuthHead(conn, h[:])
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.HandshakeTimeout))

	ekm, hasEKM := exportChannelBinding(conn)
	if hasVer && !hasEKM {
		return errors.New("miu: TLS exporter unavailable")
	}
	user, clientFlags, padLen, ok := "", byte(0), 0, false
	if n == authHead {
		user, clientFlags, padLen, ok = verifyClientHelloAdaptive(s.users, ekm, hasEKM, time.Now(), h)
		if ok {
			var nonce [authNonceLen]byte
			copy(nonce[:], h[:authNonceLen])
			if s.replay.seenOrAdd(nonce) {
				ok = false
			}
		}
	}
	if !ok {
		s.notAClient(ctx, conn, h[:n])
		if n < authHead && err != nil {
			return fmt.Errorf("miu: auth failed: %w", err)
		}
		return ErrAuth
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(padLen)); err != nil {
			return fmt.Errorf("miu: auth failed: %w", err)
		}
	}

	rawMode := resolveRawMode(s.cfg.RawMode, s.cfg.DisableRaw)
	l := newLane(conn, true, rawMode)
	if s.cfg.IdleTimeout >= 30*time.Second {
		l.idle = l.rng.jitter(s.cfg.IdleTimeout, 0.85)
	} else {
		l.idle = s.cfg.IdleTimeout
	}
	l.peerRaw.Store(clientFlags&capGhostRaw != 0)
	if clientFlags&capALPNH2 != 0 {
		l.alpnH2 = true
	}

	// Queue compact 3-byte binary ServerCaps to piggyback invisibly on the very first real downlink
	// write (no standalone timer is armed, eliminating +1.000s unsolicited capability beacons).
	l.setPrefix(appendFrame(nil, frServerCaps, encodeServerCaps(l.capFlags(), int(l.idle/time.Second))))

	go func() {
		select {
		case <-ctx.Done():
			l.close()
		case <-l.done:
		}
	}()

	var cur *tcpStream
	defer func() {
		l.close()
		if cur != nil {
			cur.abort()
			cur.endUplink()
			<-cur.down
			cur.release()
		}
	}()
	settle := func() error {
		if cur == nil {
			return nil
		}
		st := cur
		cur = nil
		if !st.upEnded() {
			st.abort()
			st.endUplink()
			<-st.down
			st.release()
			return errors.New("miu: OPEN before the previous stream ended")
		}
		err := <-st.down
		st.release()
		return err
	}

	_ = conn.SetReadDeadline(time.Now().Add(l.idle))
	for {
		typ, payload, err := l.next()
		if err != nil {
			return nil
		}
		switch typ {
		case frData, frGhostData:
			if cur == nil || cur.upEnded() {
				return errors.New("miu: data outside of a stream")
			}
			isRaw := typ == frGhostData
			// Only enter spliceUp when the OS supports TCP-to-TCP kernel splice (Linux); on macOS/Windows
			// the coalesced 128 KiB rawCache + 64 KiB pooled chunks avoid barrier-channel goroutine ping-pong.
			if isRaw && segmentedCopy.Load() {
				handled, err := cur.spliceUp(l)
				if err != nil {
					return nil
				}
				if handled {
					continue
				}
			}
			for l.pending() {
				b := getBuf()
				n, err := l.readPayload(*b)
				if err != nil {
					putBuf(b)
					return nil
				}
				if !isRaw {
					// Sniff initial uplink DATA to verify a genuine TLS ClientHello before permitting
					// downlink Ghost RAW (blocks malicious plaintext targets from stripping encryption).
					cur.upScan.feedUplinkSniff((*b)[:n])
				}
				if !cur.push(chunk{buf: b, n: n, raw: isRaw}) {
					return nil
				}
			}
		case frEnd, frReset:
			if len(payload) != 0 {
				return errors.New("miu: bad END / RESET frame")
			}
			if cur == nil {
				continue
			}
			if typ == frReset {
				cur.abort()
			}
			cur.endUplink()
		case frOpen:
			if err := settle(); err != nil {
				return err
			}
			l.resetStreamTaint()
			_ = conn.SetReadDeadline(time.Time{})
			host, port, n, err := socksAddr.parse(payload)
			if err != nil || n != len(payload) {
				return errors.New("miu: bad destination in OPEN")
			}
			if strings.HasSuffix(host, uotMagicSuffix) {
				if err := s.serveUDP(ctx, l, user); err != nil {
					return err
				}
				_ = conn.SetReadDeadline(time.Now().Add(l.idle))
				continue
			}
			dest := joinHostPort(host, port)
			access := Access{User: user, Network: "tcp", Target: dest, Remote: conn.RemoteAddr()}
			if s.cfg.OnAccess != nil {
				s.cfg.OnAccess(access)
			}
			cur = s.openTCP(ctx, l, access)
		default:
			return fmt.Errorf("miu: unexpected frame type %d", typ)
		}
	}
}

type activityTimer struct {
	d       time.Duration
	f       func()
	last    atomic.Int64
	stopped atomic.Bool
	t       *time.Timer
}

func newActivityTimer(d time.Duration, f func()) *activityTimer {
	a := &activityTimer{d: d, f: f}
	a.update()
	a.t = time.AfterFunc(d, a.check)
	return a
}

func (a *activityTimer) update() { a.last.Store(time.Now().UnixNano()) }

func (a *activityTimer) check() {
	if a.stopped.Load() {
		return
	}
	if idle := time.Duration(time.Now().UnixNano() - a.last.Load()); idle < a.d {
		a.t.Reset(a.d - idle)
		return
	}
	a.f()
}

func (a *activityTimer) stop() {
	a.stopped.Store(true)
	a.t.Stop()
}

type chunk struct {
	buf     *[]byte
	n       int
	raw     bool
	barrier chan error
}

type tcpStream struct {
	s         *Server
	l         *lane
	ctx       context.Context
	cancel    context.CancelFunc
	timer     *activityTimer
	up        chan chunk
	down      chan error
	state     streamState
	upScan    recScan
	downMorph streamMorph
	access    Access
	traffic   trafficCounter

	mu       sync.Mutex
	target   net.Conn
	upDone   bool
	downDone bool
	released bool
	stopping bool
	busy     bool
	onIdle   func()
}

func (s *Server) openTCP(ctx context.Context, l *lane, access Access) *tcpStream {
	dest := access.Target
	rng := newMorphRng()
	st := &tcpStream{
		s:         s,
		l:         l,
		access:    access,
		up:        make(chan chunk, upQueue),
		down:      make(chan error, 1),
		downMorph: newStreamMorph(&rng),
	}
	st.upScan = recScan{st: &st.state, dead: !l.canSendRaw, checkCH: true}
	st.ctx, st.cancel = context.WithCancel(ctx)
	// On StreamTimeout, abort target AND close lane so a stalled target.Write never hangs spliceUp.
	st.timer = newActivityTimer(s.cfg.StreamTimeout, func() {
		st.abort()
		l.close()
	})
	go st.run(dest)
	return st
}

func (st *tcpStream) run(dest string) {
	target, err := st.s.cfg.Dial(st.ctx, "tcp", dest)
	if err == nil {
		st.mu.Lock()
		if st.stopping {
			target.Close()
			err = context.Canceled
		} else {
			st.target = target
		}
		st.mu.Unlock()
	} else {
		st.s.logf("miu: dial %s: %v", dest, err)
	}
	if err != nil {
		werr := st.l.writeFrame(frEnd, nil)
		if werr != nil {
			st.l.close()
		}
		st.mark(false, true)
		st.down <- werr
		for c := range st.up {
			if c.buf != nil {
				putBuf(c.buf)
			}
			if c.barrier != nil {
				c.barrier <- err
			}
		}
		return
	}
	upDone := make(chan struct{})
	go st.pumpUp(target, upDone)
	err = st.pumpDown(target)
	if err != nil {
		st.l.close()
	}
	// END may arrive before the last queued writes finish. Keep the activity
	// timeout armed and settle OnClose only once the upload count is final.
	<-upDone
	target.Close()
	st.mark(false, true)
	st.down <- err
}

func (st *tcpStream) pumpUp(target net.Conn, done chan struct{}) {
	defer close(done)
	var writeErr error
	for c := range st.up {
		if c.barrier != nil {
			c.barrier <- writeErr
			continue
		}
		if writeErr == nil {
			var n int
			n, writeErr = target.Write((*c.buf)[:c.n])
			st.traffic.addUp(n, c.raw)
			if n != c.n && writeErr == nil {
				writeErr = io.ErrShortWrite
			}
		}
		putBuf(c.buf)
	}
	if cw, ok := target.(interface{ CloseWrite() error }); ok && writeErr == nil {
		_ = cw.CloseWrite()
	}
}

func (st *tcpStream) push(c chunk) bool {
	st.timer.update()
	select {
	case st.up <- c:
		return true
	case <-st.l.done:
		if c.buf != nil {
			putBuf(c.buf)
		}
		return false
	}
}

func (st *tcpStream) spliceUp(l *lane) (handled bool, err error) {
	if l.rawSockLeft == 0 {
		// Small <= 320B inner record already buffered in l.rawBuf: let the buffered path forward it.
		return false, nil
	}
	sock, ok := l.sock.(*net.TCPConn)
	if !ok {
		return false, nil
	}
	st.mu.Lock()
	target, _ := st.target.(*net.TCPConn)
	st.mu.Unlock()
	if target == nil {
		return false, nil
	}
	// Flush the 5-byte inner record header (in l.rawBuf) and any bytes already over-read into l.rin.
	for l.rawBufOff < l.rawBufEnd || (l.rin != nil && l.rin.Len() > 0 && l.rawSockLeft > 0) {
		b := getBuf()
		n, e := l.readPayload(*b)
		if e != nil {
			putBuf(b)
			return true, e
		}
		if !st.push(chunk{buf: b, n: n, raw: true}) {
			return true, errLaneGone
		}
	}
	if l.rawSockLeft == 0 {
		return true, nil
	}
	bar := make(chan error, 1)
	if !st.push(chunk{barrier: bar}) {
		return true, errLaneGone
	}
	select {
	case err := <-bar:
		if err != nil {
			return true, err
		}
	case <-st.l.done:
		return true, errLaneGone
	}
	n := l.rawSockLeft
	w, e := io.CopyN(target, sock, n)
	l.rawSockLeft -= w
	st.traffic.addUp(int(w), true)
	if e != nil || w != n {
		l.close()
		return true, e
	}
	return true, nil
}

var errLaneGone = errors.New("miu: lane closed")

func (st *tcpStream) upEnded() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.upDone
}

func (st *tcpStream) endUplink() {
	st.mu.Lock()
	ended := st.upDone
	st.mu.Unlock()
	if ended {
		return
	}
	close(st.up)
	st.mark(true, false)
}

func (st *tcpStream) abort() {
	st.mu.Lock()
	st.stopping = true
	if st.busy {
		st.onIdle = st.halt
		st.mu.Unlock()
		return
	}
	st.mu.Unlock()
	st.halt()
}

func (st *tcpStream) halt() {
	st.cancel()
	st.mu.Lock()
	target := st.target
	st.mu.Unlock()
	if target != nil {
		target.Close()
	}
}

func (st *tcpStream) beginSegment() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.stopping {
		return false
	}
	st.busy = true
	return true
}

func (st *tcpStream) endSegment() {
	st.mu.Lock()
	st.busy = false
	f := st.onIdle
	st.onIdle = nil
	st.mu.Unlock()
	if f != nil {
		f()
	}
}

func (st *tcpStream) mark(up, down bool) {
	st.mu.Lock()
	st.upDone = st.upDone || up
	st.downDone = st.downDone || down
	done := st.upDone && st.downDone
	st.mu.Unlock()
	if done {
		st.release()
		_ = st.l.conn.SetReadDeadline(time.Now().Add(st.l.idle))
	}
}

func (st *tcpStream) release() {
	st.mu.Lock()
	released := st.released
	st.released = true
	st.mu.Unlock()
	if !released {
		st.cancel()
		st.timer.stop()
		if st.s.cfg.OnClose != nil {
			st.s.cfg.OnClose(st.access, st.traffic.snapshot())
		}
	}
}

func (st *tcpStream) pumpDown(target net.Conn) error {
	l := st.l
	scan := recScan{st: &st.state, dead: !l.canSendRaw, follow: true}
	buf, fb := getBuf(), getBuf()
	defer putBuf(buf)
	defer putBuf(fb)
	for {
		n, err := target.Read((*buf)[:maxBatch])
		if n > 0 {
			st.timer.update()
			sw := scan.feed((*buf)[:n])
			canGhost := sw && l.canSendRaw && l.peerRaw.Load() && err == nil
			// Detect already-queued FIN on short responses (non-blocking 0-wait MSG_PEEK) so DATA
			// and frEnd coalesce into a SINGLE outer TLS record instead of emitting a separate
			// trailing END small record right after every response.
			eofNow := err != nil
			if !eofNow && !canGhost && n < maxBatch {
				if alive, _ := connAlive(target); !alive {
					eofNow = true
				}
			}
			enterNow := canGhost && !eofNow && scan.atBoundary()
			if werr := l.writeStreamPacketEnd(&st.downMorph, appendData((*fb)[:0], (*buf)[:n]), enterNow, eofNow); werr != nil {
				return werr
			}
			st.traffic.addDown(n, false)
			if eofNow {
				return nil
			}
			if canGhost {
				return st.pumpRaw(target, &scan, fb)
			}
		}
		if err != nil {
			break
		}
	}
	return l.writeFrame(frEnd, nil)
}

func (st *tcpStream) pumpRaw(target net.Conn, scan *recScan, fb *[]byte) error {
	l := st.l
	src, ok := target.(*net.TCPConn)
	if _, tcp := l.sock.(*net.TCPConn); segmentedCopy.Load() && ok && tcp {
		return st.pumpSegments(src, scan, fb)
	}
	bp := rawPool.Get().(*[]byte)
	defer rawPool.Put(bp)
	big := *bp
	held := 0
	var heldSince time.Time
	armed := false
	sendData := func(p []byte) error {
		if len(p) == 0 {
			return nil
		}
		st.traffic.addDown(len(p), false)
		return l.writeUnshaped(appendData((*fb)[:0], p))
	}
	sendDataEnter := func(p []byte) error {
		st.traffic.addDown(len(p), false)
		return l.writeDataEnterGhost(p)
	}
	for {
		n, err := target.Read(big[held:])
		if n > 0 {
			st.timer.update()
			cont := held == 0 && !scan.atBoundary()
			fresh := held == 0
			first, last := scan.walk(big[held : held+n])
			fresh = fresh || first >= 0
			p := big[:held+n]
			held = 0
			var werr error
			switch {
			case scan.lost:
				werr = sendData(p)
			case cont && first < 0:
				werr = sendData(p)
			default:
				start, cut := 0, -1
				if cont {
					start, cut = first, last
					werr = sendDataEnter(p[:first])
				} else if last >= 0 {
					cut = len(p) - n + last
				}
				if werr == nil && cut > start {
					whole := p[start:cut]
					l.wmu.Lock()
					inGhost := l.outGhost
					l.wmu.Unlock()
					if inGhost || len(whole) >= rawMinDown {
						werr = l.writeRawRecords(whole, nil)
						if werr == nil {
							// On re-entry the first record travels as DATA with GhostEnter.
							lead := 0
							if !inGhost {
								lead = firstRecordLen(whole, nil)
								st.traffic.addDown(lead, false)
							}
							st.traffic.addDown(len(whole)-lead, true)
						}
					} else {
						werr = sendData(whole)
					}
				}
				if cut < start {
					cut = start
				}
				held = copy(big, p[cut:])
			}
			if werr != nil {
				return werr
			}
			if held > 0 && fresh {
				heldSince = time.Now()
			}
		}
		switch {
		case err == nil:
		case errors.Is(err, os.ErrDeadlineExceeded):
			_ = target.SetReadDeadline(time.Time{})
			armed = false
			if held > 0 && time.Since(heldSince) >= holdWait {
				l.event("holdflush")
				if werr := sendData(big[:held]); werr != nil {
					return werr
				}
				held = 0
			}
		default:
			if held > 0 {
				st.traffic.addDown(held, false)
				return l.writeDataAndEnd(big[:held])
			}
			return l.writeFrame(frEnd, nil)
		}
		switch {
		case held > 0 && !armed:
			_ = target.SetReadDeadline(heldSince.Add(holdWait))
			armed = true
		case held == 0 && armed:
			_ = target.SetReadDeadline(time.Time{})
			armed = false
		}
	}
}

func (st *tcpStream) pumpSegments(src *net.TCPConn, scan *recScan, fb *[]byte) error {
	l := st.l
	bp := rawPool.Get().(*[]byte)
	defer rawPool.Put(bp)
	data := *bp
	readData := func(n int, tryEnter bool) (ended bool, err error) {
		k, err := src.Read(data[:minInt(n, len(data))])
		if k > 0 {
			scan.walk(data[:k])
			st.traffic.addDown(k, false)
			if err != nil {
				return true, l.writeDataAndEnd(data[:k])
			}
			if tryEnter && !scan.lost && scan.atBoundary() {
				if werr := l.writeDataEnterGhost(data[:k]); werr != nil {
					return false, werr
				}
			} else {
				if werr := l.writeUnshaped(appendData((*fb)[:0], data[:k])); werr != nil {
					return false, werr
				}
			}
		}
		return false, err
	}
	look := func(n int) (m, last, more int, lost bool, err error) {
		pp := peekPool.Get().(*[]byte)
		defer peekPool.Put(pp)
		peek := *pp
		if m, err = peekAt(src, peek[:minInt(n, len(peek))]); err != nil {
			return
		}
		probe := scan.clone()
		_, last = probe.walk(peek[:m])
		return m, last, probe.remaining(), probe.lost, nil
	}
loop:
	for {
		if scan.lost {
			ended, err := readData(len(data), false)
			if ended {
				return err
			}
			if err != nil {
				break
			}
			continue
		}
		n, err := readable(src, 1, time.Time{})
		if err != nil {
			break
		}
		st.timer.update()
		if !scan.atBoundary() {
			ended, err := readData(minInt(n, scan.remaining()), true)
			if ended {
				return err
			}
			if err != nil {
				break
			}
			continue
		}
		m, last, more, lost, err := look(n)
		if err != nil {
			break
		}
		l.wmu.Lock()
		inGhost := l.outGhost
		l.wmu.Unlock()
		switch {
		case lost:
			scan.lost = true
			continue
		case last <= 0:
			need := m + more
			if _, err := readable(src, need, time.Now().Add(holdWait)); err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					break loop
				}
				l.event("holdflush")
				ended, rerr := readData(m, false)
				if ended {
					return rerr
				}
				if rerr != nil {
					break loop
				}
			}
			continue
		case !inGhost && last < rawMinDown:
			ended, rerr := readData(last, false)
			if ended {
				return rerr
			}
			if rerr != nil {
				break loop
			}
			continue
		}
		if !st.beginSegment() {
			break
		}
		err = l.spliceRaw(src, last)
		st.endSegment()
		if err != nil {
			return err
		}
		st.traffic.addDown(last, true)
	}
	return l.writeFrame(frEnd, nil)
}

// The auth prefix can span several TLS records. A complete short HTTP
// request or HTTP/2 preface is ready for fallback without waiting for EOF.
func readAuthHead(conn net.Conn, h []byte) (int, error) {
	n := 0
	for n < len(h) {
		k, err := conn.Read(h[n:])
		n += k
		if err != nil || n == len(h) {
			return n, err
		}
		line, _, complete := bytes.Cut(h[:n], []byte("\r\n"))
		if bytes.HasPrefix(h[:n], []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")) ||
			(complete && (bytes.HasSuffix(line, []byte(" HTTP/1.1")) || bytes.HasSuffix(line, []byte(" HTTP/1.0")))) {
			break
		}
	}
	return n, nil
}

func dialFallback(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: defaultDialTimeout}
	if strings.HasPrefix(addr, "unix:") {
		return d.DialContext(ctx, "unix", strings.TrimPrefix(addr, "unix:"))
	}
	return d.DialContext(ctx, "tcp", addr)
}

func copyWithIdle(dst, src net.Conn, idle time.Duration) {
	bp := getBuf()
	defer putBuf(bp)
	buf := *bp
	for {
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		n, err := src.Read(buf)
		if n > 0 {
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// notAClient transparently forwards unauthenticated probes (including TLS 1.2 probes) to Fallback
// (TCP or unix: socket). Preserves half-close response delivery while bounding idle lifetimes so
// slowloris probes cannot leak server file descriptors.
func (s *Server) notAClient(ctx context.Context, conn net.Conn, consumed []byte) {
	fbIdle := s.cfg.IdleTimeout
	if fbIdle <= 0 || fbIdle > fallbackMaxIdleTimeout {
		fbIdle = fallbackMaxIdleTimeout
	}
	if s.cfg.Fallback == "" {
		_ = conn.SetReadDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	back, err := dialFallback(ctx, s.cfg.Fallback)
	if err != nil {
		s.logf("miu: fallback %s: %v", s.cfg.Fallback, err)
		_ = conn.SetReadDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	defer back.Close()
	if len(consumed) > 0 {
		_ = back.SetWriteDeadline(time.Now().Add(fbIdle))
		if _, err := back.Write(consumed); err != nil {
			return
		}
	}

	downDone := make(chan struct{})
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		copyWithIdle(back, conn, fbIdle)
		if cw, ok := back.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = back.SetReadDeadline(time.Now().Add(fallbackDrainTimeout))
	}()
	go func() {
		defer close(downDone)
		copyWithIdle(conn, back, fbIdle)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	select {
	case <-downDone:
	case <-ctx.Done():
	}
	_ = conn.Close()
	_ = back.Close()
	<-upDone
	<-downDone
}
