package miu

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	holdWait       = 20 * time.Millisecond
	alertAbortSpan = 500 * time.Millisecond
)

var (
	errDownEnd = errors.New("miu: end of downlink")
	errSwapped = errors.New("miu: lane replaced")
)

type stream struct {
	c      *Client
	remote net.Addr
	open   []byte
	lane   atomic.Pointer[lane]
	state  streamState
	timer  *time.Timer
	udp    bool

	rmu       sync.Mutex
	downScan  recScan
	downEnded bool
	rerr      error
	downBytes atomic.Int64

	wmu            sync.Mutex
	opened         bool
	upMorph        streamMorph
	upScan         recScan
	raw            bool
	upEnded        bool
	werr           error
	upBytes        atomic.Int64
	lastWriteAlert bool // true when the most recent Write after Ghost RAW started looked like an inner TLS 1.3 alert (24..300B)
	lastAlertAt    time.Time
	lastAlertDown  int64
	frames         []byte

	hold      []byte
	holdSpare []byte
	holdTimer *time.Timer

	mu         sync.Mutex
	reusedAt   time.Time // immutable, zero for fresh and UDP streams
	replayable bool
	swapping   bool
	sawDown    bool
	upDone     bool
	downDone   bool
	released   bool
	rd, wd     time.Time
	laneUsed   bool

	seenDown atomic.Bool
	closed   atomic.Bool
}

func (c *Client) open(ctx context.Context, open []byte, remote net.Addr, udp bool) (*stream, error) {
	l, pooled, used, err := c.get(ctx)
	if err != nil {
		return nil, err
	}
	rng := newMorphRng()
	s := &stream{
		c:          c,
		remote:     remote,
		open:       open,
		udp:        udp,
		upMorph:    newStreamMorph(&rng),
		replayable: pooled,
		laneUsed:   used,
	}
	if pooled && !udp {
		s.reusedAt = time.Now()
	}
	s.lane.Store(l)
	s.upScan = recScan{st: &s.state, dead: udp || !l.canSendRaw, follow: true, checkCH: true}
	s.downScan = recScan{st: &s.state, dead: udp || !l.canSendRaw}
	s.timer = time.AfterFunc(firstPayloadWait, s.flushOpen)
	return s, nil
}

// ---- the write side ----

func (s *stream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if len(p) > 0 {
		l := s.lane.Load()
		if !s.udp && l != nil && l.rawTainted.Load() && looksLikeInnerTLS13Alert(p) {
			s.lastWriteAlert = true
			s.lastAlertAt = time.Now()
			s.lastAlertDown = s.downBytes.Load()
		} else {
			s.lastWriteAlert = false
		}
	}
	total := 0
	for {
		switch {
		case s.closed.Load():
			return total, net.ErrClosed
		case s.upEnded:
			return total, io.ErrClosedPipe
		case s.werr != nil:
			return total, s.werr
		case len(p) == 0:
			return total, nil
		}
		k := minInt(len(p), maxBatch)
		if s.raw {
			k = minInt(len(p), maxSeg/2)
		}
		if err := s.send(p[:k]); err != nil {
			s.werr = err
			return total, err
		}
		total += k
		p = p[k:]
	}
}

func (s *stream) send(b []byte) error {
	l := s.lane.Load()
	upTotal := s.upBytes.Add(int64(len(b)))
	if s.raw {
		err := s.sendRaw(l, b)
		if err != nil {
			l.close()
		}
		return err
	}
	ready := s.upScan.feed(b)
	canEnter := ready && l.canSendRaw && l.peerRaw.Load() && upTotal >= rawMinUp
	enterNow := canEnter && s.upScan.atBoundary()
	if err := s.sendPacket(l, b, enterNow); err != nil {
		l.close()
		return err
	}
	if canEnter {
		s.raw = true
	}
	return nil
}

func (s *stream) sendRaw(l *lane, b []byte) error {
	sc := &s.upScan
	if sc.lost {
		return s.sendRawData(l, b)
	}
	cont := len(s.hold) == 0 && !sc.atBoundary()
	first, last := sc.walk(b)
	if sc.lost {
		h := s.takeHold()
		if err := s.sendRawData(l, h); err != nil {
			return err
		}
		return s.sendRawData(l, b)
	}
	if cont {
		if first < 0 {
			return s.sendRawData(l, b)
		}
		// Finished the record begun in DATA: transition back into Ghost RAW right on this boundary.
		if err := l.writeDataEnterGhost(b[:first]); err != nil {
			return err
		}
		b, last = b[first:], last-first
	}
	if last > 0 {
		whole := b[:last]
		b = b[last:]
		h := s.takeHold()
		if err := l.writeRawRecords(h, whole); err != nil {
			return err
		}
	}
	if len(b) > 0 {
		if len(s.hold) == 0 {
			if s.holdTimer == nil {
				s.holdTimer = time.AfterFunc(holdWait, s.flushHold)
			} else {
				s.holdTimer.Reset(holdWait)
			}
		}
		s.hold = append(s.hold, b...)
	}
	return nil
}

func (s *stream) sendRawData(l *lane, b []byte) error {
	if len(b) == 0 {
		return nil
	}
	s.frames = appendData(s.frames[:0], b)
	return l.writeUnshaped(s.frames)
}

func (s *stream) takeHold() []byte {
	h := s.hold
	s.hold, s.holdSpare = s.holdSpare[:0], h
	if s.holdTimer != nil {
		s.holdTimer.Stop()
	}
	return h
}

func (s *stream) flushHold() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if len(s.hold) == 0 || s.upEnded || s.werr != nil || s.closed.Load() {
		return
	}
	l := s.lane.Load()
	l.event("holdflush")
	if err := s.sendRawData(l, s.takeHold()); err != nil {
		l.close()
		s.werr = err
	}
}

func (s *stream) sendPacket(l *lane, b []byte, enterGhost bool) error {
	s.frames = s.frames[:0]
	if !s.opened {
		s.frames = append(s.frames, s.open...)
	}
	s.frames = appendData(s.frames, b)
	if err := l.writeStreamPacket(&s.upMorph, s.frames, enterGhost); err != nil {
		return err
	}
	s.opened = true
	return nil
}

func (s *stream) flushOpen() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.opened || s.upEnded || s.werr != nil || s.closed.Load() {
		return
	}
	l := s.lane.Load()
	if err := s.sendPacket(l, nil, false); err != nil && !s.replay(l) {
		l.close()
		s.werr = err
	}
}

func (s *stream) CloseWrite() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	switch {
	case s.closed.Load():
		return net.ErrClosed
	case s.upEnded:
		return nil
	case s.werr != nil:
		return s.werr
	}
	s.timer.Stop()
	s.upEnded = true
	s.mu.Lock()
	s.wd = time.Time{}
	l := s.lane.Load()
	_ = l.conn.SetWriteDeadline(time.Time{})
	s.mu.Unlock()

	// Coalesce any held tail bytes with frEnd into a single outer TLS record when closing write.
	if len(s.hold) > 0 {
		if err := l.writeDataAndEnd(s.takeHold()); err != nil {
			l.close()
			s.werr = err
			return err
		}
		s.finish(true, false)
		return nil
	}
	if err := s.sendEnd(l, frEnd); err != nil && !s.replay(l) {
		l.close()
		s.werr = err
		return err
	}
	s.finish(true, false)
	return nil
}

func (s *stream) sendEnd(l *lane, typ byte) error {
	if !s.opened {
		var b []byte
		b = append(b, s.open...)
		if err := l.writeUnshaped(appendFrame(b, typ, nil)); err != nil {
			return err
		}
		s.opened = true
		return nil
	}
	return l.writeFrame(typ, nil)
}

func (s *stream) replay(old *lane) bool {
	s.mu.Lock()
	if s.lane.Load() != old {
		s.mu.Unlock()
		return true
	}
	// A failed or unanswered write can still have reached the target. Only
	// reconnect a pooled lane before the first application write attempt.
	if !s.replayable || s.upBytes.Load() != 0 || s.sawDown || s.closed.Load() {
		s.mu.Unlock()
		return false
	}
	s.replayable, s.swapping = false, true
	s.mu.Unlock()

	old.close()
	s.c.CloseIdle()
	ctx, cancel := context.WithTimeout(context.Background(), defaultDialTimeout)
	nl, err := s.c.dial(ctx)
	cancel()
	if err == nil {
		rng := newMorphRng()
		s.upMorph = newStreamMorph(&rng)
		err = nl.writeStreamPacketEnd(&s.upMorph, s.open, false, s.upEnded)
		if err != nil {
			nl.close()
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.swapping = false
	if err != nil {
		return false
	}
	if s.closed.Load() {
		_ = nl.conn.SetDeadline(time.Now().Add(abortDrain))
	} else if !s.rd.IsZero() && s.rd == s.wd {
		_ = nl.conn.SetDeadline(s.rd)
	} else {
		if !s.rd.IsZero() {
			_ = nl.conn.SetReadDeadline(s.rd)
		}
		if !s.wd.IsZero() {
			_ = nl.conn.SetWriteDeadline(s.wd)
		}
	}
	s.lane.Store(nl)
	s.opened = true
	nl.event("replay")
	return true
}

// ---- the read side ----

func (s *stream) Read(p []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	for {
		l := s.lane.Load()
		switch {
		case s.closed.Load():
			return 0, net.ErrClosed
		case s.downEnded:
			return 0, io.EOF
		case s.rerr != nil:
			return 0, s.rerr
		}
		n, err := s.readOn(l, p)
		if n > 0 {
			s.downBytes.Add(int64(n))
			return n, nil
		}
		switch {
		case err == errDownEnd:
			s.downEnded = true
			s.finish(false, true)
			return 0, io.EOF
		case errors.Is(err, os.ErrDeadlineExceeded) && !l.closed.Load():
			s.discardUnansweredPeers(l)
			if s.closed.Load() {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		l.close()
		if !s.seenDown.Load() {
			s.wmu.Lock()
			ok := s.replay(l)
			s.wmu.Unlock()
			if ok {
				continue
			}
		}
		if err == errSwapped || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		s.rerr = err
		return 0, err
	}
}

// A deadline does not prove the current request failed. It may already have
// reached the target. Only change what a *future* dial can take from the pool.
func (s *stream) discardUnansweredPeers(l *lane) {
	if s.reusedAt.IsZero() || time.Since(s.reusedAt) < time.Second || s.seenDown.Load() || s.upBytes.Load() == 0 {
		return
	}
	s.mu.Lock()
	same := s.replayable && !s.swapping && s.lane.Load() == l && !s.sawDown
	s.mu.Unlock()
	if same {
		s.c.discardIdleBefore(l.network, s.reusedAt)
	}
}

func (s *stream) readOn(l *lane, p []byte) (int, error) {
	for {
		if l.pending() {
			data := l.dataLeft > 0
			n, err := l.readPayload(p)
			if n > 0 && data {
				s.downScan.feed(p[:n])
			}
			if n > 0 || err != nil {
				return n, err
			}
			continue
		}
		typ, payload, err := l.next()
		if err != nil {
			return 0, err
		}
		switch typ {
		case frData, frGhostData:
			if !s.noteDown(l) {
				return 0, errSwapped
			}
		case frEnd:
			if len(payload) != 0 {
				return 0, errors.New("miu: bad END frame")
			}
			if !s.noteDown(l) {
				return 0, errSwapped
			}
			return 0, errDownEnd
		default:
			if err := l.control(typ, payload); err != nil {
				return 0, err
			}
		}
	}
}

func (s *stream) noteDown(l *lane) bool {
	if s.seenDown.Load() {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.swapping || s.lane.Load() != l {
		return false
	}
	s.sawDown = true
	s.seenDown.Store(true)
	return true
}

// ---- the end of a stream ----

func (s *stream) finish(up, down bool) {
	s.mu.Lock()
	s.upDone = s.upDone || up
	s.downDone = s.downDone || down
	if s.released || !s.upDone || !s.downDone {
		s.mu.Unlock()
		return
	}
	s.released = true
	l := s.lane.Load()
	s.mu.Unlock()

	totalBytes := s.downBytes.Load() + s.upBytes.Load()
	if l.closed.Load() || totalBytes >= retireBulkBytes || l.conn.SetDeadline(time.Time{}) != nil {
		l.close()
		return
	}
	s.c.put(l, true)
}

func (s *stream) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	s.timer.Stop()
	s.mu.Lock()
	if s.released {
		s.mu.Unlock()
		return nil
	}
	l := s.lane.Load()
	_ = l.conn.SetReadDeadline(time.Now())
	_ = l.conn.SetWriteDeadline(time.Now().Add(abortDrain))
	s.mu.Unlock()
	go s.abort()
	return nil
}

func (s *stream) abort() {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	s.wmu.Lock()
	s.mu.Lock()
	if s.released {
		s.mu.Unlock()
		s.wmu.Unlock()
		return
	}
	s.released = true
	s.mu.Unlock()

	l := s.lane.Load()
	if len(s.hold) > 0 {
		_ = s.takeHold()
		if l.outGhost {
			s.wmu.Unlock()
			l.close()
			return
		}
	}

	// Anti-oracle defense: if this stream entered Ghost RAW and either the inner TLS stack emitted a
	// recent small TLS 1.3 alert record (24..300B, covering both unpadded 24B alerts and RFC 8446
	// record-padded alerts triggered by active bit-flips), or a read error occurred, or StrictRawAbort
	// is enabled, tear down the outer TCP connection immediately WITHOUT sending frReset or draining
	// — matching single-layer TLS 1.3 packet-for-packet on the wire.
	alertRecent := s.lastWriteAlert && time.Since(s.lastAlertAt) <= alertAbortSpan && s.downBytes.Load() == s.lastAlertDown
	if l.rawTainted.Load() && !s.downEnded && (alertRecent || s.rerr != nil || (s.c != nil && s.c.cfg.StrictRawAbort)) {
		s.wmu.Unlock()
		l.close()
		return
	}

	deadline := time.Now().Add(abortDrain)
	clean := s.rerr == nil && s.werr == nil && !l.closed.Load()
	opened, reset := s.opened, false
	if clean && opened && !(s.upEnded && s.downEnded) {
		_ = l.conn.SetWriteDeadline(deadline)
		typ := byte(frEnd)
		if !s.downEnded {
			typ, reset = frReset, true
		}
		clean = s.sendEnd(l, typ) == nil
	}
	totalBytes := s.upBytes.Load() + s.downBytes.Load()
	s.wmu.Unlock()
	if clean && opened && !s.downEnded {
		_ = l.conn.SetReadDeadline(deadline)
		clean = l.discardToEnd() == nil
	}
	if !clean || totalBytes >= retireBulkBytes || l.conn.SetDeadline(time.Time{}) != nil {
		l.close()
		return
	}
	if reset {
		l.event("reset")
	}
	s.c.put(l, opened || s.laneUsed)
}

func (s *stream) LocalAddr() net.Addr  { return s.lane.Load().conn.LocalAddr() }
func (s *stream) RemoteAddr() net.Addr { return s.remote }

func (s *stream) SetDeadline(t time.Time) error      { return s.setDeadline(&t, &t) }
func (s *stream) SetReadDeadline(t time.Time) error  { return s.setDeadline(&t, nil) }
func (s *stream) SetWriteDeadline(t time.Time) error { return s.setDeadline(nil, &t) }

func (s *stream) setDeadline(rd, wd *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	if rd != nil {
		s.rd = *rd
	}
	if wd != nil {
		s.wd = *wd
	}
	if s.released {
		return nil
	}
	conn := s.lane.Load().conn
	// SetDeadline passes the same pointer for both directions. Keep the
	// update atomic on the underlying socket and let it share one timer.
	if rd != nil && rd == wd {
		_ = conn.SetDeadline(*rd)
		return nil
	}
	if rd != nil {
		_ = conn.SetReadDeadline(*rd)
	}
	if wd != nil {
		_ = conn.SetWriteDeadline(*wd)
	}
	return nil
}
