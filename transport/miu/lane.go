package miu

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// lane is one authenticated connection: a TCP connection, the outer TLS 1.3 / REALITY layer on top
// of it, and one channel-bound v3 authentication. It carries a single stream at a time and returns to
// the pool when that stream ends cleanly (within the lane's lifecycle limits).
//
// In Ghost RAW mode, inner TLS 1.3 0x17 records travel directly on sock with zero outer RAW announcement
// records in between; small outer records (END, RESET, GhostExit) are distinguished on the receiving end
// via stateless Trial-AEAD verification.
type lane struct {
	conn   net.Conn
	sock   net.Conn
	in     *bytes.Reader
	rin    *bytes.Buffer
	ti     *tlsInspector
	alpnH2 bool

	canSendRaw   bool // this side may transmit Ghost RAW inner 0x17 records
	canAcceptRaw bool // this side accepts incoming frGhostEnter + Ghost RAW records
	peerRaw      atomic.Bool
	server       bool
	client       *Client
	network      uint64 // network on which the client dial started

	wmu      sync.Mutex
	prefix   []byte // deferred auth header (client) or ServerCaps (server), flushed strictly on first real write (zero timer beacons)
	outGhost bool   // sender is currently in Ghost RAW on the wire (guarded by wmu)
	rng      morphRng
	wbuf     []byte   // reusable scratch buffer for frame/morph assembly (guarded by wmu)
	sbuf     []byte   // reusable scratch buffer dedicated to padSmall (guarded by wmu)
	pbuf     []byte   // reusable scratch buffer for prefix prepend in write() (guarded by wmu)
	fbuf     [32]byte // stack-like scratch for small control frames (guarded by wmu)

	// Per-stream taint & lifecycle tracking.
	rawTainted  atomic.Bool
	streamCount atomic.Int32
	maxStreams  int32
	born        time.Time
	maxLife     time.Duration

	// idle is how long the server keeps this lane without a stream (server only; jittered per lane).
	idle time.Duration

	// Client only.
	unauthed   atomic.Bool
	preauthTTL time.Duration
	idleScale  float64

	closed   atomic.Bool
	done     chan struct{}
	peerIdle atomic.Int64

	// Read cursor (owned by single reader goroutine; survives read deadline timeouts).
	inGhost     bool
	head        [frameHead]byte
	headN       int
	body        []byte
	bodyN       int
	ctrlBuf     [512]byte // zero-alloc scratch for frPad and small control frames (frOpen, frServerCaps)
	dataLeft    int
	ghostHdr    [5]byte
	ghostHdrN   int
	ghostBody   [maxGhostOuterRecord]byte
	ghostBodyN  int
	rawBuf      [5 + maxGhostOuterRecord]byte
	rawBufOff   int
	rawBufEnd   int
	rawSockLeft int64
	// Pooled 128 KiB read-ahead cache used during Ghost RAW when not kernel-splicing on Linux:
	// eliminates bytes.Buffer growSlice allocations and double-copies into crypto/tls's rawInput.
	rawCachePtr *[]byte
	rawCacheOff int
	rawCacheEnd int
}

func newLane(conn net.Conn, server bool, rawMode RawMode) *lane {
	rng := newMorphRng()
	l := &lane{
		conn:       conn,
		sock:       conn,
		server:     server,
		rng:        rng,
		born:       time.Now(),
		maxStreams: int32(64 + rng.intn(65)),                       // 64..128 streams per lane
		maxLife:    time.Duration(120+rng.intn(121)) * time.Second, // 120..240s max lifetime
		done:       make(chan struct{}),
	}
	if ti, ok := inspectTLS(conn); ok {
		l.sock = ti.sock
		l.alpnH2 = ti.alpnH2
		switch rawMode {
		case RawBoth:
			l.canSendRaw = true
			l.canAcceptRaw = true
		case RawDownOnly:
			if server {
				l.canSendRaw = true
				l.canAcceptRaw = false
			} else {
				l.canSendRaw = false
				l.canAcceptRaw = true
			}
		case RawOff:
		}
		if l.canSendRaw || l.canAcceptRaw {
			l.ti = ti
			l.in = ti.input
			l.rin = ti.rawInput
		}
	}
	return l
}

func (l *lane) resetStreamTaint() {
	l.rawTainted.Store(false)
}

func (l *lane) retired() bool {
	if l.closed.Load() {
		return true
	}
	if l.streamCount.Load() >= l.maxStreams {
		return true
	}
	return time.Since(l.born) >= l.maxLife
}

func (l *lane) close() {
	if l.closed.CompareAndSwap(false, true) {
		close(l.done)
		l.conn.Close()
	}
}

func (l *lane) event(name string) {
	if testObserver.Load() == nil {
		return
	}
	if l.server {
		observe("server:" + name)
	} else {
		observe("client:" + name)
	}
}

// ---- reading ----

func (l *lane) useRawCache() bool {
	return l.rin != nil && (!l.server || !segmentedCopy.Load())
}

func (l *lane) releaseRawCache() {
	if l.rawCachePtr != nil {
		rawPool.Put(l.rawCachePtr)
		l.rawCachePtr = nil
		l.rawCacheOff = 0
		l.rawCacheEnd = 0
	}
}

func (l *lane) fill(p []byte, got *int) error {
	for *got < len(p) {
		n, err := l.conn.Read(p[*got:])
		*got += n
		if err != nil && *got < len(p) {
			return err
		}
	}
	return nil
}

func (l *lane) fillRaw(p []byte, got *int) error {
	for *got < len(p) {
		var n int
		var err error
		if l.rin != nil && l.rin.Len() > 0 {
			n, _ = l.rin.Read(p[*got:])
		} else if l.rawCacheOff < l.rawCacheEnd {
			buf := *l.rawCachePtr
			n = copy(p[*got:], buf[l.rawCacheOff:l.rawCacheEnd])
			l.rawCacheOff += n
		} else if l.useRawCache() {
			if l.rawCachePtr == nil {
				l.rawCachePtr = rawPool.Get().(*[]byte)
			}
			buf := *l.rawCachePtr
			rn, rerr := l.sock.Read(buf)
			if rn > 0 {
				n = copy(p[*got:], buf[:rn])
				l.rawCacheOff = n
				l.rawCacheEnd = rn
			}
			err = rerr
		} else {
			n, err = l.sock.Read(p[*got:])
		}
		*got += n
		if err != nil && *got < len(p) {
			return err
		}
	}
	return nil
}

// exitGhostReadRestore pushes an outer TLS record detected by trialDecrypt (plus any remaining bytes
// sitting in rawCache) back into crypto/tls's rawInput so outer TLS decryption resumes seamlessly.
func (l *lane) exitGhostReadRestore(hdr, body []byte) {
	var rest []byte
	if l.rin.Len() > 0 {
		rest = append([]byte(nil), l.rin.Bytes()...)
		l.rin.Reset()
	}
	_, _ = l.rin.Write(hdr)
	_, _ = l.rin.Write(body)
	if len(rest) > 0 {
		_, _ = l.rin.Write(rest)
	}
	if l.rawCacheOff < l.rawCacheEnd {
		buf := *l.rawCachePtr
		_, _ = l.rin.Write(buf[l.rawCacheOff:l.rawCacheEnd])
	}
	l.releaseRawCache()
}

// coalesceLargeGhostRecords scans ahead inside already-buffered rawCache bytes (zero blocking, zero
// syscalls) and extends rawSockLeft across consecutive large (> maxGhostOuterRecord) valid inner TLS
// 1.3 0x17 records so readPayload delivers multi-record batches in one pass.
func (l *lane) coalesceLargeGhostRecords() {
	if l.rawCachePtr == nil || l.rin.Len() > 0 {
		return
	}
	buf := *l.rawCachePtr
	pos := l.rawCacheOff + int(l.rawSockLeft)
	for pos+5 <= l.rawCacheEnd {
		if buf[pos] != 0x17 || buf[pos+1] != 0x03 || buf[pos+2] != 0x03 {
			break
		}
		nextLen := int(buf[pos+3])<<8 | int(buf[pos+4])
		if nextLen <= maxGhostOuterRecord || nextLen > maxInnerRecord {
			break // small (<= 320B) records MUST go through trialDecrypt; malformed headers fail in next()
		}
		if l.rawSockLeft+int64(5+nextLen) > maxSeg {
			break
		}
		l.rawSockLeft += int64(5 + nextLen)
		pos += 5 + nextLen
	}
}

// next reads up to the next frame (or Ghost RAW inner record) the caller has to act on.
//
//   - frData / frGhostData: payload is pending; read with readPayload until pending() is false.
//   - anything else: payload is the complete frame body (slices valid until the next call to next()).
//
// PAD, GhostEnter and GhostExit transitions are handled transparently. Survives read timeouts.
func (l *lane) next() (typ byte, payload []byte, err error) {
	for {
		if l.inGhost {
			if err = l.fillRaw(l.ghostHdr[:], &l.ghostHdrN); err != nil {
				return 0, nil, err
			}
			recTyp := l.ghostHdr[0]
			ver := uint16(l.ghostHdr[1])<<8 | uint16(l.ghostHdr[2])
			recLen := int(l.ghostHdr[3])<<8 | int(l.ghostHdr[4])
			// RFC 8446 §5.2/§5.4: TLS 1.3 ciphertext record length is strictly in [17, 16640].
			if recTyp != 0x17 || ver != 0x0303 || recLen < recordOverhead || recLen > maxInnerRecord {
				return 0, nil, errors.New("miu: invalid TLS record header in ghost raw")
			}
			if recLen > maxGhostOuterRecord {
				copy(l.rawBuf[:5], l.ghostHdr[:])
				l.rawBufOff, l.rawBufEnd = 0, 5
				l.rawSockLeft = int64(recLen)
				l.ghostHdrN = 0
				l.coalesceLargeGhostRecords()
				l.event("rawin")
				return frGhostData, nil, nil
			}
			if err = l.fillRaw(l.ghostBody[:recLen], &l.ghostBodyN); err != nil {
				return 0, nil, err
			}
			hdr := l.ghostHdr
			l.ghostHdrN, l.ghostBodyN = 0, 0
			if _, isOuter := l.ti.trialDecrypt(hdr, l.ghostBody[:recLen]); isOuter {
				l.exitGhostReadRestore(hdr[:], l.ghostBody[:recLen])
				l.inGhost = false
				continue
			}
			copy(l.rawBuf[:5], hdr[:])
			copy(l.rawBuf[5:5+recLen], l.ghostBody[:recLen])
			l.rawBufOff, l.rawBufEnd = 0, 5+recLen
			l.rawSockLeft = 0
			l.event("rawin")
			return frGhostData, nil, nil
		}

		if err = l.fill(l.head[:], &l.headN); err != nil {
			return 0, nil, err
		}
		typ, n := l.head[0], int(l.head[1])<<8|int(l.head[2])
		switch typ {
		case frData:
			l.headN = 0
			if n == 0 {
				continue
			}
			l.dataLeft = n
			return frData, nil, nil
		case frGhostEnter:
			if err := l.readGhostEnter(n); err != nil {
				return 0, nil, err
			}
			l.headN = 0
			l.inGhost = true
			l.rawTainted.Store(true)
			continue
		case frGhostExit:
			if n != 0 {
				return 0, nil, errors.New("miu: bad GhostExit frame")
			}
			l.headN = 0
			l.inGhost = false
			continue
		}
		if n == 0 {
			l.headN = 0
			if typ != frPad {
				return typ, nil, nil
			}
			continue
		}
		if l.body == nil {
			if n <= len(l.ctrlBuf) {
				l.body = l.ctrlBuf[:n]
			} else {
				l.body = make([]byte, n)
			}
			l.bodyN = 0
		}
		if err = l.fill(l.body, &l.bodyN); err != nil {
			return 0, nil, err
		}
		payload, l.body, l.headN = l.body, nil, 0
		if typ != frPad {
			return typ, payload, nil
		}
	}
}

// Dynamic TLS record sizing can split GhostEnter just before its last byte.
// Read that byte through TLS and switch only after consuming the entire record.
func (l *lane) readGhostEnter(n int) error {
	if n != 1 || !l.canAcceptRaw {
		return errors.New("miu: unexpected GhostEnter frame")
	}
	var got int
	if err := l.fill(l.ctrlBuf[:1], &got); err != nil {
		return err
	}
	if l.in.Len() != 0 {
		return errors.New("miu: GhostEnter is not the last frame of its record")
	}
	return nil
}

func (l *lane) rawPendingBytes() int64 {
	return int64(l.rawBufEnd-l.rawBufOff) + l.rawSockLeft
}

func (l *lane) pending() bool {
	return l.dataLeft > 0 || l.rawBufOff < l.rawBufEnd || l.rawSockLeft > 0
}

func (l *lane) readPayload(p []byte) (n int, err error) {
	if l.dataLeft > 0 {
		if len(p) > l.dataLeft {
			p = p[:l.dataLeft]
		}
		n, err = l.conn.Read(p)
		l.dataLeft -= n
		if n > 0 {
			err = nil
		}
		return n, err
	}
	if l.rawBufOff < l.rawBufEnd {
		k := copy(p, l.rawBuf[l.rawBufOff:l.rawBufEnd])
		l.rawBufOff += k
		if l.rawBufOff == l.rawBufEnd {
			l.rawBufOff, l.rawBufEnd = 0, 0
		}
		n += k
		p = p[k:]
	}
	if len(p) > 0 && l.rawSockLeft > 0 {
		if int64(len(p)) > l.rawSockLeft {
			p = p[:l.rawSockLeft]
		}
		if l.rin != nil && l.rin.Len() > 0 {
			k, _ := l.rin.Read(p)
			l.rawSockLeft -= int64(k)
			n += k
			p = p[k:]
		}
		if len(p) > 0 && l.rawCacheOff < l.rawCacheEnd {
			buf := *l.rawCachePtr
			k := copy(p, buf[l.rawCacheOff:l.rawCacheEnd])
			l.rawCacheOff += k
			l.rawSockLeft -= int64(k)
			n += k
			p = p[k:]
		}
		if len(p) > 0 && n == 0 {
			if l.useRawCache() && len(p) < rawReadSize {
				if l.rawCachePtr == nil {
					l.rawCachePtr = rawPool.Get().(*[]byte)
				}
				buf := *l.rawCachePtr
				rn, rerr := l.sock.Read(buf)
				if rn > 0 {
					k := copy(p, buf[:rn])
					l.rawCacheOff = k
					l.rawCacheEnd = rn
					l.rawSockLeft -= int64(k)
					n += k
				}
				err = rerr
			} else {
				var k int
				k, err = l.sock.Read(p)
				l.rawSockLeft -= int64(k)
				n += k
			}
		}
	}
	if n > 0 {
		err = nil
	}
	return n, err
}

func (l *lane) control(typ byte, payload []byte) error {
	switch typ {
	case frServerCaps:
		flags, idle, ok := decodeServerCaps(payload)
		if !ok {
			return errors.New("miu: malformed ServerCaps")
		}
		l.peerRaw.Store(flags&capGhostRaw != 0)
		if idle > 0 {
			l.peerIdle.Store(idle)
		}
		return nil
	default:
		return fmt.Errorf("miu: unexpected frame type %d", typ)
	}
}

func (l *lane) discardToEnd() error {
	buf := getBuf()
	defer putBuf(buf)
	for {
		for l.pending() {
			if _, err := l.readPayload(*buf); err != nil {
				return err
			}
		}
		typ, payload, err := l.next()
		if err != nil {
			return err
		}
		switch typ {
		case frData, frGhostData:
		case frEnd:
			return nil
		default:
			if err := l.control(typ, payload); err != nil {
				return err
			}
		}
	}
}

// ---- writing ----

// write writes p to the outer TLS connection, preceded by any deferred prefix. Caller holds wmu.
func (l *lane) write(p []byte) error {
	if len(l.prefix) > 0 {
		need := len(l.prefix) + len(p)
		if cap(l.pbuf) < need {
			l.pbuf = make([]byte, 0, need)
		}
		out := append(l.pbuf[:0], l.prefix...)
		out = append(out, p...)
		l.pbuf = out
		l.prefix = nil
		if !l.server {
			l.unauthed.Store(false)
		}
		_, err := l.conn.Write(out)
		return err
	}
	_, err := l.conn.Write(p)
	return err
}

// setPrefix queues bytes to piggyback invisibly onto the very next real write on this lane
// (no timer is armed, eliminating fixed-interval standalone capability beacons).
func (l *lane) setPrefix(b []byte) {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	l.prefix = append(l.prefix, b...)
}

func (l *lane) flushPrefix() error {
	if len(l.prefix) == 0 || l.closed.Load() {
		return nil
	}
	return l.write(l.padSmall(nil))
}

// exitGhostLocked emits a small outer GhostExit record when the wire is currently in Ghost RAW.
func (l *lane) exitGhostLocked() error {
	if !l.outGhost {
		return nil
	}
	l.outGhost = false
	l.fbuf[0], l.fbuf[1], l.fbuf[2] = frGhostExit, 0, 0
	return l.write(l.padSmall(l.fbuf[:3]))
}

// writeFrame writes a control frame (such as END or RESET), padded to the ALPN-matched small-record
// distribution. END and RESET stay <= maxGhostOuterRecord on the wire, so they exit Ghost RAW directly
// without needing a separate GhostExit record in front of them.
func (l *lane) writeFrame(typ byte, payload []byte) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.outGhost {
		if typ == frEnd || typ == frReset {
			l.outGhost = false
		} else if len(l.prefix)+frameHead+len(payload)+recordOverhead > maxGhostOuterRecord {
			if err := l.exitGhostLocked(); err != nil {
				return err
			}
		}
	}
	var frame []byte
	if frameHead+len(payload) <= len(l.fbuf) {
		frame = appendFrame(l.fbuf[:0], typ, payload)
	} else {
		frame = appendFrame(make([]byte, 0, frameHead+len(payload)), typ, payload)
	}
	return l.write(l.padSmall(frame))
}

// writeUnshaped writes pre-encoded frames (exiting Ghost RAW first if needed) in maxPlain-aligned
// records so Go's TLS layer never produces 16401/15639 alternating fragments.
func (l *lane) writeUnshaped(p []byte) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if err := l.exitGhostLocked(); err != nil {
		return err
	}
	return l.writeAlignedLocked(p, true)
}

// writeDataAndEnd encodes payload as DATA frames and appends frEnd in the same final outer TLS record,
// eliminating the standalone trailing END small record whenever EOF is already known.
func (l *lane) writeDataAndEnd(payload []byte) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if err := l.exitGhostLocked(); err != nil {
		return err
	}
	need := len(payload) + (len(payload)/maxData+2)*frameHead + frameHead
	if cap(l.wbuf) < need {
		l.wbuf = make([]byte, 0, need)
	}
	frames := l.wbuf[:0]
	if len(payload) > 0 {
		frames = appendData(frames, payload)
	}
	frames = appendFrame(frames, frEnd, nil)
	l.wbuf = frames
	return l.writeAlignedLocked(frames, true)
}

// writeAlignedLocked writes p in <= maxPlain TLS records. atFrameStart must be true ONLY when p[0] is
// on a frame boundary (never after slicing mid-frame, where prepending a PAD frame would corrupt a
// payload). When p exceeds one record and the tail would be < smallLimit, the penultimate cut leaves
// at least smallLimit bytes for the final record so no tiny record is emitted without touching frames.
func (l *lane) writeAlignedLocked(p []byte, atFrameStart bool) error {
	if len(p) == 0 {
		return nil
	}
	// Fast path: exact multiple of maxPlain (e.g. 2 full 16384B DATA frames = 32768B) with no prefix
	// splits cleanly into full 16401B TLS records in a single crypto/tls Write call.
	if len(l.prefix) == 0 && len(p) >= maxPlain && len(p)%maxPlain == 0 {
		return l.write(p)
	}
	first := atFrameStart
	for len(p) > 0 {
		room := maxPlain - len(l.prefix)
		if room <= smallLimit {
			if err := l.flushPrefix(); err != nil {
				return err
			}
			room = maxPlain
		}
		if len(p) <= room {
			if first {
				return l.write(l.padSmall(p))
			}
			return l.write(p)
		}
		cut := room
		if rem := len(p) - cut; rem < smallLimit && cut > 2*smallLimit {
			cut -= smallLimit - rem
		}
		if err := l.write(p[:cut]); err != nil {
			return err
		}
		p = p[cut:]
		first = false
	}
	return nil
}

// writeStreamPacket sends encoded frames for a stream, applying per-stream non-uniform handshake
// morphing while inside m's handshake window, and optionally appending GhostEnter at the very end
// (only when the caller is on an inner TLS 1.3 record boundary).
func (l *lane) writeStreamPacket(m *streamMorph, p []byte, enterGhost bool) error {
	return l.writeStreamPacketEnd(m, p, enterGhost, false)
}

// writeStreamPacketEnd is writeStreamPacket with optional trailing frEnd coalesced into the final
// outer TLS record (with any morph PAD placed strictly BEFORE frEnd so frEnd remains the final bytes).
func (l *lane) writeStreamPacketEnd(m *streamMorph, p []byte, enterGhost, withEnd bool) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if err := l.exitGhostLocked(); err != nil {
		return err
	}
	if enterGhost && !withEnd && l.canSendRaw {
		if m != nil && m.shouldMorph() {
			return l.writeMorphedEnterGhostLocked(p)
		}
		return l.writeFramesEnterGhostLocked(p)
	}
	if m == nil || !m.shouldMorph() {
		if withEnd {
			return l.writeWithEndLocked(p)
		}
		return l.writeAlignedLocked(p, true)
	}
	return l.writeMorphedLocked(p, withEnd)
}

// writeMorphedEnterGhostLocked applies non-uniform handshake morphing (skewed PAD + optional
// 2-record split) to a handshake flight that transitions directly into Ghost RAW, preventing
// constant ServerHello+Certificate+Finished flight sizes on reused warm lanes. Caller holds wmu.
func (l *lane) writeMorphedEnterGhostLocked(p []byte) error {
	const geLen = 4 // frGhostEnter(1) + len(2: 0x0001) + 0x00(1)
	n := len(p)
	if n == 0 || n >= maxPlain {
		return l.writeFramesEnterGhostLocked(p)
	}
	var pad int
	switch {
	case n < 160:
		target := l.rng.between(104, 184) + l.rng.skewedPad(0, 224)
		pad = target - n - geLen - frameHead
	case n <= 8192:
		pad = l.rng.skewedPad(28, 368)
	default:
		pad = l.rng.skewedPad(24, 280)
	}
	if pad < 0 || len(l.prefix)+n+frameHead+pad+geLen > maxPlain {
		pad = 0
	}
	need := n + geLen
	if pad > 0 {
		need += frameHead + pad
	}
	if len(l.prefix)+need > maxPlain {
		return l.writeFramesEnterGhostLocked(p)
	}
	if cap(l.wbuf) < need {
		l.wbuf = make([]byte, 0, maxInt(need, 2048))
	}
	out := append(l.wbuf[:0], p...)
	if pad > 0 {
		out = appendFrame(out, frPad, padZeros[:pad])
	}
	out = append(out, frGhostEnter, 0, 1, 0)
	l.wbuf = out
	if n <= 8192 && len(out) >= 600 && l.rng.intn(100) < 45 {
		maxCut := minInt(540, len(out)-smallLimit)
		if maxCut > 148 {
			cut := l.rng.between(148, maxCut)
			if err := l.write(out[:cut]); err != nil {
				return err
			}
			if err := l.write(out[cut:]); err != nil {
				return err
			}
			l.outGhost = true
			l.rawTainted.Store(true)
			return nil
		}
	}
	if err := l.write(l.padSmall(out)); err != nil {
		return err
	}
	l.outGhost = true
	l.rawTainted.Store(true)
	return nil
}

func (l *lane) writeWithEndLocked(p []byte) error {
	need := len(p) + frameHead
	if cap(l.wbuf) < need {
		l.wbuf = make([]byte, 0, need)
	}
	out := append(l.wbuf[:0], p...)
	out = appendFrame(out, frEnd, nil)
	l.wbuf = out
	return l.writeAlignedLocked(out, true)
}

// writeMorphedLocked applies NaiveProxy-inspired non-uniform skewed padding and probabilistic multi-record
// browser-like flight splitting during a stream's opening handshake window. Full-record bulk chunks
// (>= maxPlain) bypass trailing padding to preserve zero-alloc exact 16401B TLS record alignment.
// When withEnd is true, frEnd is appended strictly AFTER any frPad so END is always the final 3 bytes.
func (l *lane) writeMorphedLocked(p []byte, withEnd bool) error {
	n := len(p)
	if n == 0 {
		if withEnd {
			l.fbuf[0], l.fbuf[1], l.fbuf[2] = frEnd, 0, 0
			return l.write(l.padSmall(l.fbuf[:3]))
		}
		return nil
	}
	// Bulk data chunks >= maxPlain (16384B) are already full-record traffic, not handshakes: skip
	// morphing to avoid 64 KiB slice reallocations and misaligned tiny trailing records.
	if n >= maxPlain {
		if withEnd {
			return l.writeWithEndLocked(p)
		}
		return l.writeAlignedLocked(p, true)
	}
	endReserve := 0
	if withEnd {
		endReserve = frameHead
	}
	assemble := func(pad int) []byte {
		need := n + endReserve
		if pad > 0 {
			need += frameHead + pad
		}
		if cap(l.wbuf) < need {
			l.wbuf = make([]byte, 0, maxInt(need, 2048))
		}
		out := append(l.wbuf[:0], p...)
		if pad > 0 {
			out = appendFrame(out, frPad, padZeros[:pad])
		}
		if withEnd {
			out = appendFrame(out, frEnd, nil)
		}
		l.wbuf = out
		return out
	}

	switch {
	case n < 160:
		// Smoothly overlaps smallLimit (300B) so opening short frames do not cliff-drop after packet #9.
		target := l.rng.between(104, 184) + l.rng.skewedPad(0, 224)
		pad := target - n - endReserve - frameHead
		if pad <= 0 || len(l.prefix)+n+endReserve+frameHead+pad > maxPlain {
			pad = 0
		}
		return l.write(assemble(pad))
	case n <= 8192:
		pad := l.rng.skewedPad(28, 368)
		if len(l.prefix)+n+endReserve+frameHead+pad > maxPlain {
			pad = 0
		}
		out := assemble(pad)
		// Cold client lane under ALPN h2: diversify opening flight into a browser-like lead record
		// (~100..320B preface+headers lead) + body record with ~55% probability.
		if !l.server && len(l.prefix) > 0 && l.alpnH2 && len(out) >= 420 && l.rng.intn(100) < 55 {
			maxCut := minInt(112, len(out)-smallLimit)
			if maxCut >= 28 {
				cut := l.rng.between(28, maxCut+1)
				if err := l.write(out[:cut]); err != nil {
					return err
				}
				return l.writeAlignedLocked(out[cut:], false)
			}
		}
		if len(out) >= 600 && l.rng.intn(100) < 45 {
			cut := l.rng.between(148, minInt(540, len(out)-smallLimit))
			if err := l.write(out[:cut]); err != nil {
				return err
			}
			return l.writeAlignedLocked(out[cut:], false)
		}
		return l.writeAlignedLocked(out, true)
	default:
		// 8193..16383B handshake/certificate flight: add modest skewed jitter without exceeding maxPlain.
		pad := l.rng.skewedPad(24, 280)
		if len(l.prefix)+n+endReserve+frameHead+pad > maxPlain {
			pad = 0
		}
		return l.writeAlignedLocked(assemble(pad), true)
	}
}

// writeFramesEnterGhostLocked writes pre-encoded frames followed by frGhostEnter as the final 4 bytes
// of the last outer TLS record, transitioning the wire cleanly into Ghost RAW with zero standalone
// small announcement record whenever frames are non-empty. Caller holds wmu.
func (l *lane) writeFramesEnterGhostLocked(frames []byte) error {
	const geLen = 4 // frGhostEnter(1) + len(2: 0x0001) + 0x00(1)
	for len(frames) > 0 {
		room := maxPlain - len(l.prefix)
		if room <= geLen+512 {
			if err := l.flushPrefix(); err != nil {
				return err
			}
			room = maxPlain
		}
		if len(frames)+geLen <= room {
			break
		}
		// Leave at least 512 bytes for the final record so the record carrying frGhostEnter is never tiny.
		cut := minInt(room, len(frames)-512)
		if err := l.write(frames[:cut]); err != nil {
			return err
		}
		frames = frames[cut:]
	}
	need := len(frames) + geLen
	if cap(l.wbuf) < need {
		l.wbuf = make([]byte, 0, need)
	}
	// Safe even if frames doesn't alias l.wbuf; if it could, copy into fresh slice.
	var tail []byte
	if len(frames) == 0 || &frames[0] != &l.wbuf[:cap(l.wbuf)][0] {
		tail = append(l.wbuf[:0], frames...)
	} else {
		tail = make([]byte, len(frames), need)
		copy(tail, frames)
	}
	tail = append(tail, frGhostEnter, 0, 1, 0)
	if len(frames) == 0 || &tail[0] == &l.wbuf[:cap(l.wbuf)][0] {
		l.wbuf = tail
	}
	if err := l.write(l.padSmall(tail)); err != nil {
		return err
	}
	l.outGhost = true
	l.rawTainted.Store(true)
	return nil
}

// writeDataEnterGhost encodes payload as DATA frames and transitions into Ghost RAW at the end of its
// final outer TLS record.
func (l *lane) writeDataEnterGhost(payload []byte) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if err := l.exitGhostLocked(); err != nil {
		return err
	}
	var frames []byte
	if len(payload) > 0 {
		frames = appendData(make([]byte, 0, len(payload)+16), payload)
	}
	return l.writeFramesEnterGhostLocked(frames)
}

func firstRecordLen(a, b []byte) int {
	var h [5]byte
	k := copy(h[:], a)
	if copy(h[k:], b) < 5-k {
		return 0
	}
	return 5 + int(binary.BigEndian.Uint16(h[3:]))
}

// writeRawRecords sends whole inner TLS 1.3 0x17 records (a followed by b) in Ghost RAW.
// When the lane is not yet in Ghost RAW, the first inner record is carried as outer DATA ending in
// frGhostEnter (splitting into two substantial outer DATA records if > 16377B, so no tiny standalone
// announcement record is ever emitted), and all remaining records go straight to sock. Once in Ghost RAW,
// every subsequent call writes directly to sock with ZERO outer TLS records!
func (l *lane) writeRawRecords(a, b []byte) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if !l.outGhost {
		first := firstRecordLen(a, b)
		if first <= 0 || first > len(a)+len(b) {
			return errors.New("miu: raw segment does not start with a complete inner TLS record")
		}
		rec := make([]byte, 0, first)
		k := minInt(first, len(a))
		rec = append(append(rec, a[:k]...), b[:first-k]...)
		a, b = a[k:], b[first-k:]
		frames := appendData(make([]byte, 0, len(rec)+16), rec)
		l.event("rawlead")
		if len(a)+len(b) > 0 {
			setCork(l.sock, true)
			err := l.writeFramesEnterGhostLocked(frames)
			if err == nil {
				err = l.writeSockBuffersLocked(a, b)
			}
			setCork(l.sock, false)
			if err == nil {
				l.event("raw")
			}
			return err
		}
		if err := l.writeFramesEnterGhostLocked(frames); err != nil {
			return err
		}
		l.event("raw")
		return nil
	}
	if err := l.writeSockBuffersLocked(a, b); err != nil {
		return err
	}
	l.event("raw")
	return nil
}

func (l *lane) writeSockBuffersLocked(a, b []byte) error {
	switch {
	case len(a) == 0 && len(b) == 0:
		return nil
	case len(a) == 0:
		_, err := l.sock.Write(b)
		return err
	case len(b) == 0:
		_, err := l.sock.Write(a)
		return err
	default:
		bufs := net.Buffers{a, b}
		_, err := bufs.WriteTo(l.sock)
		return err
	}
}

// spliceRaw moves n bytes of whole inner TLS 1.3 records from src straight to sock (zero-copy splice on
// Linux). When the lane is already in Ghost RAW (the common case for the entire download), NO outer TLS
// record and NO TCP_CORK toggle is issued at all!
func (l *lane) spliceRaw(src *net.TCPConn, n int) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	var err error
	if !l.outGhost {
		setCork(l.sock, true)
		err = l.writeFramesEnterGhostLocked(nil)
		if err == nil {
			_, err = io.CopyN(l.sock, src, int64(n))
		}
		setCork(l.sock, false)
	} else {
		_, err = io.CopyN(l.sock, src, int64(n))
	}
	if err == nil {
		l.event("raw")
		l.event("splice")
	}
	return err
}

func (l *lane) capFlags() byte {
	var f byte
	if l.canAcceptRaw {
		f |= capGhostRaw
	}
	if l.alpnH2 {
		f |= capALPNH2
	}
	return f
}
