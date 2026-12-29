package miu

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
)

// RawMode controls whether inner TLS 1.3 ciphertext records travel as zero-overhead Ghost RAW
// segments bypassing outer encryption.
type RawMode uint8

const (
	// RawAuto (zero value) defaults to RawBoth: both directions use Ghost RAW (preserving full
	// Linux splice zero-copy on both upload and download), while the inner handshake and the first
	// 16 KiB of client uplink stay inside outer TLS 1.3 AEAD.
	RawAuto RawMode = iota
	// RawBoth enables bidirectional Ghost RAW (default high-throughput mode).
	RawBoth
	// RawDownOnly enables Ghost RAW exclusively on server→client downlink; client→server uplink
	// remains inside outer TLS 1.3 AEAD.
	RawDownOnly
	// RawOff disables Ghost RAW in both directions (all traffic encrypted by outer TLS 1.3).
	RawOff
)

func resolveRawMode(mode RawMode, disableRaw bool) RawMode {
	if disableRaw || mode == RawOff {
		return RawOff
	}
	if mode == RawDownOnly {
		return RawDownOnly
	}
	return RawBoth
}

// ParseRawMode parses a configuration string ("", "auto", "both", "down", "down-only", "off").
func ParseRawMode(s string) (RawMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto", "both":
		return RawBoth, nil
	case "down", "down-only", "downonly":
		return RawDownOnly, nil
	case "off", "none", "disabled":
		return RawOff, nil
	default:
		return RawAuto, fmt.Errorf("miu: unknown rawMode %q (expected both, down-only, or off)", s)
	}
}

// Frames travel inside outer TLS 1.3 records: type(1) · len(u16 BE) · payload.
// There are no stream IDs, no SYNACK, no heartbeats, and no ASCII settings or AnyTLS padding schemes.
const (
	frPad        = 0 // random-length padding frame, discarded
	frServerCaps = 2 // S→C 3-byte binary capabilities: flags(1) · idleSeconds(u16 BE)
	frOpen       = 4 // C→S socksAddr destination
	frData       = 5 // payload encrypted by outer TLS
	frGhostEnter = 6 // 1-byte payload (0x00), last frame of its outer record: raw inner TLS 1.3 0x17 records follow
	frEnd        = 7 // empty: this direction's stream data ends here
	frReset      = 8 // C→S empty: abort stream, discard remaining downlink up to END
	frGhostExit  = 9 // empty: sent as a small outer record to exit Ghost RAW back to outer DATA mode

	// frGhostData is an internal synthetic pseudo-type returned by lane.next() when raw inner TLS 1.3
	// record bytes have been validated and queued for readPayload / spliceUp. Never written as a frame.
	frGhostData = 0xfe

	frameHead = 3
	// maxPlain is the maximum plaintext one TLS 1.3 record carries (RFC 8446 §5.1).
	maxPlain = 16384
	// maxData aligns one full DATA frame (3-byte header + 16381-byte payload) to an exact 16384-byte
	// TLS record plaintext (16401 bytes on wire), eliminating v2's 16401/15639 alternating fingerprint
	// and AnyTLS's 65535B [16401x4, 23B] sawtooth.
	maxData = maxPlain - frameHead
	// maxBatch is 2 * maxData = 32762 bytes, whose two DATA frames total exactly 32768 bytes (2 * maxPlain),
	// fitting inside the 32 KiB pooled buffer with zero heap allocation and producing exact 16401B TLS records.
	maxBatch = 2 * maxData
	// maxSeg bounds one zero-copy/raw move batch (1 MiB).
	maxSeg = 1 << 20
	// rawMinDown: in Ghost RAW a downlink batch smaller than this before Ghost RAW is active stays in DATA.
	rawMinDown = 4096
	// rawMinUp: client uplink stays inside outer AEAD DATA until at least 16 KiB of inner TLS 1.3
	// application payload has been sent, keeping ordinary HTTP requests protected by outer AEAD.
	rawMinUp = 16384
	// sniffLimit bounds how far into a stream direction the inner TLS 1.3 handshake is looked for.
	sniffLimit = 64 << 10
	// maxInnerRecord is RFC 8446 §5.2's strict upper bound on TLSCiphertext.length (2^14 + 256).
	maxInnerRecord = 16384 + 256
)

func appendFrame(b []byte, typ byte, payload []byte) []byte {
	b = append(b, typ, byte(len(payload)>>8), byte(len(payload)))
	return append(b, payload...)
}

// appendData encodes p as DATA frames of at most maxData bytes each.
func appendData(dst, p []byte) []byte {
	for len(p) > 0 {
		k := minInt(len(p), maxData)
		dst = appendFrame(dst, frData, p[:k])
		p = p[k:]
	}
	return dst
}

// minInt is the builtin min of Go 1.21, kept for Go 1.20 source compatibility (see go120_test.go).
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func encodeServerCaps(flags byte, idleSeconds int) []byte {
	if idleSeconds < 0 {
		idleSeconds = 0
	}
	if idleSeconds > 0xffff {
		idleSeconds = 0xffff
	}
	return []byte{flags, byte(idleSeconds >> 8), byte(idleSeconds)}
}

func decodeServerCaps(b []byte) (flags byte, idleSeconds int64, ok bool) {
	if len(b) < 3 {
		return 0, 0, false
	}
	return b[0], int64(b[1])<<8 | int64(b[2]), true
}

// bufSize is the size of pooled scratch buffers used to move payload around (64 KiB holds 4 full
// TLS 1.3 records per chunk on Ghost RAW uplink and halves target.Write syscalls).
const bufSize = 64 << 10

var bufPool = sync.Pool{New: func() any { b := make([]byte, bufSize); return &b }}

func getBuf() *[]byte  { return bufPool.Get().(*[]byte) }
func putBuf(b *[]byte) { bufPool.Put(b) }

// testObserver is only set by tests, to assert which code path was taken.
var testObserver atomic.Pointer[func(event string)]

func observe(event string) {
	if f := testObserver.Load(); f != nil {
		(*f)(event)
	}
}
