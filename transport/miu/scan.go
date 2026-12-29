package miu

import (
	"bytes"
	"encoding/binary"
	"sync/atomic"
)

// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic ServerHello.random value.
var hrrRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// streamState is shared atomically between the two directions of one stream.
// Ghost RAW is permitted ONLY after BOTH a valid inner ClientHello on the uplink AND a valid non-HRR
// TLS 1.3 ServerHello on the downlink have been verified — preventing a malicious plaintext server from
// forging a ServerHello to strip outer TLS encryption on the downlink.
type streamState struct {
	clientHello   atomic.Bool
	serverHello13 atomic.Bool
}

func (s *streamState) isTLS13() bool {
	return s.clientHello.Load() && s.serverHello13.Load()
}

// recScan follows inner TLS record boundaries along one direction of a stream.
type recScan struct {
	st       *streamState
	hdr      []byte
	need     int
	hs       []byte // partial handshake message across consecutive handshake records
	inHS     bool
	seen     int
	dead     bool
	ready    bool
	follow   bool
	lost     bool
	checkCH  bool // uplink: first handshake message must be a ClientHello
	sawFirst bool
}

func (s *recScan) stopSniffing() {
	s.dead = true
	s.hs = nil
}

// feedUplinkSniff inspects only the beginning of the server's uplink to verify an inner TLS ClientHello.
func (s *recScan) feedUplinkSniff(b []byte) {
	if s.dead || s.st.clientHello.Load() {
		return
	}
	n := minInt(len(b), sniffLimit-s.seen)
	s.seen += n
	s.walk(b[:n])
	if s.seen == sniffLimit && !s.st.clientHello.Load() {
		s.stopSniffing()
	}
}

// feed consumes the next bytes of the direction and reports whether Ghost RAW may start after them.
func (s *recScan) feed(b []byte) bool {
	if s.dead || s.lost {
		return false
	}
	if !s.ready {
		// The budget applies only to detection. If the header is found
		// inside the prefix, keep tracking records through the whole read.
		n := minInt(len(b), sniffLimit-s.seen)
		s.seen += n
		s.walk(b[:n])
		if !s.ready {
			if s.seen == sniffLimit {
				s.stopSniffing()
			}
			return false
		}
		b = b[n:]
	}
	if s.follow && len(b) != 0 {
		s.walk(b)
	}
	return !s.lost
}

// walk advances over b and returns the offsets in b just past the first and the last inner record that
// ended in it (-1 when none did).
func (s *recScan) walk(b []byte) (first, last int) {
	first, last = -1, -1
	off := 0
	ended := func() {
		if first < 0 {
			first = off
		}
		last = off
	}
	for off < len(b) && !s.dead && !s.lost {
		if s.need > 0 {
			k := minInt(s.need, len(b)-off)
			if s.inHS {
				s.hs = append(s.hs, b[off:off+k]...)
			}
			s.need -= k
			off += k
			if s.need == 0 {
				if s.inHS {
					s.inHS = false
					s.finishHandshakeRecord()
				}
				ended()
			}
			continue
		}
		k := minInt(5-len(s.hdr), len(b)-off)
		s.hdr = append(s.hdr, b[off:off+k]...)
		off += k
		if len(s.hdr) < 5 {
			break
		}
		typ, maj, minVer := s.hdr[0], s.hdr[1], s.hdr[2]
		recLen := int(s.hdr[3])<<8 | int(s.hdr[4])
		// Match the receive-side TLSCiphertext bounds, including the first
		// application record that triggers the switch.
		ciphertext := typ == 0x17 && maj == 3 && minVer == 3 && recLen >= recordOverhead && recLen <= maxInnerRecord
		if s.ready {
			if !ciphertext {
				s.lost = true
				break
			}
		} else {
			if maj != 3 || minVer < 1 || minVer > 3 || typ < 0x14 || typ > 0x17 ||
				(typ == 0x17 && !ciphertext) || (typ != 0x17 && (recLen == 0 || recLen > maxPlain)) {
				s.stopSniffing()
				break
			}
			// A partial handshake cannot span a CCS, alert or application record.
			if typ != 0x16 && (len(s.hs) != 0 || (s.checkCH && !s.sawFirst)) {
				s.stopSniffing()
				break
			}
			s.sawFirst = true
		}
		if ciphertext && !s.ready && s.st.isTLS13() {
			s.ready = true
		}
		s.need = recLen
		if s.checkCH {
			s.inHS = typ == 0x16 && !s.st.clientHello.Load()
		} else {
			s.inHS = typ == 0x16 && !s.ready && !s.st.serverHello13.Load()
		}
		s.hdr = s.hdr[:0]
	}
	return first, last
}

// atBoundary reports whether the bytes walked so far end on an inner record boundary.
func (s *recScan) atBoundary() bool { return s.need == 0 && len(s.hdr) == 0 }

// remaining is how many more bytes complete what the walk is in the middle of.
func (s *recScan) remaining() int {
	if s.need > 0 {
		return s.need
	}
	return 5 - len(s.hdr)
}

// clone returns a copy to probe bytes with, without moving s.
func (s *recScan) clone() recScan {
	c := *s
	c.hdr = append([]byte(nil), s.hdr...)
	c.hs = append([]byte(nil), s.hs...)
	// A speculative read must not publish a handshake to the live stream.
	// Once ready, walk only checks record headers and never updates st.
	if !s.ready {
		c.st = &streamState{}
		c.st.clientHello.Store(s.st.clientHello.Load())
		c.st.serverHello13.Store(s.st.serverHello13.Load())
	}
	return c
}

// Handshake messages have their own type and uint24 length. The header
// itself may straddle records. Only inspect a complete message, never
// borrowing bytes from the next one for a truncated field.
func (s *recScan) finishHandshakeRecord() {
	expected := byte(2)
	if s.checkCH {
		expected = 1
	}
	if len(s.hs) == 0 || s.hs[0] != expected {
		s.stopSniffing()
		return
	}
	if len(s.hs) < 4 {
		return
	}
	n := 4 + (int(s.hs[1]) << 16) + (int(s.hs[2]) << 8) + int(s.hs[3])
	if n > sniffLimit {
		s.stopSniffing()
		return
	}
	if n > len(s.hs) {
		return
	}
	msg, trailing := s.hs[:n], len(s.hs)-n
	s.hs = nil
	if s.checkCH {
		if !isTLSClientHello(msg) {
			s.stopSniffing()
			return
		}
		s.st.clientHello.Store(true)
		return
	}
	if !validTLS13ServerHello(msg) {
		s.stopSniffing()
		return
	}
	if bytes.Equal(msg[6:38], hrrRandom[:]) {
		// A retry ends this flight. Wait for the final ServerHello after the client responds.
		if trailing != 0 {
			s.stopSniffing()
		}
		return
	}
	s.st.serverHello13.Store(true)
}

// helloFields returns the fields after legacy_session_id for one complete Hello.
func helloFields(b []byte, typ byte) []byte {
	if len(b) < 39 || b[0] != typ || b[4] != 3 || b[5] != 3 {
		return nil
	}
	sid := int(b[38])
	if sid > 32 || len(b) < 39+sid {
		return nil
	}
	return b[39+sid:]
}

func isTLSClientHello(b []byte) bool {
	p := helloFields(b, 1)
	if len(p) < 2 {
		return false
	}
	csLen := int(binary.BigEndian.Uint16(p))
	if csLen < 2 || csLen%2 != 0 || len(p) < 2+csLen+2 {
		return false
	}
	p = p[2+csLen:]
	if p[0] != 1 || p[1] != 0 { // TLS 1.3 legacy_compression_methods
		return false
	}
	return len(p) == 2 || validHelloExtensions(p[2:], false)
}

// A HelloRetryRequest has the same structure and version as a ServerHello.
// The caller distinguishes the two by ServerHello.random.
func validTLS13ServerHello(b []byte) bool {
	p := helloFields(b, 2)
	return len(p) >= 3 && p[2] == 0 && validHelloExtensions(p[3:], true)
}

func validHelloExtensions(p []byte, server bool) bool {
	if len(p) < 2 || int(binary.BigEndian.Uint16(p)) != len(p)-2 {
		return false
	}
	hasVersion := false
	for p = p[2:]; len(p) != 0; {
		if len(p) < 4 {
			return false
		}
		typ := binary.BigEndian.Uint16(p)
		n := int(binary.BigEndian.Uint16(p[2:]))
		if len(p) < 4+n {
			return false
		}
		if typ == 0x002b { // supported_versions
			if hasVersion {
				return false
			}
			if server {
				if n != 2 || p[4] != 3 || p[5] != 4 {
					return false
				}
			} else if n < 3 || n%2 != 1 || int(p[4]) != n-1 {
				return false
			}
			hasVersion = true
		}
		p = p[4+n:]
	}
	return !server || hasVersion
}

// looksLikeInnerTLS13Alert reports whether b is a single complete small encrypted TLS 1.3 record
// (24..300B, covering both standard 24B encrypted alerts and RFC 8446 record-padded alerts).
// When an on-path censor flips bits in a Ghost RAW record, the inner TLS stack emits this alert
// immediately before closing; detecting it lets Miu tear down the outer TCP connection just as
// single-layer TLS 1.3 would.
func looksLikeInnerTLS13Alert(b []byte) bool {
	if len(b) < 24 || len(b) > 300 {
		return false
	}
	if b[0] != 0x17 || b[1] != 0x03 || b[2] != 0x03 {
		return false
	}
	recLen := int(b[3])<<8 | int(b[4])
	return 5+recLen == len(b)
}
