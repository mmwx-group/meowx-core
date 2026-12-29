package miu

import (
	"bytes"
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
	st      *streamState
	hdr     []byte
	need    int
	hs      []byte
	inHS    bool
	seen    int
	dead    bool
	ready   bool
	follow  bool
	lost    bool
	checkCH bool // uplink: first record must contain a valid TLS ClientHello
	sawFirst bool
}

// feedUplinkSniff inspects only the beginning of the server's uplink to verify an inner TLS ClientHello.
func (s *recScan) feedUplinkSniff(b []byte) {
	if s.dead || s.st.clientHello.Load() {
		return
	}
	if s.seen += len(b); s.seen > sniffLimit {
		s.dead = true
		return
	}
	s.walk(b)
}

// feed consumes the next bytes of the direction and reports whether Ghost RAW may start after them.
func (s *recScan) feed(b []byte) bool {
	if s.ready && !s.follow {
		return true
	}
	if s.dead {
		return false
	}
	if !s.ready {
		if s.seen += len(b); s.seen > sniffLimit {
			s.dead = true
			return false
		}
	}
	s.walk(b)
	return s.ready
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
					if s.checkCH {
						if isTLSClientHello(s.hs) {
							s.st.clientHello.Store(true)
						} else {
							s.dead = true
						}
					} else if isTLS13ServerHello(s.hs) {
						s.st.serverHello13.Store(true)
					}
					s.hs = nil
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
		if s.ready {
			// In Ghost RAW, every inner TLS 1.3 record MUST be encrypted application_data (0x17 0x03 0x03)
			// within RFC 8446 §5.2's 16640-byte bound. Anything else exits Ghost RAW to encrypted DATA.
			if typ != 0x17 || maj != 3 || minVer != 3 || recLen > maxInnerRecord {
				s.lost = true
				break
			}
		} else {
			if maj != 3 || minVer < 1 || minVer > 3 || typ < 0x14 || typ > 0x17 || recLen > maxInnerRecord {
				s.dead = true
				break
			}
			if !s.sawFirst {
				s.sawFirst = true
				if s.checkCH && typ != 0x16 {
					s.dead = true
					break
				}
			}
		}
		if typ == 0x17 && s.st.isTLS13() {
			s.ready = true
		}
		s.need = recLen
		if s.checkCH {
			s.inHS = typ == 0x16 && !s.st.clientHello.Load()
		} else {
			s.inHS = typ == 0x16 && !s.ready && !s.st.serverHello13.Load()
		}
		s.hdr = s.hdr[:0]
		if s.need == 0 {
			ended()
		}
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
	return c
}

// isTLSClientHello verifies a well-formed TLS ClientHello handshake message (type 1).
func isTLSClientHello(b []byte) bool {
	if len(b) < 4+2+32+1 || b[0] != 1 {
		return false
	}
	msgLen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if msgLen < 2+32+1+2+1 {
		return false
	}
	// client_version in ClientHello is 0x0303 (TLS 1.2/1.3) or 0x0301..0x0302
	if b[4] != 3 || b[5] < 1 || b[5] > 3 {
		return false
	}
	p := b[4+2+32:]
	sid := int(p[0])
	if sid > 32 || len(p) < 1+sid+2+1 {
		return false
	}
	p = p[1+sid:]
	csLen := int(p[0])<<8 | int(p[1])
	if csLen < 2 || csLen%2 != 0 || csLen > 1024 || len(p) < 2+csLen+1 {
		return false
	}
	compLen := int(p[2+csLen])
	return compLen >= 1 && compLen <= 16
}

// isTLS13ServerHello reports whether b is a genuine TLS 1.3 ServerHello (not a HelloRetryRequest)
// whose supported_versions extension selects 0x0304.
func isTLS13ServerHello(b []byte) bool {
	if len(b) < 4+2+32+1 || b[0] != 2 {
		return false
	}
	if bytes.Equal(b[4+2:4+2+32], hrrRandom[:]) {
		return false // HelloRetryRequest is not final ServerHello
	}
	p := b[4+2+32:]
	sid := int(p[0])
	if sid > 32 || len(p) < 1+sid+3+2 {
		return false
	}
	p = p[1+sid+3:]
	n := int(p[0])<<8 | int(p[1])
	if p = p[2:]; n < len(p) {
		p = p[:n]
	}
	for len(p) >= 4 {
		typ := int(p[0])<<8 | int(p[1])
		l := int(p[2])<<8 | int(p[3])
		if len(p) < 4+l {
			return false
		}
		if typ == 0x002b && l == 2 && p[4] == 3 && p[5] == 4 {
			return true
		}
		p = p[4+l:]
	}
	return false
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
