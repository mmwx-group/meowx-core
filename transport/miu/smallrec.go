package miu

import "sort"

// Small records. Control frames and tail chunks shorter than smallLimit on the wire (END, RESET,
// GhostExit, ServerCaps, short raw-phase fallbacks, and short UDP packets) receive a leading PAD frame
// bringing their TLS record length to one drawn from real HTTPS traffic matching the outer ALPN
// (HTTP/2 vs HTTP/1.1). Connection-once outliers (such as Chrome's 87-byte HTTP/2 connection preface)
// are excluded so mid-stream records never mimic connection-opening frames.

// recordOverhead is what TLS 1.3 adds to the plaintext of a record: 1-byte content type + 16-byte tag.
const recordOverhead = 17

// smallLimit: records shorter than this on the wire (the 2-byte TLS record length field) get padded.
const smallLimit = 300

// maxGhostOuterRecord bounds any outer TLS record emitted while a direction is in Ghost RAW, so the
// receiver only ever runs Trial-AEAD on small records and forwards bulk records with zero decryption.
const maxGhostOuterRecord = 320

type smallLen struct{ n, count uint16 }

type lengthSampler struct {
	lens []int // ascending
	cum  []int // cum[i] = count of lens[0..i]
}

func newLengthSampler(t []smallLen) *lengthSampler {
	s := &lengthSampler{}
	total := 0
	for _, e := range t {
		total += int(e.count)
		s.lens = append(s.lens, int(e.n))
		s.cum = append(s.cum, total)
	}
	return s
}

var (
	samplerUpH2   = newLengthSampler(smallUpH2)
	samplerDownH2 = newLengthSampler(smallDownH2)
	samplerUpH1   = newLengthSampler(smallUpH1)
	samplerDownH1 = newLengthSampler(smallDownH1)
)

// pick draws a length from the distribution conditioned on being at least min; 0 when none is.
// Uses the caller's lock-free CSPRNG-seeded morphRng (zero math/rand global lock contention).
func (s *lengthSampler) pick(r *morphRng, min int) int {
	i := sort.SearchInts(s.lens, min)
	if i == len(s.lens) {
		return 0
	}
	base := 0
	if i > 0 {
		base = s.cum[i-1]
	}
	span := s.cum[len(s.cum)-1] - base
	var off int
	if r != nil {
		off = r.intn(span)
	} else {
		off = fastRandIntn(span)
	}
	return s.lens[sort.SearchInts(s.cum, base+off+1)]
}

var padZeros [maxPlain]byte

func (l *lane) smallSampler() *lengthSampler {
	if l.alpnH2 {
		if l.server {
			return samplerDownH2
		}
		return samplerUpH2
	}
	if l.server {
		return samplerDownH1
	}
	return samplerUpH1
}

// padSmall returns frames preceded by a PAD frame that brings the record — the pending prefix, if any,
// and frames — to a length drawn from real small records for this lane's ALPN. Records >= smallLimit
// stay as they are. PAD goes first, after the prefix: END has to stay the last byte of its direction
// and GhostEnter the last frame of its record. Reuses l.wbuf to avoid per-packet heap allocations.
// Caller holds wmu.
func (l *lane) padSmall(frames []byte) []byte {
	have := len(l.prefix) + len(frames) + recordOverhead
	if have >= smallLimit {
		return frames
	}
	s := l.smallSampler()
	want := 0
	for tries := 0; tries < 4; tries++ {
		if w := s.pick(&l.rng, have); w == have || w >= have+frameHead {
			want = w
			break
		}
	}
	if want == 0 {
		want = s.pick(&l.rng, have+frameHead)
	}
	if want <= have {
		return frames
	}
	padLen := want - have - frameHead
	need := frameHead + padLen + len(frames)
	if cap(l.sbuf) < need {
		l.sbuf = make([]byte, 0, maxInt(need, 512))
	}
	out := appendFrame(l.sbuf[:0], frPad, padZeros[:padLen])
	out = append(out, frames...)
	l.sbuf = out
	return out
}
