package miu

import (
	crand "crypto/rand"
	"encoding/binary"
	"sync/atomic"
	"time"
)

// morphRng is a fast, lock-free xorshift64* PRNG seeded from crypto/rand per lane/stream.
// Replacing math/rand across the entire core package eliminates global mutex contention and
// prevents Go 1.20's deterministic seed=1 default from making padding sequences predictable.
type morphRng struct {
	s uint64
}

var rngSeedCounter atomic.Uint64

func init() {
	var b [8]byte
	_, _ = crand.Read(b[:])
	v := binary.LittleEndian.Uint64(b[:])
	if v == 0 {
		v = 0x9e3779b97f4a7c15
	}
	rngSeedCounter.Store(v)
}

func splitMix64Next() uint64 {
	z := rngSeedCounter.Add(0x9e3779b97f4a7c15)
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	z = z ^ (z >> 31)
	if z == 0 {
		z = 0x2545f4914f6cdd1d
	}
	return z
}

func newMorphRng() morphRng {
	return morphRng{s: splitMix64Next()}
}

func fastRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	return int(splitMix64Next() % uint64(n))
}

func fastRandFloat64() float64 {
	return float64(splitMix64Next()>>11) / (1 << 53)
}

func (r *morphRng) next() uint64 {
	x := r.s
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	r.s = x
	return x * 0x2545f4914f6cdd1d
}

func (r *morphRng) intn(n int) int {
	if n <= 1 {
		return 0
	}
	return int(r.next() % uint64(n))
}

func (r *morphRng) float64() float64 {
	return float64(r.next()>>11) / (1 << 53)
}

func (r *morphRng) between(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + r.intn(hi-lo)
}

func (r *morphRng) jitter(d time.Duration, low float64) time.Duration {
	return time.Duration(float64(d) * (low + (1-low)*r.float64()))
}

// skewedPad draws a NaiveProxy-inspired non-uniform padding length in [minPad, maxPad], heavily skewed
// toward smaller increments with a realistic long tail, avoiding AnyTLS's flat uniform intervals.
func (r *morphRng) skewedPad(minPad, maxPad int) int {
	if maxPad <= minPad {
		return minPad
	}
	span := maxPad - minPad
	// Product of two independent draws creates a right-skewed discrete distribution.
	a := r.intn(17) // 0..16
	b := 1 + r.intn(16)
	v := (a * b * span) / 256
	// Mix in fine low-bit jitter so lengths do not cluster on composite multiples.
	jitter := r.intn(minInt(24, span+1))
	return minPad + minInt(span, v+jitter)
}

// streamMorph tracks per-stream handshake morphing for one direction of one stream.
//
// Unlike Miu v2 / AnyTLS (which shaped only the first few writes of a connection with uniform intervals
// and left every subsequent stream on the warm lane completely unpadded), Miu v3 shapes the opening
// handshake window (6..9 packets) of EVERY stream, including reused warm lanes, and stops automatically
// once the direction enters Ghost RAW or moves into bulk data.
type streamMorph struct {
	sent  atomic.Uint32
	limit uint32
}

func newStreamMorph(r *morphRng) streamMorph {
	return streamMorph{limit: uint32(6 + r.intn(4))} // 6..9 packets per stream direction
}

func (m *streamMorph) shouldMorph() bool {
	n := m.sent.Add(1)
	return n <= m.limit
}
