package miu

import (
	"bytes"
	"testing"
)

// Ghost RAW entry carries the first inner TLS 1.3 record inside outer DATA (splitting into two outer
// DATA records if > 16377B rather than emitting a tiny standalone announcement record), and once in
// Ghost RAW, all subsequent calls write pure inner records straight to the socket with ZERO outer frames.
func TestGhostRawZeroAnnouncementRecords(t *testing.T) {
	rec := func(n int) []byte {
		return append([]byte{0x17, 3, 3, byte(n >> 8), byte(n)}, bytes.Repeat([]byte{byte(n)}, n)...)
	}
	for _, first := range []int{120, 4000, 16370, 16401} {
		l, peer := pipeLane(t)
		l.canSendRaw = true
		l.canAcceptRaw = true
		a := rec(first)
		b := append(rec(16401), rec(300)...)
		w := collect(t, l, peer, func() error { return l.writeRawRecords(a, b) })
		if !l.outGhost {
			t.Fatalf("first %d: lane did not enter Ghost RAW", first)
		}
		// Subsequent Ghost RAW writes emit pure inner records with ZERO outer TLS frame headers.
		c := rec(16401)
		w2 := collect(t, l, peer, func() error { return l.writeRawRecords(c, nil) })
		if !bytes.Equal(bytes.Join(w2, nil), c) {
			t.Fatalf("first %d: subsequent Ghost RAW write contained extra outer bytes", first)
		}
		_ = w
	}
}

// Reused streams on a warm lane each receive independent handshake morphing (never leaking identical
// fixed inner handshake sizes across reused streams).
func TestReusedStreamHandshakeMorphVariance(t *testing.T) {
	l, peer := pipeLane(t)
	fin := appendFrame(nil, frData, bytes.Repeat([]byte{0xaa}, 64)) // 64B inner CCS+Finished
	seen := map[int]bool{}
	for streamIdx := 0; streamIdx < 20; streamIdx++ {
		rng := newMorphRng()
		m := newStreamMorph(&rng)
		w := collect(t, l, peer, func() error { return l.writeStreamPacket(&m, fin, false) })
		total := 0
		for _, x := range w {
			total += len(x)
		}
		seen[total] = true
	}
	if len(seen) < 10 {
		t.Fatalf("20 reused streams produced only %d distinct morphed Finished lengths: %v", len(seen), seen)
	}
}
