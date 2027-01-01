package miu

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

func TestStreamReadDeadlineResumesPartialData(t *testing.T) {
	frame := appendFrame(nil, frData, []byte("alive"))
	for _, tc := range []struct{ split, want int }{{1, 0}, {frameHead + 2, 2}} {
		split := tc.split
		l, peer := pipeLane(t)
		s := &stream{}
		s.downScan.dead = true
		s.lane.Store(l)
		go func() { _, _ = peer.Write(frame[:split]) }()
		if err := s.SetReadDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 5)
		n, err := io.ReadFull(s, buf)
		if !errors.Is(err, os.ErrDeadlineExceeded) || n != tc.want || l.closed.Load() {
			t.Fatalf("split=%d n=%d err=%v closed=%v", split, n, err, l.closed.Load())
		}
		if err = s.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = peer.Write(frame[split:]) }()
		if _, err = io.ReadFull(s, buf[n:]); err != nil || string(buf) != "alive" {
			t.Fatalf("split=%d resumed %q err=%v", split, buf, err)
		}
	}
}
