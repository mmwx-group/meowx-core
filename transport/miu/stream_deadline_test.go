package miu

import (
	"errors"
	"io"
	"net"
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

type deadlineRecorder struct {
	net.Conn
	both, read, write []time.Time
}

func (c *deadlineRecorder) SetDeadline(t time.Time) error {
	c.both = append(c.both, t)
	return c.Conn.SetDeadline(t)
}
func (c *deadlineRecorder) SetReadDeadline(t time.Time) error {
	c.read = append(c.read, t)
	return c.Conn.SetReadDeadline(t)
}
func (c *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	c.write = append(c.write, t)
	return c.Conn.SetWriteDeadline(t)
}

func TestStreamCombinedDeadlineKeepsDirectionalOverrides(t *testing.T) {
	l, _ := pipeLane(t)
	rec := &deadlineRecorder{Conn: l.conn}
	l.conn = rec
	s := &stream{}
	s.lane.Store(l)
	both := time.Now().Add(time.Minute)
	read, write := both.Add(time.Second), both.Add(2*time.Second)
	if s.SetDeadline(both) != nil || s.rd != both || s.wd != both {
		t.Fatal("missing combined deadline")
	}
	if s.SetReadDeadline(read) != nil || s.wd != both || s.SetWriteDeadline(write) != nil || s.rd != read || s.wd != write {
		t.Fatal("one direction changed the other deadline")
	}
	if s.SetDeadline(time.Time{}) != nil || !s.rd.IsZero() || !s.wd.IsZero() {
		t.Fatal("combined reset left an old deadline")
	}
	if len(rec.both) != 2 || rec.both[0] != both || !rec.both[1].IsZero() ||
		len(rec.read) != 1 || rec.read[0] != read || len(rec.write) != 1 || rec.write[0] != write {
		t.Fatalf("unexpected socket calls: %+v", rec)
	}
}
