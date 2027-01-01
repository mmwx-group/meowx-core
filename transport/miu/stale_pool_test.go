package miu

import (
	"testing"
	"time"
)

func TestDiscardIdleAfterUnansweredReuse(t *testing.T) {
	c := &Client{cfg: ClientConfig{LaneIdle: time.Minute, MaxIdle: maxIdleLanes}, network: 2}
	defer c.Close()
	active, _ := pipeLane(t)
	old, _ := pipeLane(t)
	newer, _ := pipeLane(t)
	for _, l := range []*lane{active, old, newer} {
		l.network = 2
		l.maxLife = time.Hour
	}
	c.put(old, false)
	c.put(newer, false)
	c.idle[0].since = time.Now().Add(-3 * time.Second)
	s := &stream{c: c, replayable: true, reusedAt: time.Now().Add(-2 * time.Second)}
	s.lane.Store(active)
	s.discardUnansweredPeers(active)
	s.upBytes.Store(10)
	s.seenDown.Store(true)
	s.discardUnansweredPeers(active)
	s.seenDown.Store(false)
	c.discardIdleBefore(1, time.Now())
	if old.closed.Load() {
		t.Fatal("idle lanes evicted by untouched stream, active stream or stale network")
	}
	s.discardUnansweredPeers(active)
	if !old.closed.Load() || newer.closed.Load() || active.closed.Load() || len(c.idle) != 1 {
		t.Fatal("expected only old idle sibling to close")
	}
}
