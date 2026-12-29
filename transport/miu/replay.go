package miu

import (
	"sync"
	"time"
)

const (
	replayShards      = 16
	replayGenTTL      = 180 * time.Second
	replayMaxPerShard = 2048 // 16 * 2048 = 32768 unique nonces per generation (~1.5 MiB bounded)
)

type replayShard struct {
	mu      sync.Mutex
	curr    map[[authNonceLen]byte]struct{}
	prev    map[[authNonceLen]byte]struct{}
	rotated time.Time
}

// nonceReplayFilter is a bounded, sharded 2-generation sliding filter rejecting replayed ClientHello
// nonces in O(1) time with minimal lock contention across concurrent accept goroutines.
type nonceReplayFilter struct {
	shards [replayShards]replayShard
}

func newNonceReplayFilter() *nonceReplayFilter {
	now := time.Now()
	f := &nonceReplayFilter{}
	for i := range f.shards {
		f.shards[i].curr = make(map[[authNonceLen]byte]struct{})
		f.shards[i].prev = make(map[[authNonceLen]byte]struct{})
		f.shards[i].rotated = now
	}
	return f
}

// seenOrAdd reports whether nonce was already accepted within the active sliding window (180..360s);
// when unseen, it records nonce atomically and returns false.
func (f *nonceReplayFilter) seenOrAdd(nonce [authNonceLen]byte) bool {
	sh := &f.shards[nonce[0]&(replayShards-1)]
	now := time.Now()
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if now.Sub(sh.rotated) >= replayGenTTL || len(sh.curr) >= replayMaxPerShard {
		sh.prev = sh.curr
		sh.curr = make(map[[authNonceLen]byte]struct{})
		sh.rotated = now
	}
	if _, dup := sh.curr[nonce]; dup {
		return true
	}
	if _, dup := sh.prev[nonce]; dup {
		return true
	}
	sh.curr[nonce] = struct{}{}
	return false
}
