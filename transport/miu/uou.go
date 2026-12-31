package miu

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
	"sync/atomic"
	"time"
)

// UoU is negotiated on a dedicated authenticated TLS lane. Each direction
// owns a fresh AES-256-GCM key. Only the sender can allocate sequence numbers.
const (
	uouHybridPort = 0x5545
	uouPort       = 0x5544
	uouOfferSize  = 76
	uouMax        = 1200
	uouHead       = 20
	uouPart       = uouMax - uouHead - 16
	uouLimit      = 65535 + 261 // UoT address + length + payload
	uouParts      = (uouLimit + uouPart - 1) / uouPart
)

type uouKey struct {
	id uint64
	cipher.AEAD
}

type uouTX struct {
	uouKey
	seq    uint64
	repair atomic.Bool
	packet [uouMax]byte
	header [uouHead]byte
	parity []byte
}

type uouGroup struct {
	at          time.Time
	data        []byte
	mask        uint64
	count, last int
	parity      []byte
}

type uouRX struct {
	uouKey
	highest uint64
	seen    [256]uint64
	partial map[uint64]*uouGroup
}

func uouKeys(b []byte, server bool) (*uouTX, *uouRX, error) {
	if len(b) != uouOfferSize || (string(b[:4]) != "UoU1" && string(b[:4]) != "UoU2") {
		return nil, nil, errors.New("miu: invalid UoU offer")
	}
	makeKey := func(key []byte) (uouKey, error) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return uouKey{}, err
		}
		a, err := cipher.NewGCM(block)
		return uouKey{binary.BigEndian.Uint64(b[4:12]), a}, err
	}
	up, err := makeKey(b[12:44])
	if err != nil {
		return nil, nil, err
	}
	down, err := makeKey(b[44:])
	if err != nil {
		return nil, nil, err
	}
	if server {
		up, down = down, up
	}
	return &uouTX{uouKey: up}, &uouRX{uouKey: down, partial: make(map[uint64]*uouGroup)}, nil
}

// Capability bits are carried inside authenticated path tokens. An older
// agent echoes the request unchanged, so a plain echo never enables repair.
const (
	uouWant   = 0x80
	uouAccept = 0xc0
	uouParity = 0x8000
)

func repairable(count int) bool { return count >= 4 && count <= 8 }

// Sequence 1 remains the empty path check. Each repair packet has a
// distinct index and authenticates the true length of the last fragment.
func (t *uouTX) send(p []byte, write func([]byte) error) error {
	if len(p) > uouLimit || t.seq == ^uint64(0) || (t.seq == 0) != (len(p) == 0) {
		return errors.New("miu: invalid UoU datagram")
	}
	t.seq++
	count := (len(p) + uouPart - 1) / uouPart
	if count == 0 {
		count = 1
	}
	protect := repairable(count) && t.repair.Load()
	if protect && t.parity == nil {
		t.parity = make([]byte, uouPart)
	}
	parity := t.parity
	hdr := t.header[:]
	binary.BigEndian.PutUint64(hdr[:], t.id)
	binary.BigEndian.PutUint64(hdr[8:], t.seq)
	binary.BigEndian.PutUint16(hdr[18:], uint16(count))
	emit := func(idx int, b []byte) error {
		binary.BigEndian.PutUint16(hdr[16:], uint16(idx))
		copy(t.packet[:], hdr[:])
		wire := t.Seal(t.packet[:uouHead], hdr[8:], b, hdr[:])
		return write(wire)
	}
	last := len(p) - (count-1)*uouPart
	for i := 0; i < count; i++ {
		n := minInt(len(p), uouPart)
		if protect {
			if i == 0 {
				copy(parity[:], p[:n])
			} else {
				subtle.XORBytes(parity[:], parity[:], p[:n])
			}
		}
		if err := emit(i, p[:n]); err != nil {
			return err
		}
		p = p[n:]
	}
	if protect {
		// The original datagram is committed. A failed optional repair
		// must never cause a second application write.
		_ = emit(uouParity|last, parity[:])
	}
	return nil
}

func (r *uouRX) open(p []byte, now time.Time) ([]byte, bool) { return r.openInto(p, nil, now) }

// The hub transfers exclusive ownership, allowing in-place decryption.
// Multi-fragment groups copy directly into their final offsets.
func (r *uouRX) openInto(p, dst []byte, now time.Time) ([]byte, bool) {
	if len(p) < uouHead+16 || len(p) > uouMax || binary.BigEndian.Uint64(p) != r.id {
		return nil, false
	}
	seq := binary.BigEndian.Uint64(p[8:])
	idx, count := int(binary.BigEndian.Uint16(p[16:])), int(binary.BigEndian.Uint16(p[18:]))
	parity := idx&uouParity != 0
	tail := idx &^ uouParity
	if seq == 0 || (seq <= r.highest && r.highest-seq >= 256) || count == 0 || count > uouParts {
		return nil, false
	}
	if parity {
		if !repairable(count) || tail < 1 || tail > uouPart || len(p) != uouMax {
			return nil, false
		}
	} else if idx >= count {
		return nil, false
	}
	slot := seq % 256
	seen := r.seen[slot] == seq
	if seen && (count == 1 || r.partial[seq] == nil) {
		return nil, false
	}
	plain, err := r.Open(dst, p[8:uouHead], p[uouHead:], p[:uouHead])
	if err != nil || (seq == 1) != (len(plain) == 0) || (!parity && (idx+1 < count && len(plain) != uouPart || idx*uouPart+len(plain) > uouLimit)) {
		return nil, false
	}
	if seq > r.highest {
		r.highest = seq
	}
	if count == 1 {
		r.seen[slot] = seq
		return plain, true
	}
	if !seen {
		if len(r.partial) >= 8 {
			oldest := seq
			for k, g := range r.partial {
				if r.highest-k >= 256 || now.Sub(g.at) >= 3*time.Second {
					delete(r.partial, k)
				} else if k < oldest {
					oldest = k
				}
			}
			if len(r.partial) >= 8 {
				if oldest == seq {
					return nil, false
				}
				delete(r.partial, oldest)
			}
		}
		r.seen[slot] = seq
		r.partial[seq] = &uouGroup{at: now, data: make([]byte, count*uouPart), count: count}
	}
	g := r.partial[seq]
	if g == nil || g.count != count {
		return nil, false
	}
	if now.Sub(g.at) >= 3*time.Second {
		delete(r.partial, seq)
		return nil, false
	}
	if parity {
		if g.parity != nil || (g.last != 0 && g.last != tail) {
			return nil, false
		}
		g.parity = append([]byte(nil), plain...)
		g.last = tail
	} else {
		bit := uint64(1) << idx
		if g.mask&bit != 0 {
			return nil, false
		}
		if idx == count-1 {
			if g.last != 0 && g.last != len(plain) {
				return nil, false
			}
			g.last = len(plain)
		}
		copy(g.data[idx*uouPart:], plain)
		g.mask |= bit
	}
	absent := (uint64(1)<<count - 1) &^ g.mask
	if absent != 0 {
		if g.parity == nil || absent&(absent-1) != 0 {
			return nil, false
		}
		missing := bits.TrailingZeros64(absent)
		dst := g.data[missing*uouPart : (missing+1)*uouPart]
		copy(dst, g.parity)
		for i := 0; i < count; i++ {
			if i != missing {
				subtle.XORBytes(dst, dst, g.data[i*uouPart:(i+1)*uouPart])
			}
		}
	}
	delete(r.partial, seq)
	return g.data[:(count-1)*uouPart+g.last], true
}
