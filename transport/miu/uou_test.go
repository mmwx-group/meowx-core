package miu

import (
	"bytes"
	"testing"
	"time"
)

func TestUoUFragments(t *testing.T) {
	offer := bytes.Repeat([]byte{7}, uouOfferSize)
	copy(offer, "UoU1")
	offer[44] = 8
	tx, reflected, err := uouKeys(offer, false)
	if err != nil {
		t.Fatal(err)
	}
	_, rx, err := uouKeys(offer, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	seal := func(p []byte) [][]byte {
		var frames [][]byte
		err := tx.send(p, func(frame []byte) error {
			if len(frame) > uouMax {
				t.Fatalf("oversized fragment %d", len(frame))
			}
			frames = append(frames, bytes.Clone(frame))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return frames
	}
	check := seal(nil)[0]
	if _, ok := reflected.open(check, now); ok {
		t.Fatal("reflected path check")
	}
	if x, ok := rx.open(check, now); !ok || len(x) != 0 {
		t.Fatal("path check")
	}
	missing := seal(make([]byte, 4609))
	if len(missing) != 4 {
		t.Fatalf("IPv4 4600: got %d fragments", len(missing))
	}
	if _, ok := rx.open(missing[0], now); ok {
		t.Fatal("released partial")
	}
	for _, size := range []int{1, uouPart, uouPart + 1, 4609, uouLimit} {
		want := make([]byte, size)
		for i := range want {
			want[i] = byte(i)
		}
		fragments := seal(want)
		bad := bytes.Clone(fragments[0])
		bad[uouHead] ^= 1
		if _, ok := rx.open(bad, now); ok {
			t.Fatal("tampered packet accepted")
		}
		for i := len(fragments) - 1; i >= 0; i-- {
			got, ok := rx.open(fragments[i], now)
			if ok != (i == 0) || ok && !bytes.Equal(got, want) {
				t.Fatalf("size %d index %d", size, i)
			}
			if _, ok := rx.open(fragments[i], now); ok {
				t.Fatal("duplicate")
			}
		}
	}
	now = now.Add(4 * time.Second)
	for _, p := range missing {
		if _, ok := rx.open(p, now); ok {
			t.Fatal("late fragment")
		}
	}
	for i := 0; i < 300; i++ {
		f := seal(make([]byte, 2000))
		if _, ok := rx.open(f[1], now); ok || len(rx.partial) > 8 {
			t.Fatal("partial limit")
		}
	}
	// Eight incomplete packets must not suppress all subsequent traffic.
	fresh := seal(make([]byte, 4609))
	for i, b := range fresh {
		x, ok := rx.open(b, now)
		if ok != (i == len(fresh)-1) || (ok && len(x) != 4609) || len(rx.partial) > 8 {
			t.Fatal("reassembly starvation")
		}
	}
	if _, ok := rx.open(check, now); ok {
		t.Fatal("stale check")
	}
	if tx.send(make([]byte, uouLimit+1), nil) == nil {
		t.Fatal("oversized datagram accepted")
	}
	tx.seq = ^uint64(0)
	if tx.send([]byte{1}, nil) == nil {
		t.Fatal("sequence wrapped")
	}
}

func TestUoUSingleLossAndParity(t *testing.T) {
	offer := bytes.Repeat([]byte{7}, uouOfferSize)
	copy(offer, "UoU2")
	offer[44] = 8
	tx, _, err := uouKeys(offer, false)
	if err != nil {
		t.Fatal(err)
	}
	_, rx, err := uouKeys(offer, true)
	if err != nil {
		t.Fatal(err)
	}
	tx.repair.Store(true)
	if err = tx.send(nil, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 3 * uouPart, 3*uouPart + 1, 4609, 4 * uouPart, 8 * uouPart, 8*uouPart + 1} {
		want := make([]byte, size)
		for i := range want {
			want[i] = byte(i * 31 % 251)
		}
		count := (size + uouPart - 1) / uouPart
		extra := 0
		if count >= 4 && count <= 8 {
			extra = 1
		}
		for lost := 0; lost <= count; lost++ {
			var frames [][]byte
			err = tx.send(want, func(b []byte) error { frames = append(frames, bytes.Clone(b)); return nil })
			if err != nil || len(frames) != count+extra {
				t.Fatalf("size=%d count=%d err=%v", size, len(frames), err)
			}
			replies := 0
			for j := len(frames) - 1; j >= 0; j-- {
				if j == lost {
					continue
				}
				if b, ok := rx.open(frames[j], time.Now()); ok {
					if !bytes.Equal(want, b) {
						t.Fatal("bad repair")
					}
					replies++
				}
			}
			if extra == 1 || lost == count {
				if replies != 1 {
					t.Fatalf("incomplete size=%d lost=%d", size, lost)
				}
				if lost < count {
					if _, ok := rx.open(frames[lost], time.Now()); ok {
						t.Fatal("duplicate delivery")
					}
				}
			} else if replies != 0 {
				t.Fatal("unexpected delivery")
			}
		}
	}
}
