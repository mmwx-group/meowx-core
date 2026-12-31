package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// No network I/O. A returns in 20 ms. AAAA is either pending, absent,
// or explicitly unavailable. Use the unmodified production selection logic.
func TestMiuFamilyBudget(t *testing.T) {
	v4, v6 := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")
	for _, c := range []struct {
		name               string
		pref               int
		single, fail, wait bool
	}{
		{"dual-no-preference", 0, false, false, false},
		{"dual-prefer-v4", 4, false, false, false},
		{"dual-prefer-v6-pending", 6, false, false, true},
		{"dual-prefer-v6-rejected", 6, false, true, false},
		{"ipv4-only-prefer-v6", 6, true, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			ips := []netip.Addr{v4, v6}
			if c.single {
				ips = ips[:1]
			}
			fn := func(ctx context.Context, _ string, addrs []netip.Addr, _ string, _ option) (net.Conn, error) {
				if addrs[0].Is6() {
					if c.fail {
						return nil, errors.New("mock family failure")
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				time.Sleep(20 * time.Millisecond)
				left, right := net.Pipe()
				right.Close()
				return left, nil
			}
			start := time.Now()
			conn, err := dualStackDialContext(ctx, fn, "tcp", ips, "443", option{prefer: c.pref, familyWait: 40 * time.Millisecond})
			elapsed := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			t.Logf("family choice %.3f ms", elapsed.Seconds()*1000)
			if elapsed > 230*time.Millisecond || c.wait && elapsed < 35*time.Millisecond {
				t.Fatal("unexpected family selection time")
			}
		})
	}
}

func TestMiuFamilyPendingAndPreferred(t *testing.T) {
	for _, pref := range []int{4, 6} {
		for _, delay := range []time.Duration{12 * time.Millisecond, 90 * time.Millisecond} {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			ips := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}
			primary, pr := net.Pipe()
			backup, br := net.Pipe()
			fn := func(ctx context.Context, _ string, addrs []netip.Addr, _ string, _ option) (net.Conn, error) {
				if addrs[0].Is6() == (pref == 6) {
					if delay < 40*time.Millisecond {
						time.Sleep(delay)
						return primary, nil
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				if delay > 40*time.Millisecond {
					time.Sleep(delay)
				}
				return backup, nil
			}
			start := time.Now()
			opt := applyOptions(WithFamilyWait(40 * time.Millisecond))
			opt.prefer = pref
			conn, err := dualStackDialContext(ctx, fn, "tcp", ips, "443", opt)
			cancel()
			if err != nil || (conn == primary) != (delay < 40*time.Millisecond) || time.Since(start) > 230*time.Millisecond {
				t.Fatalf("pref %d delay %s: %v", pref, delay, err)
			}
			conn.Close()
			pr.Close()
			br.Close()
			primary.Close()
			backup.Close()
		}
	}
}
