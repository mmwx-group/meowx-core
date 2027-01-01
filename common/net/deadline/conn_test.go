package deadline

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/metacubex/sing/common/buf"
)

func TestNativeDeadlineOnlyOnExplicitReadDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		wrap   func(net.Conn) *Conn
		native bool
	}{{"generic", NewConn, false}, {"native", NewConnWithNativeReadDeadline, true}} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			c := tc.wrap(a)
			if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if c.disablePipe.Load() {
				t.Fatal("combined deadline changed the read path")
			}
			if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if c.disablePipe.Load() != tc.native {
				t.Fatal("unexpected read path")
			}
			var data [1]byte
			if _, err := c.Read(data[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expired deadline: %v", err)
			}
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = b.Write([]byte{42}) }()
			if _, err := io.ReadFull(c, data[:]); err != nil || data[0] != 42 {
				t.Fatalf("resumed read: %v, %v", data, err)
			}
		})
	}
}

type immediateReadConn struct{ net.Conn }

func (immediateReadConn) Read(buf []byte) (int, error)    { buf[0] = 1; return 1, nil }
func (immediateReadConn) SetReadDeadline(time.Time) error { return nil }

// The one byte reply makes the cost of preparing a full caller-sized
// buffer visible without mixing it with network or TLS processing.
func BenchmarkExplicitReadDeadline(b *testing.B) {
	for _, tc := range []struct {
		name string
		wrap func(net.Conn) *Conn
	}{{"generic", NewConn}, {"native", NewConnWithNativeReadDeadline}} {
		b.Run(tc.name, func(b *testing.B) {
			c := tc.wrap(immediateReadConn{})
			if err := c.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
				b.Fatal(err)
			}
			defer c.SetReadDeadline(time.Time{})
			scratch := make([]byte, 32*1024)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				n, err := c.Read(scratch)
				if n != 1 || err != nil {
					b.Fatal(n, err)
				}
			}
		})
	}
}

func TestNativeDeadlineCombinedReadBufferResume(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := NewConnWithNativeReadDeadline(a)
	if !c.ReaderReplaceable() {
		t.Fatal("native reader held a cache before its first read")
	}
	buffer := buf.NewSize(8)
	defer buffer.Release()
	if err := c.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := c.ReadBuffer(buffer); !errors.Is(err, os.ErrDeadlineExceeded) || buffer.Len() != 0 {
		t.Fatalf("expired combined read: %v", err)
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() { defer b.Close(); _, _ = b.Write([]byte("resumed")) }()
	if err := c.ReadBuffer(buffer); err != nil || string(buffer.Bytes()) != "resumed" || !c.ReaderReplaceable() {
		t.Fatalf("resumed: %q, %v", buffer.Bytes(), err)
	}
}

func (immediateReadConn) SetDeadline(time.Time) error { return nil }

func BenchmarkCombinedDeadline(b *testing.B) {
	c := NewConnWithNativeReadDeadline(immediateReadConn{})
	if err := c.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		b.Fatal(err)
	}
	scratch := make([]byte, 32*1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if n, err := c.Read(scratch); n != 1 || err != nil {
			b.Fatal(n, err)
		}
	}
}
