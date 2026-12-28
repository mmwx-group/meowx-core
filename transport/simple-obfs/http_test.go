package obfs

import (
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/metacubex/mihomo/common/pool"
)

type responseConn struct {
	net.Conn
	r io.Reader
}

func (c responseConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func TestHTTPObfsFirstResponse(t *testing.T) {
	const head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n"
	const body = "\x00a\r\n\r\nbc\xff"
	for _, tc := range []struct {
		name string
		wire io.Reader
	}{
		{"combined", strings.NewReader(head + body)},
		{"split-terminator", io.MultiReader(strings.NewReader(head[:len(head)-2]), strings.NewReader("\r\n"+body))},
		{"one-byte", iotest.OneByteReader(strings.NewReader(head + body))},
		{"header-alone", io.MultiReader(strings.NewReader(head), strings.NewReader(body))},
		{"data-with-EOF", iotest.DataErrReader(strings.NewReader(head + body))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewHTTPObfs(responseConn{r: tc.wire}, "xwan.test", "80")
			var got []byte
			var buf [3]byte
			for {
				n, err := c.Read(buf[:])
				got = append(got, buf[:n]...)
				if err == io.EOF {
					break
				}
				if err != nil || n == 0 || len(got) > len(body) {
					t.Fatalf("unexpected read n=%d err=%v after %d bytes", n, err, len(got))
				}
			}
			if string(got) != body {
				t.Fatalf("received %d of %d payload bytes", len(got), len(body))
			}
		})
	}
}

func TestHTTPObfsHeaderLimit(t *testing.T) {
	wire := strings.NewReader(strings.Repeat("a", pool.RelayBufferSize) + "\r\n\r\nbody")
	c := NewHTTPObfs(responseConn{r: wire}, "xwan.test", "80")
	var buf [1]byte
	if n, err := c.Read(buf[:]); n != 0 || err == nil || wire.Len() != 8 {
		t.Fatalf("unbounded header read n=%d err=%v left=%d", n, err, wire.Len())
	}
}
