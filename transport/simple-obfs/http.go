package obfs

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"

	"github.com/metacubex/mihomo/common/pool"

	"github.com/metacubex/http"
	"github.com/metacubex/randv2"
)

// HTTPObfs is shadowsocks http simple-obfs implementation
type HTTPObfs struct {
	net.Conn
	host          string
	port          string
	buf           []byte
	offset        int
	readErr       error
	firstRequest  bool
	firstResponse bool
}

func (ho *HTTPObfs) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if ho.firstResponse {
		buf := pool.Get(pool.RelayBufferSize)
		start, end, err := readResponseHeader(ho.Conn, buf)
		if start == 0 {
			pool.Put(buf)
			return 0, err
		}
		ho.firstResponse = false
		if start == end {
			pool.Put(buf)
			if err != nil {
				return 0, err
			}
			return ho.Conn.Read(b)
		}
		ho.buf, ho.offset, ho.readErr = buf[:end], start, err
	}
	if ho.buf != nil {
		n := copy(b, ho.buf[ho.offset:])
		ho.offset += n
		if ho.offset == len(ho.buf) {
			pool.Put(ho.buf)
			ho.buf = nil
			return n, ho.readErr
		}
		return n, nil
	}
	return ho.Conn.Read(b)
}

// Keep the original header bound and any payload returned with the delimiter.
// A zero start means that no complete header was received.
func readResponseHeader(r io.Reader, buf []byte) (start, end int, err error) {
	const delimiter = "\r\n\r\n"
	scan := 0
	for end < len(buf) {
		n, readErr := r.Read(buf[end:])
		end += n
		if i := bytes.Index(buf[scan:end], []byte(delimiter)); i >= 0 {
			return scan + i + len(delimiter), end, readErr
		}
		if readErr != nil {
			return 0, end, readErr
		}
		if n == 0 {
			return 0, end, io.ErrNoProgress
		}
		// Only a prefix of the delimiter can straddle the next read.
		if end >= len(delimiter) {
			scan = end - len(delimiter) + 1
		}
	}
	return 0, end, io.ErrShortBuffer
}

func (ho *HTTPObfs) Write(b []byte) (int, error) {
	if ho.firstRequest {
		randBytes := make([]byte, 16)
		rand.Read(randBytes)
		req, err := http.NewRequest("GET", fmt.Sprintf("http://%s/", ho.host), bytes.NewBuffer(b[:]))
		if err != nil {
			return 0, err
		}
		req.Header.Set("User-Agent", fmt.Sprintf("curl/7.%d.%d", randv2.IntN(54), randv2.IntN(2)))
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "Upgrade")
		req.Host = ho.host
		if ho.port != "80" {
			req.Host = fmt.Sprintf("%s:%s", ho.host, ho.port)
		}
		req.Header.Set("Sec-WebSocket-Key", base64.URLEncoding.EncodeToString(randBytes))
		req.ContentLength = int64(len(b))
		err = req.Write(ho.Conn)
		ho.firstRequest = false
		return len(b), err
	}
	return ho.Conn.Write(b)
}

// NewHTTPObfs return a HTTPObfs
func NewHTTPObfs(conn net.Conn, host string, port string) net.Conn {
	return &HTTPObfs{
		Conn:          conn,
		firstRequest:  true,
		firstResponse: true,
		host:          host,
		port:          port,
	}
}
