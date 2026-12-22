// Snell v6 as a plain record-layer connection.
//
// Upstream mihomo grew its own Snell v6 (StreamConnV6 / ServerStreamConnV6,
// used by the Snell inbound) after this fork had ported one for the outbound.
// The two were written from the same reference and speak the same bytes, so
// the fork keeps a single record layer (v6_record.go, v6_profile.go) and this
// file only gives it the shape upstream's shared request/reply layer expects:
// a net.Conn whose Read returns record payloads, whose empty Write sends the
// end-of-stream record, and which can frame a datagram as exactly one record.

package snell

import (
	"fmt"
	"net"
	"sync"
)

const (
	// The official server rejects pre-shared keys outside this range.
	V6MinPSKLength = 12
	V6MaxPSKLength = 255
)

// ValidateV6PSK reports whether psk is acceptable to the official server.
func ValidateV6PSK(psk []byte) error {
	if len(psk) < V6MinPSKLength || len(psk) > V6MaxPSKLength {
		return fmt.Errorf("snell v6 psk length must be between %d and %d bytes", V6MinPSKLength, V6MaxPSKLength)
	}
	return nil
}

// v6StreamConn is one end of a v6 connection below the request/reply layer.
// Both directions are set up lazily: the reader learns the salt from the
// peer's first record and the writer picks its own on the first write.
//
// Read reports the end-of-stream record as shadowaead.ErrZeroChunk, the same
// way the v4 connection does.
type v6StreamConn struct {
	net.Conn
	psk     []byte
	mode    V6Mode
	profile *v6Profile

	readAccess sync.Mutex
	reader     *v6RecordReader

	writeAccess sync.Mutex
	writer      v6RecordWriter
}

func newV6StreamConn(conn net.Conn, psk []byte, mode V6Mode) *v6StreamConn {
	c := &v6StreamConn{Conn: conn, psk: psk, mode: mode}
	if mode == V6ModeDefault {
		c.profile = newV6Profile(psk)
	}
	return c
}

func (c *v6StreamConn) Read(b []byte) (int, error) {
	c.readAccess.Lock()
	defer c.readAccess.Unlock()

	if c.reader == nil {
		c.reader = newV6RecordReader(c.Conn, c.mode, c.psk, c.profile)
	}
	return c.reader.Read(b)
}

// initWriter must be called with writeAccess held.
func (c *v6StreamConn) initWriter() error {
	if c.writer != nil {
		return nil
	}
	writer, err := newV6RecordWriter(c.Conn, c.mode, c.psk, c.profile)
	if err != nil {
		return err
	}
	c.writer = writer
	return nil
}

// Write sends b as stream data. An empty b sends the end-of-stream record,
// which is how the request/reply layer half-closes a reusable connection.
func (c *v6StreamConn) Write(b []byte) (int, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()

	if err := c.initWriter(); err != nil {
		return 0, err
	}
	if len(b) == 0 {
		return 0, c.writer.writeZeroChunk()
	}
	return c.writer.Write(b)
}

// WritePacketFrame sends b as exactly one record.
func (c *v6StreamConn) WritePacketFrame(b []byte) (int, error) {
	if len(b) > v6MaxPayload {
		return 0, errV6PayloadTooLarge
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()

	if err := c.initWriter(); err != nil {
		return 0, err
	}
	if err := c.writer.writePacket(b); err != nil {
		return 0, err
	}
	return len(b), nil
}
