package miu

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// UoU2 is an upgrade of a live UoT association. The stream is ready before
// any UDP work. There is exactly one writer for each application datagram.
type hybridConn struct {
	client  *Client
	ctx     context.Context
	stop    context.CancelFunc
	writes  sync.Mutex
	mu      sync.Mutex
	current *hybridPath
	rd, wd  time.Time
	wake    chan struct{}
	replies chan []byte
}

type hybridPath struct {
	parent      *hybridConn
	l           *lane
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	sendMu      sync.Mutex
	sock        net.Conn
	tx          *uouTX
	ack, active time.Time
	count       uint64
	sent        [8]time.Time
	valid       time.Duration
}

func newHybridConn(c *Client) *hybridConn {
	ctx, stop := context.WithCancel(context.Background())
	return &hybridConn{client: c, ctx: ctx, stop: stop, wake: make(chan struct{}), replies: make(chan []byte, 128)}
}

func (p *hybridPath) close() {
	p.cancel()
	p.l.close()
	p.mu.Lock()
	if p.sock != nil {
		_ = p.sock.Close()
	}
	p.mu.Unlock()
}

func (c *hybridConn) Close() error {
	c.stop()
	c.mu.Lock()
	p := c.current
	c.mu.Unlock()
	if p != nil {
		p.close()
	}
	return nil
}

func (c *hybridConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != nil {
		return c.current.l.conn.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (c *hybridConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *hybridConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}
	c.rd = t
	close(c.wake)
	c.wake = make(chan struct{})
	return nil
}

func (c *hybridConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}
	c.wd = t
	if p := c.current; p != nil && p.ctx.Err() == nil {
		_ = p.l.conn.SetWriteDeadline(t)
		p.mu.Lock()
		if p.sock != nil {
			_ = p.sock.SetWriteDeadline(t)
		}
		p.mu.Unlock()
	}
	return nil
}

func (c *hybridConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		rd, wake := c.rd, c.wake
		c.mu.Unlock()
		if c.ctx.Err() != nil {
			return 0, nil, net.ErrClosed
		}
		var expiry <-chan time.Time
		var timer *time.Timer
		if !rd.IsZero() {
			if time.Until(rd) <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(rd))
			expiry = timer.C
		}
		var b []byte
		select {
		case b = <-c.replies:
		case <-wake:
		case <-expiry:
		case <-c.ctx.Done():
		}
		if timer != nil {
			timer.Stop()
		}
		if b != nil {
			host, port, data, n, err := parseUoTPacket(b, true)
			if err == nil && n == len(b) {
				return copy(buf, data), packetAddr(host, port), nil
			}
		}
	}
}

func (c *hybridConn) WriteTo(data []byte, a net.Addr) (int, error) {
	host, port, err := splitHostPort(a.String())
	if err != nil {
		return 0, err
	}
	pkt, err := appendUoTPacket(nil, host, port, data)
	if err != nil {
		return 0, err
	}
	c.writes.Lock()
	defer c.writes.Unlock()
	c.mu.Lock()
	p, wd := c.current, c.wd
	c.mu.Unlock()
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if !wd.IsZero() && time.Until(wd) <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	var frames []byte
	if p == nil || p.ctx.Err() != nil {
		c.client.mu.Lock()
		closed := c.client.closed
		c.client.mu.Unlock()
		if closed {
			return 0, ErrClientClosed
		}
		until := time.Now().Add(defaultDialTimeout)
		if !wd.IsZero() && wd.Before(until) {
			until = wd
		}
		ctx, cancel := context.WithDeadline(c.ctx, until)
		l, err := c.client.dial(ctx)
		cancel()
		if c.ctx.Err() != nil {
			if l != nil {
				l.close()
			}
			return 0, net.ErrClosed
		}
		if err != nil {
			return 0, err
		}
		path, stop := context.WithCancel(c.ctx)
		p = &hybridPath{parent: c, l: l, ctx: path, cancel: stop}
		c.mu.Lock()
		if c.ctx.Err() != nil {
			c.mu.Unlock()
			p.close()
			return 0, net.ErrClosed
		}
		c.current = p
		_ = l.conn.SetWriteDeadline(c.wd)
		c.mu.Unlock()
		version, ok := tlsConnVersion(l.conn)
		var opt uint16
		if ok && version == tls.VersionTLS13 {
			opt = uouHybridPort
		}
		addr, _ := socksAddr.append(nil, uotMagicDomain, opt)
		req, _ := socksAddr.append([]byte{0}, host, port)
		frames = appendFrame(appendFrame(nil, frOpen, addr), frData, req)
		go p.receive(opt != 0)
	}
	p.mu.Lock()
	p.active = time.Now()
	if len(frames) == 0 && p.sock != nil && time.Since(p.ack) < p.valid {
		socket, tx := p.sock, p.tx
		p.mu.Unlock()
		if err = p.send(socket, tx, pkt); err != nil {
			return 0, err
		}
		return len(data), nil
	}
	p.mu.Unlock()
	if err := p.l.writeUnshaped(appendData(frames, pkt)); err != nil {
		p.close()
		return 0, err
	}
	return len(data), nil
}

// Reads span frame boundaries. Old peers start with an ordinary UoT
// address (0, 1 or 2), so capability discovery never delays their reply.
func (p *hybridPath) Read(b []byte) (int, error) {
	for !p.l.pending() {
		k, v, err := p.l.next()
		if err != nil {
			return 0, err
		}
		if k == frData {
			continue
		}
		if err = p.l.control(k, v); err != nil {
			return 0, err
		}
	}
	return p.l.readPayload(b)
}

func (p *hybridPath) receive(allow bool) {
	defer p.close()
	r := bufio.NewReader(p)
	b, err := r.Peek(1)
	if err != nil {
		return
	}
	if allow && b[0] == 'U' {
		var offer [uouOfferSize]byte
		if _, err = io.ReadFull(r, offer[:]); err != nil || string(offer[:4]) != "UoU2" {
			return
		}
		go p.native(offer)
	}
	for {
		h, port, err := uotAddr.read(r)
		if err != nil {
			return
		}
		var n [2]byte
		if _, err = io.ReadFull(r, n[:]); err != nil {
			return
		}
		pkt, err := uotAddr.append(nil, h, port)
		if err != nil {
			return
		}
		pkt = append(pkt, n[:]...)
		start := len(pkt)
		pkt = append(pkt, make([]byte, int(binary.BigEndian.Uint16(n[:])))...)
		if _, err = io.ReadFull(r, pkt[start:]); err != nil {
			return
		}
		select {
		case p.parent.replies <- pkt:
		case <-p.ctx.Done():
			return
		}
	}
}

// Never hold the state lock over a socket write. Close and deadline
// changes must be able to interrupt a blocked sender.
func (p *hybridPath) send(socket net.Conn, tx *uouTX, data []byte) error {
	p.sendMu.Lock()
	err := tx.send(data, func(b []byte) error {
		n, err := socket.Write(b)
		if err == nil && n != len(b) {
			return io.ErrShortWrite
		}
		return err
	})
	p.sendMu.Unlock()
	if err != nil {
		p.mu.Lock()
		if p.sock == socket {
			p.ack = time.Time{}
		}
		p.mu.Unlock()
	}
	return err
}

func (p *hybridPath) native(offer [uouOfferSize]byte) {
	tx, rx, err := uouKeys(offer[:], false)
	if err != nil {
		return
	}
	// A socket failure is local to UDP. Keep the same sequence space and
	// replay window when establishing a new socket for this association.
	for p.ctx.Err() == nil {
		p.mu.Lock()
		active := time.Since(p.active) < 2*time.Second
		p.mu.Unlock()
		if active {
			socket, err := p.parent.client.cfg.DialUDP(p.ctx, "udp", p.l.conn.RemoteAddr().String())
			if err == nil {
				p.readNative(socket, tx, rx)
			}
		}
		select {
		case <-p.ctx.Done():
			return
		case <-time.After(600 * time.Millisecond):
		}
	}
}

func (p *hybridPath) readNative(socket net.Conn, tx *uouTX, rx *uouRX) {
	defer socket.Close()
	p.parent.mu.Lock()
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		p.parent.mu.Unlock()
		return
	}
	p.sock = socket
	p.tx = tx
	_ = socket.SetWriteDeadline(p.parent.wd)
	p.mu.Unlock()
	p.parent.mu.Unlock()
	defer func() { p.mu.Lock(); p.sock = nil; p.ack = time.Time{}; p.mu.Unlock() }()
	go p.probe(socket)
	var b [uouMax + 1]byte
	for p.ctx.Err() == nil {
		n, err := socket.Read(b[:])
		if err != nil {
			return
		}
		now := time.Now()
		d, ok := rx.open(b[:n], now)
		if !ok {
			continue
		}
		if len(d) == 0 || len(d) == 9 && d[0] >= 0xfe {
			var id uint64
			if len(d) > 0 {
				id = binary.BigEndian.Uint64(d[1:]) & ((1 << 62) - 1)
			}
			p.mu.Lock()
			p.confirm(id, now)
			if len(d) == 9 && d[1]&uouAccept == uouAccept && p.ack == now {
				tx.repair.Store(true)
			}
			p.mu.Unlock()
			continue
		}
		select {
		case p.parent.replies <- d:
		default:
		}
	}
}

// Three probe intervals plus measured round-trip jitter allowance.
// Call with p.mu held. Expired tokens must never promote a dead path.
func (p *hybridPath) confirm(id uint64, now time.Time) {
	if id >= p.count || p.count-id > uint64(len(p.sent)) {
		return
	}
	rtt := now.Sub(p.sent[id%8])
	if rtt < 0 || rtt >= 800*time.Millisecond {
		return
	}
	p.valid = 360*time.Millisecond + 2*rtt
	if p.valid > 800*time.Millisecond {
		p.valid = 800 * time.Millisecond
	}
	p.ack = now
}

func (p *hybridPath) probe(socket net.Conn) {
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	for {
		p.mu.Lock()
		if p.sock != socket {
			p.mu.Unlock()
			return
		}
		now := time.Now()
		if now.Sub(p.active) < 2*time.Second {
			var msg []byte
			if p.count != 0 {
				msg = make([]byte, 9)
				msg[0] = 0xff
				if now.Sub(p.ack) < p.valid {
					msg[0] = 0xfe
				}
				binary.BigEndian.PutUint64(msg[1:], p.count)
				msg[1] |= uouWant
			}
			p.sent[p.count%8] = now
			p.count++
			tx := p.tx
			p.mu.Unlock()
			_ = p.send(socket, tx, msg)
		} else {
			p.mu.Unlock()
		}
		select {
		case <-ticker.C:
		case <-p.ctx.Done():
			return
		}
	}
}
