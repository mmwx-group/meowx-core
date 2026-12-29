package outbound

import (
	"errors"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/common/net/deadline"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Mieru v3 的 PacketUnderlay 每次读一个最多 1500 字节的报文，解码后才读下一个。
// 内核可能限制 SO_RCVBUF，单独收包以吸收短时积压。队列满时停止预读，不挤掉队尾。
const mieruReceiveQueue = 512

type mieruDatagram struct {
	data [1500]byte
	n    int
	addr net.Addr
}

var mieruDatagrams = sync.Pool{New: func() any { return new(mieruDatagram) }}

type mieruUDPConn struct {
	net.PacketConn
	queue    chan *mieruDatagram
	done     chan struct{}
	once     sync.Once
	deadline deadline.PipeDeadline
	readErr  error // 仅在队列关闭且读空后读取
}

func newMieruUDPConn(udp *net.UDPConn) *mieruUDPConn {
	_ = udp.SetReadBuffer(2 << 20) // 只请求套接字缓冲，系统可按上限截断。
	c := &mieruUDPConn{
		PacketConn: udp,
		queue:      make(chan *mieruDatagram, mieruReceiveQueue),
		done:       make(chan struct{}),
		deadline:   deadline.MakePipeDeadline(),
	}
	go c.receive()
	return c
}

func (c *mieruUDPConn) receive() {
	defer close(c.queue)
	if runtime.GOOS == "linux" {
		err := c.receiveBatch()
		if !errors.Is(err, syscall.ENOSYS) && !errors.Is(err, syscall.EOPNOTSUPP) {
			c.readErr = err
			return
		}
	}
	for {
		p := mieruDatagrams.Get().(*mieruDatagram)
		var err error
		p.n, p.addr, err = c.PacketConn.ReadFrom(p.data[:])
		if err != nil {
			mieruDatagrams.Put(p)
			c.readErr = err
			return
		}
		if !c.put(p) {
			return
		}
	}
}

func (c *mieruUDPConn) put(p *mieruDatagram) bool {
	select {
	case c.queue <- p:
		return true
	case <-c.done:
		mieruDatagrams.Put(p)
		return false
	}
}

// Linux 用 recvmmsg 一次取走已到达的报文，不等待凑满一批。
func (c *mieruUDPConn) receiveBatch() error {
	var read func([]ipv4.Message, int) (int, error)
	if c.LocalAddr().(*net.UDPAddr).IP.To4() != nil {
		read = ipv4.NewPacketConn(c.PacketConn).ReadBatch
	} else {
		read = ipv6.NewPacketConn(c.PacketConn).ReadBatch
	}
	const batch = 16
	var slots [batch]*mieruDatagram
	var msgs [batch]ipv4.Message
	for i := range msgs {
		msgs[i].Buffers = make([][]byte, 1)
	}
	defer func() {
		for _, p := range slots {
			if p != nil {
				mieruDatagrams.Put(p)
			}
		}
	}()
	// 入队后缓冲归读端所有，只补上轮交出的槽位。
	for n := batch; ; {
		for i := 0; i < n; i++ {
			p := mieruDatagrams.Get().(*mieruDatagram)
			slots[i] = p
			msgs[i].Buffers[0] = p.data[:]
			msgs[i].Addr = nil
		}
		var err error
		n, err = read(msgs[:], 0)
		for i := 0; i < n; i++ {
			p := slots[i]
			p.addr, p.n = msgs[i].Addr, msgs[i].N
			slots[i] = nil
			if !c.put(p) {
				return net.ErrClosed
			}
		}
		if err != nil {
			return err
		}
	}
}

func (c *mieruUDPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	timeout := c.deadline.Wait()
	// 已过期的读不能消耗积压的报文，重设期限后仍可继续读取。
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	case p, ok := <-c.queue:
		if !ok {
			if c.readErr != nil {
				return 0, nil, c.readErr
			}
			return 0, nil, net.ErrClosed
		}
		n := copy(b, p.data[:p.n])
		addr := p.addr
		p.addr = nil
		mieruDatagrams.Put(p)
		return n, addr, nil
	}
}

// 读期限只作用于调用方。Mieru 关闭时用立即到期的读唤醒事件循环，仍需发送关闭应答。
func (c *mieruUDPConn) SetReadDeadline(t time.Time) error {
	select {
	case <-c.done:
		return net.ErrClosed
	default:
		c.deadline.Set(t)
		return nil
	}
}

func (c *mieruUDPConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *mieruUDPConn) Close() (err error) {
	c.once.Do(func() {
		close(c.done)
		err = c.PacketConn.Close()
		c.deadline.Set(time.Time{})
		for p := range c.queue {
			mieruDatagrams.Put(p)
		}
	})
	return
}
