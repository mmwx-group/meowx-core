package outbound

import (
	"bytes"
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

func mieruLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	return u
}

func waitMieruPacket(t *testing.T, c *mieruUDPConn, depth int) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for len(c.queue) != depth {
		if time.Now().After(until) {
			t.Fatalf("queue contains %d packets, want %d", len(c.queue), depth)
		}
		runtime.Gosched()
	}
}

func TestMieruUDPDeadlineAndTail(t *testing.T) {
	u, tx := mieruLoopback(t), mieruLoopback(t)
	c := newMieruUDPConn(u)
	defer c.Close()
	tail := []byte("last datagram")
	if _, err := tx.WriteTo(tail, c.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitMieruPacket(t, c, 1)
	if err := c.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	var b [64]byte
	if n, _, err := c.ReadFrom(b[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired read n=%d err=%v", n, err)
	}
	// 关闭时 Mieru 先中断读，仍要能发最后一个应答。
	if _, err := c.WriteTo([]byte("ack"), tx.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := tx.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := tx.ReadFrom(b[:]); err != nil || string(b[:n]) != "ack" {
		t.Fatalf("reply n=%d err=%v", n, err)
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	// 原始套接字被独立关闭时，已读入的末包须先于终止错误送达。
	if err := u.Close(); err != nil {
		t.Fatal(err)
	}
	n, from, err := c.ReadFrom(b[:])
	if err != nil || from.String() != tx.LocalAddr().String() || !bytes.Equal(b[:n], tail) {
		t.Fatalf("tail from=%v n=%d err=%v", from, n, err)
	}
	if _, _, err := c.ReadFrom(b[:]); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("missing socket close: %v", err)
	}
}

func TestMieruUDPInterruptRead(t *testing.T) {
	c := newMieruUDPConn(mieruLoopback(t))
	defer c.Close()
	read := func() <-chan error {
		ch := make(chan error, 1)
		go func() { _, _, err := c.ReadFrom(make([]byte, 1)); ch <- err }()
		return ch
	}
	wait := func(ch <-chan error, want error) {
		t.Helper()
		select {
		case err := <-ch:
			if !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("read not interrupted")
		}
	}
	ch := read()
	if err := c.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	wait(ch, os.ErrDeadlineExceeded)
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	ch = read()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	wait(ch, net.ErrClosed)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("deadline after close: %v", err)
	}
}

func TestMieruUDPFullQueueClose(t *testing.T) {
	c := newMieruUDPConn(mieruLoopback(t))
	tx := mieruLoopback(t)
	// 单测控制入队进度，避免依赖宿主的 UDP 缓冲上限或调度速度。
	for i := 0; i <= cap(c.queue); i++ {
		if _, err := tx.WriteTo([]byte{byte(i)}, c.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		if i < cap(c.queue) && ((i+1)%16 == 0 || i+1 == cap(c.queue)) {
			waitMieruPacket(t, c, i+1)
		}
	}
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		select {
		case _, ok := <-c.queue:
			if ok {
				t.Fatal("reader did not release queued packets")
			}
		default:
			t.Fatal("reader still active after close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("full queue blocked close")
	}
}
