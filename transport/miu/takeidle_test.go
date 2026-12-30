package miu

import (
	"context"
	"net"
	"testing"
	"time"
)

// A lane dialed to warm the pool has sent nothing, but the server's post-handshake records (session
// tickets: a REALITY server sends them after the client's Finished) can be sitting unread in its socket.
// takeIdle must not take them for a close_notify and throw the lane away; on a used lane, pending bytes
// still mean the server is closing it.
func TestTakeIdleUnusedLaneWithPendingBytes(t *testing.T) {
	for _, used := range []bool{false, true} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			accepted <- c
		}()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		srv := <-accepted
		if _, err := srv.Write([]byte("post-handshake records")); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if _, pending := connAlive(conn); pending {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the bytes never arrived")
			}
		}
		l := newLane(conn, false, RawOff)
		l.unauthed.Store(!used)
		l.preauthTTL = time.Minute
		c := &Client{cfg: ClientConfig{LaneIdle: time.Minute}}
		c.idle = []idleLane{{l: l, since: time.Now(), used: used}}
		got, _ := c.takeIdle(time.Now())
		switch {
		case !used && got != l:
			t.Error("an unused lane with pending session tickets was thrown away")
		case used && got != nil:
			t.Error("a used lane with pending bytes (a close_notify) was taken")
		}
		srv.Close()
		conn.Close()
		ln.Close()
	}
}

// Reusing a lane after FIN can lose the first operation, which must never be replayed.
func TestIdleSocketSeesPeerClose(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if alive, pending := connAlive(client); !alive || pending {
		t.Fatalf("fresh idle socket: alive=%v pending=%v", alive, pending)
	}
	if err := server.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		if alive, _ := connAlive(client); !alive {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("idle socket missed FIN")
		}
	}
}

func TestNetworkChangeIgnoresLateDialFailure(t *testing.T) {
	c := &Client{}
	c.cfg.Dial = func(context.Context) (net.Conn, error) {
		c.ResetNetwork()
		return nil, net.ErrClosed
	}
	if _, err := c.dial(context.Background()); err != net.ErrClosed {
		t.Fatalf("unexpected dial result: %v", err)
	}
	if c.dialFails.Load() != 0 || c.backoffUntil.Load() != 0 {
		t.Fatal("failure from the previous network slowed down the new one")
	}
}
