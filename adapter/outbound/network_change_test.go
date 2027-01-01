package outbound

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/netreset"
	"github.com/metacubex/mihomo/transport/miu"
)

// The old socket can stay open for a long time after a Wi-Fi or adapter change.
// A fresh request must use the new route even if the old peer looks healthy.
func TestXwanNetworkChange(t *testing.T) {
	port, pin := startXwan(t, "", "")
	proxy, err := NewXwan(XwanOption{Name: "test", Server: "127.0.0.1", Port: port, Password: "secret", Fingerprint: pin})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, err := proxy.client(ctx)
	if err != nil {
		t.Fatal(err)
	}
	same, err := proxy.client(ctx)
	if err != nil || first != same {
		t.Fatal("no reuse before handover", err)
	}
	first.lease.release()
	same.lease.release()
	netreset.Run()
	next, err := proxy.client(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer next.lease.release()
	if next == first {
		t.Fatal("xwan reused a QUIC connection from the previous network")
	}
	if first.Context().Err() == nil {
		t.Fatal("old session still running")
	}
}

// Observe a real TCP connection across handover, independent of whether
// the application closes the old stream before or after the notification.
func TestMiuNetworkChange(t *testing.T) {
	const secret = "local-test-psk-network-change"
	addr, pin := startMiuEcho(t, secret)
	proxy, err := NewMiu(MiuOption{Name: "m", Server: "127.0.0.1", Port: addr.Port, PSK: secret, Fingerprint: pin})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request := func(resetDuringStream bool) net.Addr {
		conn, err := proxy.client.DialContext(ctx, "tcp", "203.0.113.1:80")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if resetDuringStream {
			netreset.Run()
		}
		if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		resp, err := io.ReadAll(conn)
		if err != nil || string(resp) != "ping" {
			t.Fatalf("response %q: %v", resp, err)
		}
		return conn.LocalAddr()
	}
	first := request(false)
	if second := request(false); second.String() != first.String() {
		t.Fatal("no reuse before handover")
	}
	netreset.Run()
	if next := request(true); next.String() == first.String() {
		t.Fatal("Miu reused an idle TCP connection from the previous network")
	} else if last := request(false); last.String() == next.String() {
		t.Fatal("Miu put an old stream back in the new network pool")
	}
}

func startMiuEcho(t *testing.T, secret string) (*net.TCPAddr, string) {
	t.Helper()
	pem, key, pin, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair([]byte(pem), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := miu.NewServer(miu.ServerConfig{
		Users: []miu.User{{Name: "test", PSK: secret}},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(b, buf); err == nil {
					b.Write(buf)
				}
			}()
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _ = srv.Serve(ctx, conn) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr), pin
}
