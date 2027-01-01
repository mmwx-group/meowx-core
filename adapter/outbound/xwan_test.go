//go:build go1.22

package outbound

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/xwan"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/tls"
)

// startXwan 起一个服务端,目标 203.0.113.1 连得上并原样返回,其余的拒绝。
func startXwan(t *testing.T, obfs, salt string) (port int, fingerprint string) {
	certPEM, keyPEM, fingerprint, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	conn := socket
	if obfs == hysteria2.ObfsTypeSalamander {
		conn = hysteria2.NewSalamanderConn(socket, []byte(salt))
	} else if obfs != "" {
		if conn, err = xwan.ObfsConn(socket, obfs, salt, false); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := (&quic.Transport{Conn: conn}).Listen(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{http3.NextProtoH3}}, xwan.QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	server := &xwan.Server{
		Authenticate: func(_ net.Addr, password string) (any, bool) { return nil, password == "secret" },
		HandleTCP: func(c *xwan.ServerConn, _ any) {
			defer c.Close()
			if c.Addr != "203.0.113.1:80" {
				c.Answer(errors.New("no such place"))
				return
			}
			c.Answer(nil)
			io.Copy(c, c)
		},
		HandleUDP: func(c *xwan.PacketConn, _ any) {
			for {
				data, from, err := c.ReadPacket()
				if err != nil {
					return
				}
				c.WriteTo(data, xwan.Addr(from))
			}
		},
	}
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go server.ServeConn(conn)
		}
	}()
	return socket.LocalAddr().(*net.UDPAddr).Port, fingerprint
}

func TestXwan(t *testing.T) {
	metadata := func(network C.NetWork, ip string) *C.Metadata {
		return &C.Metadata{NetWork: network, DstIP: netip.MustParseAddr(ip), DstPort: 80}
	}
	for name, set := range map[string]func(*XwanOption){
		"plain": func(*XwanOption) {},
		"rate":  func(o *XwanOption) { o.Up, o.Down = "100", "100 Mbps" },
		"obfs":  func(o *XwanOption) { o.Obfs, o.ObfsPassword = "salamander", "salt" },
		"quic":  func(o *XwanOption) { o.Obfs, o.ObfsPassword = "quic", "salt" },
		"stun":  func(o *XwanOption) { o.Obfs, o.ObfsPassword = "stun", "salt" },
		"dtls":  func(o *XwanOption) { o.Obfs, o.ObfsPassword = "dtls", "salt" },
		"ascii": func(o *XwanOption) { o.Obfs, o.ObfsPassword = "ascii", "salt" },
		"aes":   func(o *XwanOption) { o.Obfs, o.ObfsPassword = "aes", "salt" },
		"ports": func(o *XwanOption) { o.Ports, o.Port = strconv.Itoa(o.Port), 0 },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			var option XwanOption
			set(&option)
			port, fingerprint := startXwan(t, option.Obfs, option.ObfsPassword)
			option = XwanOption{Name: "x", Server: "127.0.0.1", Port: port, Password: "secret", Fingerprint: fingerprint}
			set(&option)
			proxy, err := NewXwan(option)
			if err != nil {
				t.Fatal(err)
			}
			defer proxy.Close()

			conn, err := proxy.DialContext(ctx, metadata(C.TCP, "203.0.113.1"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			data := make([]byte, 3<<20)
			rand.Read(data)
			go conn.Write(data)
			got := make([]byte, len(data))
			conn.SetReadDeadline(time.Now().Add(15 * time.Second))
			if n, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("TCP: %d bytes, %v", n, err)
			}

			refused, err := proxy.DialContext(ctx, metadata(C.TCP, "203.0.113.2"))
			if err != nil {
				t.Fatal(err)
			}
			refused.SetReadDeadline(time.Now().Add(5 * time.Second))
			var timeout net.Error
			if _, err := refused.Read(got); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
				t.Errorf("refused: %v", err)
			}
			refused.Close()

			pc, err := proxy.ListenPacketContext(ctx, metadata(C.UDP, "203.0.113.1"))
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			for _, size := range []int{1, 1200, 9000} {
				to := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 53}
				if _, err := pc.WriteTo(data[:size], to); err != nil {
					t.Fatal(err)
				}
				pc.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, from, err := pc.ReadFrom(got)
				if err != nil || !bytes.Equal(got[:n], data[:size]) || from.String() != to.String() {
					t.Fatalf("UDP: %d of %d bytes from %v, %v", n, size, from, err)
				}
			}
		})
	}
}

func TestXwanRefused(t *testing.T) {
	port, fingerprint := startXwan(t, "", "")
	option := XwanOption{Name: "x", Server: "127.0.0.1", Port: port, Password: "wrong", Fingerprint: fingerprint}
	proxy, err := NewXwan(option)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: netip.MustParseAddr("203.0.113.1"), DstPort: 80}); err == nil {
		t.Error("a wrong password works")
	}
	for _, bad := range []XwanOption{{Server: "a", Password: "p"}, {Server: "a", Port: 1, Obfs: "gecko", ObfsPassword: "p"}, {Server: "a", Port: 1, Obfs: "salamander"}} {
		if _, err := NewXwan(bad); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

func TestXwanPacketDeadlineAndOwnership(t *testing.T) {
	port, fingerprint := startXwan(t, "", "")
	proxy, err := NewXwan(XwanOption{Name: "x", Server: "127.0.0.1", Port: port, Password: "secret", Fingerprint: fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pc, err := proxy.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("203.0.113.1"), DstPort: 53})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, ok := pc.(*packetConn).EnhancePacketConn.(*xwanPacketConn); !ok {
		t.Fatal("unexpected second deadline pipe")
	}
	done := make(chan error, 1)
	go func() { _, _, _, err := pc.WaitReadFrom(); done <- err }()
	if err = pc.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-done:
		if !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err = pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	to := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 53}
	var first []byte
	for i := range 2 {
		b := bytes.Repeat([]byte{byte(i + 1)}, 4600)
		if _, err = pc.WriteTo(b, to); err != nil {
			t.Fatal(err)
		}
		data, put, from, err := pc.WaitReadFrom()
		if err != nil || put != nil || !bytes.Equal(data, b) || from.String() != to.String() {
			t.Fatalf("read %d: %d bytes from %v, %v", i, len(data), from, err)
		}
		if i == 0 {
			first = data
		}
	}
	if !bytes.Equal(first, bytes.Repeat([]byte{1}, 4600)) {
		t.Fatal("a later read modified the first packet")
	}
}
