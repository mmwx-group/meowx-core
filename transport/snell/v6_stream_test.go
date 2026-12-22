package snell

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/shadowsocks/shadowaead"

	"github.com/stretchr/testify/require"
)

// The tests below are upstream mihomo's tests of StreamConnV6 and
// ServerStreamConnV6 (transport/snell/v6_test.go there), run against this
// fork's record layer through v6StreamConn.

func v6Pair(t *testing.T, mode V6Mode) (client, server *Snell) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	serverConn, ok := <-accepted
	require.True(t, ok)
	t.Cleanup(func() {
		clientConn.Close()
		serverConn.Close()
	})
	return StreamConnV6(clientConn, []byte(v6TestPSK), mode), ServerStreamConnV6(serverConn, []byte(v6TestPSK), mode)
}

func TestV6ConnStream(t *testing.T) {
	for _, mode := range v6TestModes {
		t.Run(mode.String(), func(t *testing.T) {
			client, server := v6Pair(t, mode)
			payload := make([]byte, 300*1024)
			_, err := rand.Read(payload)
			require.NoError(t, err)

			errCh := make(chan error, 1)
			go func() {
				_, err := client.Write(payload)
				if err == nil {
					err = HalfClose(client)
				}
				errCh <- err
			}()

			received := make([]byte, len(payload))
			require.NoError(t, server.SetReadDeadline(time.Now().Add(10*time.Second)))
			_, err = io.ReadFull(server.Conn, received)
			require.NoError(t, err)
			require.True(t, bytes.Equal(payload, received), "payload mismatch")
			require.NoError(t, <-errCh)

			// the zero chunk ends the stream
			_, err = server.Conn.Read(received[:1])
			require.True(t, errors.Is(err, shadowaead.ErrZeroChunk), "expected zero chunk, got %v", err)

			// and the other direction works independently
			reply := []byte("hello from server")
			_, err = server.Write(reply)
			require.NoError(t, err)
			got := make([]byte, len(reply))
			require.NoError(t, client.SetReadDeadline(time.Now().Add(10*time.Second)))
			_, err = io.ReadFull(client.Conn, got)
			require.NoError(t, err)
			require.Equal(t, reply, got)
		})
	}
}

func TestV6ConnPacketFrames(t *testing.T) {
	for _, mode := range v6TestModes {
		t.Run(mode.String(), func(t *testing.T) {
			client, server := v6Pair(t, mode)
			for round := 0; round < 20; round++ {
				// sizes above the shaped chunk limit must still arrive as one record
				packet := make([]byte, 1400+round*97)
				_, err := rand.Read(packet)
				require.NoError(t, err)
				_, err = client.WritePacketFrame(packet)
				require.NoError(t, err)

				buf := make([]byte, 64*1024)
				require.NoError(t, server.SetReadDeadline(time.Now().Add(10*time.Second)))
				n, err := server.Conn.Read(buf)
				require.NoError(t, err)
				require.Equal(t, len(packet), n, "a packet frame must be read back in one piece")
				require.True(t, bytes.Equal(packet, buf[:n]))
			}
		})
	}
}

func TestV6ConnWrongPSK(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		server := ServerStreamConnV6(conn, []byte(v6TestPSK+"-other"), V6ModeDefault)
		buf := make([]byte, 16)
		_, _ = server.Conn.Read(buf)
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	client := StreamConnV6(conn, []byte(v6TestPSK), V6ModeDefault)
	_, err = client.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = client.Conn.Read(make([]byte, 16))
	require.Error(t, err, "the server must not produce a readable reply with a different psk")
}

func TestValidateV6PSK(t *testing.T) {
	require.Error(t, ValidateV6PSK([]byte("short")))
	require.Error(t, ValidateV6PSK(make([]byte, 256)))
	require.NoError(t, ValidateV6PSK([]byte(v6TestPSK)))
}

func TestSnellV6ClientIDHeaders(t *testing.T) {
	clientID := []byte("alice-key")

	for _, tt := range []struct {
		name  string
		reuse bool
		cmd   byte
	}{
		{name: "connect", cmd: CommandConnect},
		{name: "reuse", reuse: true, cmd: CommandConnectV2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := &bufferConn{}
			if err := WriteHeader(conn, "example.com", 443, Version6, tt.reuse, clientID); err != nil {
				t.Fatal(err)
			}

			want := []byte{Version, tt.cmd, byte(len(clientID))}
			want = append(want, clientID...)
			want = append(want, byte(len("example.com")))
			want = append(want, "example.com"...)
			want = append(want, 0x01, 0xbb)
			if !bytes.Equal(conn.Bytes(), want) {
				t.Fatalf("TCP header = %x, want %x", conn.Bytes(), want)
			}
		})
	}

	udpConn := &bufferConn{}
	if err := WriteUDPHeader(udpConn, Version6, clientID); err != nil {
		t.Fatal(err)
	}
	wantUDP := append([]byte{Version, CommandUDP, byte(len(clientID))}, clientID...)
	if !bytes.Equal(udpConn.Bytes(), wantUDP) {
		t.Fatalf("UDP header = %x, want %x", udpConn.Bytes(), wantUDP)
	}
}
