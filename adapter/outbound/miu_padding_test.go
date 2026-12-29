package outbound_test

import (
	"context"
	stdtls "crypto/tls"
	"io"
	"net"
	"strconv"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	tlsC "github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/miu"
	"github.com/metacubex/tls"
)

// TestMiuV3OptionsYAML verifies that legacy Miu v2 YAML fields (such as padding-scheme) remain
// accepted and ignored cleanly for subscription compatibility, while raw-mode is validated.
func TestMiuV3OptionsYAML(t *testing.T) {
	base := func(extra map[string]any) map[string]any {
		m := map[string]any{
			"type":   "miu",
			"name":   "miu-v3",
			"server": "127.0.0.1",
			"port":   443,
			"psk":    "miu-test-psk-alpha-2026",
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for name, extra := range map[string]map[string]any{
		"default":          {},
		"legacy padding":   {"padding-scheme": []any{"stop=2", "0=30-30"}},
		"raw-mode both":    {"raw-mode": "both"},
		"raw-mode down":    {"raw-mode": "down-only"},
		"raw-mode off":     {"raw-mode": "off"},
		"client fp chrome": {"client-fingerprint": "chrome"},
	} {
		if _, err := adapter.ParseProxy(base(extra)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := adapter.ParseProxy(base(map[string]any{"raw-mode": "bogus"})); err == nil {
		t.Fatal("invalid raw-mode was accepted")
	}
}

// TestMiuV3MetacubexTLSSelfTest verifies that Miu v3's TLS 1.3 Exporter channel binding AND
// Ghost RAW Trial-AEAD work natively with both github.com/metacubex/tls and github.com/metacubex/utls.
func TestMiuV3MetacubexTLSSelfTest(t *testing.T) {
	if err := miu.SelfTest(func(conn net.Conn, cfg *stdtls.Config) net.Conn {
		return tls.Client(conn, &tls.Config{
			ServerName:         cfg.ServerName,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{"h2", "http/1.1"},
		})
	}); err != nil {
		t.Fatalf("metacubex/tls SelfTest failed: %v", err)
	}
	if err := miu.SelfTest(func(conn net.Conn, cfg *stdtls.Config) net.Conn {
		chrome, ok := tlsC.GetFingerprint("chrome")
		if !ok {
			t.Fatal("GetFingerprint(chrome) not found")
		}
		return tlsC.UClient(conn, &tlsC.Config{
			ServerName:         cfg.ServerName,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{"h2", "http/1.1"},
		}, chrome)
	}); err != nil {
		t.Fatalf("metacubex/utls SelfTest failed: %v", err)
	}
}

// TestMiuV3OutboundLoopback verifies end-to-end TCP + inner TLS 1.3 Ghost RAW through outbound.Miu
// using both metacubex/tls (no client-fingerprint) and metacubex/utls (client-fingerprint: chrome).
func TestMiuV3OutboundLoopback(t *testing.T) {
	const psk = "miu-v3-mihomo-outbound-test-2026"
	cert, err := miu.SelfSignedCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := miu.NewServer(miu.ServerConfig{
		Users: []miu.User{{Name: "alice", PSK: psk}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{
		Certificates: []stdtls.Certificate{cert},
		MinVersion:   stdtls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = srv.Serve(context.Background(), c)
			}(c)
		}
	}()

	// Inner TLS 1.3 echo origin.
	origLn, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{
		Certificates: []stdtls.Certificate{cert},
		MinVersion:   stdtls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer origLn.Close()
	go func() {
		for {
			c, err := origLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	srvHost, srvPortStr, _ := net.SplitHostPort(ln.Addr().String())
	srvPort, _ := strconv.Atoi(srvPortStr)
	origHost, origPortStr, _ := net.SplitHostPort(origLn.Addr().String())
	origPort, _ := strconv.Atoi(origPortStr)

	for _, fp := range []string{"", "chrome"} {
		t.Run("fp="+fp, func(t *testing.T) {
			m := map[string]any{
				"type":             "miu",
				"name":             "miu-loop",
				"server":           srvHost,
				"port":             srvPort,
				"psk":              psk,
				"sni":              "localhost",
				"skip-cert-verify": true,
				"alpn":             []any{"h2", "http/1.1"},
			}
			if fp != "" {
				m["client-fingerprint"] = fp
			}
			proxy, err := adapter.ParseProxy(m)
			if err != nil {
				t.Fatalf("ParseProxy: %v", err)
			}
			defer proxy.Close()

			// Run 2 sequential inner TLS 1.3 streams (tests cold lane + warm lane reuse + Ghost RAW).
			for round := 0; round < 2; round++ {
				c, err := proxy.DialContext(context.Background(), &C.Metadata{
					Host:    origHost,
					DstPort: uint16(origPort),
				})
				if err != nil {
					t.Fatalf("round %d DialContext: %v", round, err)
				}
				inner := stdtls.Client(c, &stdtls.Config{
					ServerName:         "localhost",
					InsecureSkipVerify: true,
					MinVersion:         stdtls.VersionTLS13,
				})
				payload := make([]byte, 128<<10)
				for i := range payload {
					payload[i] = byte(i*31 + round)
				}
				errCh := make(chan error, 1)
				go func() {
					_, werr := inner.Write(payload)
					errCh <- werr
				}()
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(inner, got); err != nil {
					t.Fatalf("round %d ReadFull: %v", round, err)
				}
				if err := <-errCh; err != nil {
					t.Fatalf("round %d Write: %v", round, err)
				}
				for i := range payload {
					if got[i] != payload[i] {
						t.Fatalf("round %d mismatch at byte %d", round, i)
					}
				}
				_ = inner.Close()
			}
		})
	}
}
