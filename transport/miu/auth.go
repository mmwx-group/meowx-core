package miu

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"reflect"
	"strings"
	"time"
)

const (
	protocolVersion = 3

	// Authentication header layout (52 fixed bytes + variable random padding):
	//   nonce(16) · wireUID(16) · encMeta(4) · authMAC(16) · randomPad(padLen)
	authNonceLen = 16
	authUIDLen   = 16
	authMetaLen  = 4
	authMACLen   = 16
	authHead     = authNonceLen + authUIDLen + authMetaLen + authMACLen // 52 bytes

	authMaxPad = 512

	// Capability flags carried inside the encrypted 4-byte metadata and ServerCaps frame.
	// capGhostRaw indicates that the sender's receive side accepts incoming Ghost RAW records.
	capGhostRaw byte = 1 << 0
	capALPNH2   byte = 1 << 1

	exporterLabel = "EXPORTER-miu-v3-auth"

	// epochEKMStep is the coarse time window (2 minutes) used for synthetic channel binding ONLY
	// when a connection has no TLS 1.3 Exporter (such as in-memory test pipes).
	epochEKMStep = 120
)

// ExporterConn may be implemented by custom outer transports to supply a 32-byte channel-binding value.
type ExporterConn interface {
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
}

type userCred struct {
	name    string
	userKey [32]byte
	uid     [authUIDLen]byte
}

func deriveUserCred(name, psk string) (userCred, error) {
	psk = strings.TrimSpace(psk)
	if len(psk) < pskMinLen {
		return userCred{}, fmt.Errorf("miu: psk too short (need at least %d characters)", pskMinLen)
	}
	prk := hkdfExtract(sha256.New, []byte("miu/v3/psk-salt"), []byte(psk))
	var c userCred
	c.name = name
	copy(c.userKey[:], prk)
	uid := hkdfExpand(sha256.New, c.userKey[:], []byte("miu/v3/uid"), authUIDLen)
	copy(c.uid[:], uid)
	return c, nil
}

func hkdfExtract(h func() hash.Hash, salt, ikm []byte) []byte {
	mac := hmac.New(h, salt)
	_, _ = mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpand(h func() hash.Hash, prk, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	var prev []byte
	for ctr := byte(1); len(out) < length; ctr++ {
		mac := hmac.New(h, prk)
		_, _ = mac.Write(prev)
		_, _ = mac.Write(info)
		_, _ = mac.Write([]byte{ctr})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

var typeEKMFunc = reflect.TypeOf((func(string, []byte, int) ([]byte, error))(nil))

// exportChannelBinding derives a 32-byte per-session TLS 1.3 channel binding value (RFC 8446 §7.5)
// when conn is a TLS connection (crypto/tls, uTLS, xtls/reality, metacubex/tls, or ExporterConn).
// For non-TLS connections (in-memory test pipes), ok is false and zero is returned.
func exportChannelBinding(conn net.Conn) (ekm [32]byte, ok bool) {
	if conn == nil {
		return ekm, false
	}
	if ec, isExp := conn.(ExporterConn); isExp {
		b, err := ec.ExportKeyingMaterial(exporterLabel, nil, 32)
		if err == nil && len(b) == 32 {
			copy(ekm[:], b)
			return ekm, true
		}
	}
	// Inspect the connection struct's ekm closure directly: this works uniformly across crypto/tls.Conn,
	// uTLS UConn (whose outer ConnectionState() returns a struct without ekm populated), xtls/reality
	// Conn, and metacubex TLS forks.
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	v := reflect.ValueOf(conn)
	if v.Kind() == reflect.Pointer && !v.IsNil() && v.Elem().Kind() == reflect.Struct {
		if p, found := fieldPointer(v.Elem(), "ekm", typeEKMFunc); found {
			fn := *(*func(string, []byte, int) ([]byte, error))(p)
			if fn != nil {
				b, err := fn(exporterLabel, nil, 32)
				if err == nil && len(b) == 32 {
					copy(ekm[:], b)
					return ekm, true
				}
			}
		}
	}
	if tc, isStd := conn.(interface{ ConnectionState() tls.ConnectionState }); isStd {
		cs := tc.ConnectionState()
		b, err := cs.ExportKeyingMaterial(exporterLabel, nil, 32)
		if err == nil && len(b) == 32 {
			copy(ekm[:], b)
			return ekm, true
		}
	}
	return ekm, false
}

// tlsConnVersion reports the negotiated TLS version of conn when it is a Go TLS connection
// (crypto/tls, uTLS, xtls/reality, metacubex/tls). Returns (0, false) if conn is not a handshaked TLS conn.
func tlsConnVersion(conn net.Conn) (uint16, bool) {
	if conn == nil {
		return 0, false
	}
	if tc, isStd := conn.(interface{ ConnectionState() tls.ConnectionState }); isStd {
		if ver := tc.ConnectionState().Version; ver != 0 {
			return ver, true
		}
	}
	defer func() {
		_ = recover()
	}()
	v := reflect.ValueOf(conn)
	if v.Kind() == reflect.Pointer && !v.IsNil() && v.Elem().Kind() == reflect.Struct {
		if p, found := fieldPointer(v.Elem(), "vers", typeUint16); found {
			if ver := *(*uint16)(p); ver != 0 {
				return ver, true
			}
		}
	}
	return 0, false
}

func epochEKM(slot int64) [32]byte {
	var buf [17 + 8]byte
	copy(buf[:17], "miu/v3/epoch-ekm\x00")
	binary.BigEndian.PutUint64(buf[17:], uint64(slot))
	return sha256.Sum256(buf[:])
}

func channelBindingForWrite(conn net.Conn, now time.Time) ([32]byte, bool) {
	if ekm, ok := exportChannelBinding(conn); ok {
		return ekm, true
	}
	return epochEKM(now.Unix() / epochEKMStep), false
}

func computeUIDMask(ekm [32]byte, nonce []byte) []byte {
	prk := hkdfExtract(sha256.New, ekm[:], nonce)
	return hkdfExpand(sha256.New, prk, []byte("miu/v3/uid-mask"), authUIDLen)
}

func computeMetaKey(userKey [32]byte, ekm [32]byte, nonce []byte) []byte {
	info := make([]byte, 0, 12+32+authNonceLen)
	info = append(info, "miu/v3/meta/"...)
	info = append(info, ekm[:]...)
	info = append(info, nonce...)
	return hkdfExpand(sha256.New, userKey[:], info, authMetaLen+32)
}

func computeAuthMAC(macKey []byte, ekm [32]byte, hdr36 []byte) [authMACLen]byte {
	mac := hmac.New(sha256.New, macKey)
	_, _ = mac.Write(ekm[:])
	_, _ = mac.Write(hdr36)
	sum := mac.Sum(nil)
	var out [authMACLen]byte
	copy(out[:], sum[:authMACLen])
	return out
}

// buildClientHello constructs the deferred per-lane authentication prefix:
//
//	nonce(16) · wireUID(16) · encMeta(4) · authMAC(16) · randomPad(padLen)
//
// Every byte on the wire is fresh per connection and cryptographically bound to the outer TLS session.
func buildClientHello(cred userCred, ekm [32]byte, flags byte) ([]byte, error) {
	var seed [authNonceLen + 4]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, errors.New("miu: entropy unavailable")
	}
	nonce := seed[:authNonceLen]
	// Skewed initial padding in [24, 184]: biased toward compact natural header variations.
	r1 := int(binary.BigEndian.Uint16(seed[authNonceLen:authNonceLen+2])) % 17
	r2 := 1 + int(binary.BigEndian.Uint16(seed[authNonceLen+2:authNonceLen+4]))%10
	padLen := 24 + r1*r2 // 24..184

	out := make([]byte, authHead+padLen)
	copy(out[:authNonceLen], nonce)

	mask := computeUIDMask(ekm, nonce)
	for i := 0; i < authUIDLen; i++ {
		out[authNonceLen+i] = cred.uid[i] ^ mask[i]
	}

	keyMat := computeMetaKey(cred.userKey, ekm, nonce)
	meta := [4]byte{protocolVersion, flags, byte(padLen >> 8), byte(padLen)}
	for i := 0; i < authMetaLen; i++ {
		out[32+i] = meta[i] ^ keyMat[i]
	}

	tag := computeAuthMAC(keyMat[authMetaLen:], ekm, out[:36])
	copy(out[36:authHead], tag[:])

	if _, err := io.ReadFull(rand.Reader, out[authHead:]); err != nil {
		return nil, err
	}
	return out, nil
}

// verifyClientHello authenticates a 52-byte header under a specific channel-binding value in O(1) time.
func verifyClientHello(users map[[authUIDLen]byte]userCred, ekm [32]byte, hdr [authHead]byte) (user string, flags byte, padLen int, ok bool) {
	nonce := hdr[:authNonceLen]
	mask := computeUIDMask(ekm, nonce)
	var uid [authUIDLen]byte
	for i := 0; i < authUIDLen; i++ {
		uid[i] = hdr[authNonceLen+i] ^ mask[i]
	}
	cred, exists := users[uid]
	if !exists {
		return "", 0, 0, false
	}
	keyMat := computeMetaKey(cred.userKey, ekm, nonce)
	wantTag := computeAuthMAC(keyMat[authMetaLen:], ekm, hdr[:36])
	if !hmac.Equal(wantTag[:], hdr[36:authHead]) {
		return "", 0, 0, false
	}
	var meta [authMetaLen]byte
	for i := 0; i < authMetaLen; i++ {
		meta[i] = hdr[32+i] ^ keyMat[i]
	}
	if meta[0] != protocolVersion {
		return "", 0, 0, false
	}
	pad := int(meta[2])<<8 | int(meta[3])
	if pad > authMaxPad {
		return "", 0, 0, false
	}
	return cred.name, meta[1], pad, true
}

// verifyClientHelloAdaptive verifies hdr using TLS 1.3 Exporter ekm when hasEKM is true, or tests the
// [slot, slot-1, slot+1] 2-minute epoch window when the transport lacks a TLS Exporter.
func verifyClientHelloAdaptive(users map[[authUIDLen]byte]userCred, ekm [32]byte, hasEKM bool, now time.Time, hdr [authHead]byte) (user string, flags byte, padLen int, ok bool) {
	if hasEKM {
		return verifyClientHello(users, ekm, hdr)
	}
	slot := now.Unix() / epochEKMStep
	for _, delta := range [3]int64{0, -1, 1} {
		if u, f, p, valid := verifyClientHello(users, epochEKM(slot+delta), hdr); valid {
			return u, f, p, true
		}
	}
	return "", 0, 0, false
}
