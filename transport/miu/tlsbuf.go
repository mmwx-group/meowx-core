package miu

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"hash"
	"net"
	"reflect"
	"unsafe"
)

var (
	typeBytesReader = reflect.TypeOf(bytes.Reader{})
	typeBytesBuffer = reflect.TypeOf(bytes.Buffer{})
	typeSeq8        = reflect.TypeOf([8]byte{})
	typeByteSlice   = reflect.TypeOf([]byte(nil))
	typeUint16      = reflect.TypeOf(uint16(0))
	typeString      = reflect.TypeOf("")
)

// tlsInspector holds pointers to the read buffers and read-side AEAD state of a Go TLS 1.3 connection
// (crypto/tls.Conn, uTLS UConn, xtls/reality Conn, and compatible forks).
//
// In Ghost RAW mode, inner TLS 1.3 records travel directly on sock without outer encryption or RAW
// announcement headers. When a small record (<= maxGhostOuterRecord) arrives, trialDecrypt checks
// whether it is an outer TLS 1.3 control record (such as END, RESET or GhostExit) using a read-only
// copy of the current 64-bit sequence number, without mutating the TLS connection's internal state.
type tlsInspector struct {
	input       *bytes.Reader
	rawInput    *bytes.Buffer
	sock        net.Conn
	inSeq       *[8]byte
	inSecret    *[]byte
	inCipher    *any
	cipherSuite *uint16
	alpnH2      bool

	// Cached independent AES-GCM decryptor built from *inSecret (refreshed automatically on KeyUpdate).
	cachedSecret []byte
	cachedSuite  uint16
	cachedGCM    cipher.AEAD
	cachedIV     [12]byte
}

func inspectTLS(conn net.Conn) (ti *tlsInspector, ok bool) {
	defer func() {
		if recover() != nil {
			ti, ok = nil, false
		}
	}()
	nc, isTLS := conn.(interface{ NetConn() net.Conn })
	if !isTLS {
		return nil, false
	}
	sock := nc.NetConn()
	if sock == nil {
		return nil, false
	}
	v := reflect.ValueOf(conn)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return nil, false
	}
	elem := v.Elem()
	inPtr, ok1 := fieldPointer(elem, "input", typeBytesReader)
	rinPtr, ok2 := fieldPointer(elem, "rawInput", typeBytesBuffer)
	suitePtr, ok3 := fieldPointer(elem, "cipherSuite", typeUint16)
	hcVal, ok4 := structFieldValue(elem, "in")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, false
	}
	seqPtr, ok5 := fieldPointer(hcVal, "seq", typeSeq8)
	secPtr, ok6 := fieldPointer(hcVal, "trafficSecret", typeByteSlice)
	cipPtr, ok7 := anyFieldPointer(hcVal, "cipher")
	if !ok5 || !ok6 || !ok7 {
		return nil, false
	}

	alpnH2 := false
	if tc, isStd := conn.(interface{ ConnectionState() tls.ConnectionState }); isStd {
		alpnH2 = tc.ConnectionState().NegotiatedProtocol == "h2"
	} else if protoPtr, okP := fieldPointer(elem, "clientProtocol", typeString); okP {
		alpnH2 = *(*string)(protoPtr) == "h2"
	}

	t := &tlsInspector{
		input:       (*bytes.Reader)(inPtr),
		rawInput:    (*bytes.Buffer)(rinPtr),
		sock:        sock,
		inSeq:       (*[8]byte)(seqPtr),
		inSecret:    (*[]byte)(secPtr),
		inCipher:    (*any)(cipPtr),
		cipherSuite: (*uint16)(suitePtr),
		alpnH2:      alpnH2,
	}
	// Verify that we can either construct an independent AES-GCM or access an 8-byte-nonce cipher.AEAD.
	if !t.ensureAEAD() {
		return nil, false
	}
	return t, true
}

func (t *tlsInspector) ensureAEAD() bool {
	suite := *t.cipherSuite
	sec := *t.inSecret
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384:
		if len(sec) == 0 {
			return false
		}
		if suite == t.cachedSuite && bytes.Equal(sec, t.cachedSecret) && t.cachedGCM != nil {
			return true
		}
		var h func() hash.Hash
		keyLen := 16
		if suite == tls.TLS_AES_256_GCM_SHA384 {
			h = sha512.New384
			keyLen = 32
		} else {
			h = sha256.New
		}
		key := tls13ExpandLabel(h, sec, "key", keyLen)
		iv := tls13ExpandLabel(h, sec, "iv", 12)
		block, err := aes.NewCipher(key)
		if err != nil {
			return false
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return false
		}
		t.cachedSecret = append(t.cachedSecret[:0], sec...)
		t.cachedSuite = suite
		t.cachedGCM = gcm
		copy(t.cachedIV[:], iv)
		return true
	default:
		if t.inCipher == nil || *t.inCipher == nil {
			return false
		}
		aead, ok := (*t.inCipher).(cipher.AEAD)
		return ok && aead.NonceSize() == 8
	}
}

// trialDecrypt checks whether a TLS 1.3 record (hdr + body) is an authentic outer TLS record at the
// current read sequence number. It never mutates the TLS connection's sequence number or buffers.
func (t *tlsInspector) trialDecrypt(hdr [5]byte, body []byte) (innerType byte, ok bool) {
	if len(body) < recordOverhead || len(body) > maxGhostOuterRecord {
		return 0, false
	}
	if !t.ensureAEAD() {
		return 0, false
	}
	seq := *t.inSeq // value copy: never modifies *t.inSeq
	var scratch [maxGhostOuterRecord]byte
	var plain []byte
	var err error
	suite := *t.cipherSuite
	if (suite == tls.TLS_AES_128_GCM_SHA256 || suite == tls.TLS_AES_256_GCM_SHA384) && t.cachedGCM != nil {
		nonce := t.cachedIV
		for i := 0; i < 8; i++ {
			nonce[4+i] ^= seq[i]
		}
		plain, err = t.cachedGCM.Open(scratch[:0], nonce[:], body, hdr[:])
	} else {
		aead, valid := (*t.inCipher).(cipher.AEAD)
		if !valid || aead.NonceSize() != 8 {
			return 0, false
		}
		plain, err = aead.Open(scratch[:0], seq[:], body, hdr[:])
	}
	if err != nil {
		return 0, false
	}
	// RFC 8446 §5.4: strip trailing zero padding bytes to locate the real inner ContentType byte.
	i := len(plain) - 1
	for i >= 0 && plain[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, false
	}
	return plain[i], true
}

// tls13ExpandLabel implements HKDF-Expand-Label (RFC 8446 §7.1) with an empty context.
func tls13ExpandLabel(h func() hash.Hash, secret []byte, label string, length int) []byte {
	fullLabel := "tls13 " + label
	hkdfLabel := make([]byte, 0, 2+1+len(fullLabel)+1)
	hkdfLabel = append(hkdfLabel, byte(length>>8), byte(length), byte(len(fullLabel)))
	hkdfLabel = append(hkdfLabel, fullLabel...)
	hkdfLabel = append(hkdfLabel, 0)
	return hkdfExpand(h, secret, hkdfLabel, length)
}

func structFieldValue(v reflect.Value, name string) (reflect.Value, bool) {
	sf, ok := v.Type().FieldByName(name)
	if !ok {
		return reflect.Value{}, false
	}
	for _, i := range sf.Index {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return reflect.Value{}, false
			}
			v = v.Elem()
		}
		v = v.Field(i)
	}
	if v.Kind() != reflect.Struct || !v.CanAddr() {
		return reflect.Value{}, false
	}
	return v, true
}

func anyFieldPointer(v reflect.Value, name string) (unsafe.Pointer, bool) {
	sf, ok := v.Type().FieldByName(name)
	if !ok || sf.Type.Kind() != reflect.Interface {
		return nil, false
	}
	for _, i := range sf.Index {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return nil, false
			}
			v = v.Elem()
		}
		v = v.Field(i)
	}
	if !v.CanAddr() {
		return nil, false
	}
	return unsafe.Pointer(v.UnsafeAddr()), true
}

// fieldPointer returns the address of the (possibly promoted, possibly unexported) field name of the
// struct v, provided it has exactly the type want.
func fieldPointer(v reflect.Value, name string, want reflect.Type) (unsafe.Pointer, bool) {
	sf, ok := v.Type().FieldByName(name)
	if !ok || sf.Type != want {
		return nil, false
	}
	for _, i := range sf.Index {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return nil, false
			}
			v = v.Elem()
		}
		v = v.Field(i)
	}
	if !v.CanAddr() {
		return nil, false
	}
	return unsafe.Pointer(v.UnsafeAddr()), true
}
