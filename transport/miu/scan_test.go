package miu

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRecScanFragmentedHellos(t *testing.T) {
	for _, msg := range [][]byte{scanTestClientHello(), scanTestServerHello(true, false)} {
		up := msg[0] == 1
		for split := 1; split < len(msg); split++ {
			st := &streamState{}
			st.clientHello.Store(!up)
			st.serverHello13.Store(up)
			scan := recScan{st: st, checkCH: up, follow: true}
			// Split both the handshake (at every possible point) and TCP reads.
			first := scanTestRecord(0x16, msg[:split])
			for _, v := range first {
				scan.feed([]byte{v})
			}
			if st.isTLS13() || scan.dead {
				t.Fatalf("type %d, split %d: partial message was accepted or rejected", msg[0], split)
			}
			// The final record also contains a second handshake message.
			final := scanTestRecord(0x16, append(bytes.Clone(msg[split:]), 14, 0, 0, 0))
			probe := scan.clone()
			probe.feed(final)
			if !probe.st.isTLS13() || st.isTLS13() || !bytes.Equal(scan.hs, msg[:split]) {
				t.Fatalf("type %d, split %d: clone affected the live scanner", msg[0], split)
			}
			for _, v := range final {
				scan.feed([]byte{v})
			}
			if !st.isTLS13() || scan.ready || !scan.atBoundary() || len(scan.hs) != 0 {
				t.Fatalf("type %d, split %d: incomplete Hello detection", msg[0], split)
			}
			if !scan.feed(scanTestRecord(0x17, make([]byte, recordOverhead))) || !scan.atBoundary() {
				t.Fatalf("type %d, split %d: failed to follow application records", msg[0], split)
			}
		}
	}
}

func TestRecScanFragmentedHelloLegacyFieldsAndVersions(t *testing.T) {
	for field, value := range map[int]byte{5: 1, 44: 1, 51: 4} {
		msg := scanTestClientHello()
		msg[field] = value
		scan := recScan{st: &streamState{}, checkCH: true}
		scan.feedUplinkSniff(scanTestRecord(0x16, msg[:2]))
		scan.feedUplinkSniff(scanTestRecord(0x16, msg[2:]))
		if !scan.dead || scan.st.clientHello.Load() {
			t.Fatalf("accepted invalid ClientHello field at offset %d", field)
		}
	}
}

func TestRecScanInterruptedAndTruncatedHellos(t *testing.T) {
	ccs := scanTestRecord(0x14, []byte{1})
	app := scanTestRecord(0x17, make([]byte, 32))
	for _, msg := range [][]byte{scanTestClientHello(), scanTestServerHello(true, false)} {
		short := bytes.Clone(msg)
		short[3]-- // The next byte belongs to the next message, not this Hello.
		long := bytes.Clone(msg)
		long[3]++
		invalidExt := bytes.Clone(msg)
		invalidExt[len(invalidExt)-3]++ // supported_versions length (list on the client)
		for name, p := range map[string][]byte{
			"partial header":        scanTestRecord(0x16, msg[:2]),
			"partial body":          scanTestRecord(0x16, msg[:len(msg)-1]),
			"short declared length": scanTestRecord(0x16, short),
			"long declared length":  scanTestRecord(0x16, long),
			"oversized length":      scanTestRecord(0x16, []byte{msg[0], 1, 0, 0}),
			"bad extension length":  scanTestRecord(0x16, invalidExt),
			"interrupted":           bytes.Join([][]byte{scanTestRecord(0x16, msg[:2]), ccs, scanTestRecord(0x16, msg[2:])}, nil),
		} {
			st := &streamState{}
			st.clientHello.Store(msg[0] == 2)
			st.serverHello13.Store(msg[0] == 1)
			scan := recScan{st: st, checkCH: msg[0] == 1, follow: true}
			if scan.feed(append(p, app...)) || st.isTLS13() || !scan.dead || len(scan.hs) != 0 {
				t.Fatalf("%s: accepted or retained invalid handshake of type %d", name, msg[0])
			}
		}
	}
}

func TestRecScanFragmentedServerRetry(t *testing.T) {
	fragmented := func(msg []byte) []byte {
		var records []byte
		for _, v := range msg {
			records = append(records, scanTestRecord(0x16, []byte{v})...)
		}
		return records
	}
	for _, tls13 := range []bool{false, true} {
		scan := recScan{st: &streamState{}, follow: true}
		scan.st.clientHello.Store(true)
		scan.feed(fragmented(scanTestServerHello(true, true)))
		if scan.st.serverHello13.Load() || scan.dead {
			t.Fatal("HelloRetryRequest should wait for the final ServerHello")
		}
		scan.feed(scanTestRecord(0x14, []byte{1}))
		scan.feed(fragmented(scanTestServerHello(tls13, false)))
		if got := scan.feed(scanTestRecord(0x17, make([]byte, 64))); got != tls13 {
			t.Fatalf("TLS 1.3 = %v, switched = %v", tls13, got)
		}
	}
}

func TestRecScanFragmentedClientHelloBudget(t *testing.T) {
	// Four handshake records end exactly at the sniff limit or one byte past it.
	for _, extra := range []int{0, 1} {
		msg := scanTestClientHello()
		n := sniffLimit - 4*5 + extra
		pad := n - len(msg) - 4
		msg = append(msg, 0, 21, byte(pad>>8), byte(pad))
		msg = append(msg, make([]byte, pad)...)
		binary.BigEndian.PutUint16(msg[45:], uint16(len(msg)-47))
		binary.BigEndian.PutUint16(msg[2:], uint16(len(msg)-4))
		var records []byte
		for len(msg) > 0 {
			k := minInt(len(msg), maxPlain)
			records = append(records, scanTestRecord(0x16, msg[:k])...)
			msg = msg[k:]
		}
		scan := recScan{st: &streamState{}, checkCH: true}
		scan.feedUplinkSniff(records)
		if scan.st.clientHello.Load() != (extra == 0) || scan.seen != sniffLimit || len(scan.hs) != 0 {
			t.Fatalf("detected=%v, scanned=%d, records=%d", scan.st.clientHello.Load(), scan.seen, len(records))
		}
	}
}

func TestRecScanCiphertextBounds(t *testing.T) {
	valid := scanTestRecord(0x17, make([]byte, recordOverhead))
	for _, n := range []int{0, 1, recordOverhead - 1, maxInnerRecord + 1} {
		invalid := scanTestRecord(0x17, make([]byte, n))
		for _, active := range []bool{false, true} {
			scan := recScan{st: &streamState{}, follow: true}
			scan.st.clientHello.Store(true)
			scan.st.serverHello13.Store(true)
			if active && !scan.feed(valid) {
				t.Fatal("failed to enter at minimum size")
			}
			if scan.feed(invalid) || scan.feed(valid) || scan.lost != active || scan.dead == active {
				t.Fatalf("active=%v, accepted ciphertext length %d", active, n)
			}
		}
	}
}
