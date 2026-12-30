package process

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTransportTableOnlySharesQueriesStartedAfterLookup(t *testing.T) {
	var table transportTable
	calls := 0
	var during uint64
	query := func(hint int) ([]byte, error) {
		calls++
		if calls == 1 {
			during = table.started.Load()
		} else if hint != 1 {
			t.Errorf("unexpected table size hint %d", hint)
		}
		return []byte{byte(calls)}, nil
	}
	// Two requests are already waiting, a third arrives during the first scan.
	before := table.started.Load()
	first, _ := table.snapshot(before, query)
	shared, _ := table.snapshot(before, query)
	next, _ := table.snapshot(during, query)
	if calls != 2 || first[0] != 1 || shared[0] != 1 || next[0] != 2 {
		t.Fatalf("scans %d, tables %v %v %v", calls, first, shared, next)
	}
	failed := table.started.Load()
	failure := errors.New("query failed")
	for i := 0; i < 2; i++ {
		got, err := table.snapshot(failed, func(int) ([]byte, error) { calls++; return nil, failure })
		if got != nil || err != failure {
			t.Fatalf("got %v %v on failure", got, err)
		}
	}
	_, err := table.snapshot(table.started.Load(), func(int) ([]byte, error) { calls++; return []byte{4}, nil })
	if err != nil || calls != 4 {
		t.Fatalf("unexpected calls after retry: %d %v", calls, err)
	}
}

func TestWindowsFindProcessForLocalTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []net.Conn{client, accepted} {
		_, path, err := FindProcessName(TCP, netip.MustParseAddr("127.0.0.1"), c.LocalAddr().(*net.TCPAddr).Port)
		if err != nil || !strings.EqualFold(filepath.Base(path), filepath.Base(self)) {
			t.Fatalf("wrong executable for %s: %q, %v", c.LocalAddr(), path, err)
		}
	}
}
