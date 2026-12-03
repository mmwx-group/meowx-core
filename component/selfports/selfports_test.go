package selfports

import (
	"reflect"
	"testing"
)

func TestPortsOf(t *testing.T) {
	got := PortsOf("127.0.0.1:7890", "", ":9090", "[::]:1053", "0.0.0.0:0", "/tmp/mihomo.sock", "127.0.0.1:7891, [::1]:7892", "host:99999")
	want := []uint16{7890, 9090, 1053, 7891, 7892}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PortsOf = %v, want %v", got, want)
	}
}

func TestContains(t *testing.T) {
	ports := []uint16{7890}
	Register(func() []uint16 { return ports })
	Register(func() []uint16 { return nil })
	if !Contains(7890) || Contains(22) || Contains(0) {
		t.Fatalf("Contains: 7890=%v 22=%v 0=%v", Contains(7890), Contains(22), Contains(0))
	}
	// 来源每次现取：端口改了立刻跟着变
	ports = []uint16{7891}
	if Contains(7890) || !Contains(7891) {
		t.Fatalf("端口改了之后: 7890=%v 7891=%v", Contains(7890), Contains(7891))
	}
}
