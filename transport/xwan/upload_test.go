//go:build go1.25

package xwan

import (
	congestion "github.com/metacubex/mihomo/transport/tuic/congestion_v2"

	"github.com/metacubex/quic-go"
	cc "github.com/metacubex/quic-go/congestion"
)

func upload(conn *quic.Conn, _ int64) cc.CongestionControlEx {
	return congestion.NewBbrSender(congestion.GetInitialPacketSize(conn), 32, "")
}
