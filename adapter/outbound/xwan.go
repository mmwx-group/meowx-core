//go:build go1.22

package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/component/netreset"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tuic/common"
	congestion "github.com/metacubex/mihomo/transport/tuic/congestion_v2"
	"github.com/metacubex/mihomo/transport/xwan"

	"github.com/metacubex/quic-go"
	quicCongestion "github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/randv2"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/tls"
)

// Xwan 是抗丢包的代理协议,见 transport/xwan。一个节点只用一条 QUIC 连接,断了就在下次用时重连。
type Xwan struct {
	*Base
	option    *XwanOption
	tlsConfig *tls.Config
	ech       *ech.Config
	ports     []uint16
	hop       utils.Range[uint64] // 秒

	unregisterReset func()
	lock            chan struct{} // 同一个节点只拨一次，等待者可单独取消
	mu              sync.Mutex    // 换网时不等正在进行的握手
	cancelDial      context.CancelFunc
	session         *xwanSession
	closed          bool
}

type XwanOption struct {
	BasicOption
	Name           string     `proxy:"name"`
	Server         string     `proxy:"server"`
	Port           int        `proxy:"port,omitempty"`
	Ports          string     `proxy:"ports,omitempty"`
	HopInterval    string     `proxy:"hop-interval,omitempty"`
	Up             string     `proxy:"up,omitempty"`   // 空:自动
	Down           string     `proxy:"down,omitempty"` // 空:自动
	Password       string     `proxy:"password"`
	Obfs           string     `proxy:"obfs,omitempty"`
	ObfsPassword   string     `proxy:"obfs-password,omitempty"`
	SNI            string     `proxy:"sni,omitempty"`
	SkipCertVerify bool       `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify string     `proxy:"name-cert-verify,omitempty"`
	Fingerprint    string     `proxy:"fingerprint,omitempty"`
	ECHOpts        ECHOptions `proxy:"ech-opts,omitempty"`
}

func NewXwan(option XwanOption) (*Xwan, error) {
	outbound := &Xwan{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.Xwan,
			ProviderName: option.ProviderName,
			UDP:          true,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
		lock:   make(chan struct{}, 1),
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	if option.Obfs != "" {
		if _, err := outbound.obfs(nil); err != nil {
			return nil, err
		}
	}

	serverName := option.Server
	if option.SNI != "" {
		serverName = option.SNI
	}
	var err error
	outbound.tlsConfig, err = ca.GetTLSConfig(ca.Option{
		TLSConfig: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: option.SkipCertVerify,
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{http3.NextProtoH3},
		},
		Fingerprint:    option.Fingerprint,
		NameCertVerify: option.NameCertVerify,
	})
	if err != nil {
		return nil, err
	}

	if outbound.ech, err = option.ECHOpts.Parse(); err != nil {
		return nil, err
	}

	if option.Ports != "" {
		ranges, err := utils.NewUnsignedRanges[uint16](option.Ports)
		if err != nil {
			return nil, err
		}
		ranges.Range(func(port uint16) bool {
			outbound.ports = append(outbound.ports, port)
			return true
		})
		hop, err := utils.NewUnsignedRange[uint64](option.HopInterval)
		if err != nil {
			return nil, err
		}
		start := hop.Start()
		if start == 0 {
			start = defaultHopInterval
		}
		start = max(start, minHopInterval)
		outbound.hop = utils.NewRange(start, max(start, hop.End()))
	}
	if option.Port == 0 && len(outbound.ports) == 0 {
		return nil, errors.New("invalid port")
	}
	outbound.unregisterReset = netreset.Register(func() { _ = outbound.resetSession(false) })
	return outbound, nil
}

type xwanSession struct {
	*xwan.Client
	lease quicLease
}

func (x *Xwan) client(ctx context.Context) (*xwanSession, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case x.lock <- struct{}{}:
		defer func() { <-x.lock }()
	}
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return nil, net.ErrClosed
	}
	old := x.session
	if s := old; s != nil && s.lease.acquire() {
		x.mu.Unlock()
		return s, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	x.cancelDial = cancel
	x.session = nil
	x.mu.Unlock()
	if old != nil {
		_ = old.lease.retire()
	}
	session, err := xwan.NewClient(ctx, xwan.ClientConfig{
		Password: x.option.Password,
		Rate:     int64(utils.StringToBps(x.option.Down)) * 8,
		Congestion: func(conn *quic.Conn, accept int64) quicCongestion.CongestionControlEx {
			up := utils.StringToBps(x.option.Up)
			if up == 0 || accept == 0 {
				return congestion.NewBbrSender(congestion.GetInitialPacketSize(conn), 32, "")
			}
			return congestion.NewBrutalSender(min(up, uint64(accept)/8))
		},
	}, x.tlsConfig, xwan.QUICConfig(), x.dial)
	x.mu.Lock()
	defer x.mu.Unlock()
	x.cancelDial = nil
	if err != nil {
		return nil, err
	}
	// 换网通知可能和握手成功同时到，不能把旧会话放回去。
	if err := ctx.Err(); err != nil {
		_ = session.Close()
		return nil, err
	}
	current := &xwanSession{Client: session}
	current.lease.close = session.Close
	current.lease.bind(session.QUIC())
	if !current.lease.acquire() {
		_ = session.Close()
		return nil, net.ErrClosed
	}
	x.session = current
	if len(x.ports) > 0 {
		go x.hopLoop(session.QUIC())
	}
	return current, nil
}

func (x *Xwan) port() int {
	if len(x.ports) == 0 {
		return x.option.Port
	}
	return int(x.ports[randv2.IntN(len(x.ports))])
}

func (x *Xwan) dial(ctx context.Context, tlsConfig *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	tlsConfig = tlsConfig.Clone() // 可能有几个握手同时在进行
	if err := x.ech.ClientHandle(ctx, tlsConfig); err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(x.option.Server, strconv.Itoa(x.port()))
	_, conn, err := common.DialQuic(ctx, addr, x.DialOptions(), xwanSocket{x}, tlsConfig, quicConfig, common.DialQuicOption{Early: true})
	return conn, err
}

// xwanSocket 给 QUIC 用的套接字套上混淆和 xwan 的收发节奏。
type xwanSocket struct{ *Xwan }

func (x xwanSocket) ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
	conn, err := x.dialer.ListenPacket(ctx, network, address, rAddrPort)
	if err != nil {
		return nil, err
	}
	if x.option.Obfs != "" {
		// 混淆层不转发 SetReadBuffer,quic-go 够不到下面的套接字
		if c, ok := conn.(interface{ SetReadBuffer(int) error }); ok {
			_ = c.SetReadBuffer(7 << 20)
		}
		if conn, err = x.obfs(conn); err != nil {
			return nil, err
		}
	}
	return xwan.FeedbackConn(conn, 0), nil
}

func (x *Xwan) obfs(conn net.PacketConn) (net.PacketConn, error) {
	if x.option.ObfsPassword == "" {
		return nil, errors.New("missing obfs password")
	}
	if x.option.Obfs == hysteria2.ObfsTypeSalamander {
		return hysteria2.NewSalamanderConn(conn, []byte(x.option.ObfsPassword)), nil
	}
	return xwan.ObfsConn(conn, x.option.Obfs, x.option.ObfsPassword, true)
}

func (x *Xwan) hopLoop(conn *quic.Conn) {
	remote, ok := conn.RemoteAddr().(*net.UDPAddr)
	if !ok {
		return
	}
	for {
		wait := x.hop.Start() + randv2.Uint64N(x.hop.End()-x.hop.Start()+1)
		select {
		case <-time.After(time.Duration(wait) * time.Second):
			conn.SetRemoteAddr(&net.UDPAddr{IP: remote.IP, Port: x.port(), Zone: remote.Zone})
		case <-conn.Context().Done():
			return
		}
	}
}

// DialContext implements C.ProxyAdapter
func (x *Xwan) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	client, err := x.client(ctx)
	if err != nil {
		return nil, err
	}
	c, err := client.Dial(ctx, metadata.RemoteAddress())
	if err != nil {
		client.lease.release()
		return nil, err
	}
	return NewConn(&leasedStream{Conn: c, lease: &client.lease}, x), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (x *Xwan) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := x.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	client, err := x.client(ctx)
	if err != nil {
		return nil, err
	}
	pc, err := client.ListenPacket()
	if err != nil {
		client.lease.release()
		return nil, err
	}
	// XWAN wakes blocked reads on deadline changes. A second deadline
	// pipe would allocate a goroutine and a full-size read buffer per packet.
	return packetConnWithDeadline(&xwanPacketConn{PacketConn: pc, lease: &client.lease}, x), nil
}

// ProxyInfo implements C.ProxyAdapter
func (x *Xwan) ProxyInfo() C.ProxyInfo {
	info := x.Base.ProxyInfo()
	info.DialerProxy = x.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (x *Xwan) Close() error {
	x.unregisterReset()
	return x.resetSession(true)
}

func (x *Xwan) resetSession(closing bool) error {
	x.mu.Lock()
	if closing {
		x.closed = true
	}
	if x.cancelDial != nil {
		x.cancelDial()
	}
	old := x.session
	x.session = nil
	x.mu.Unlock()
	if old != nil {
		return old.lease.retire()
	}
	return nil
}

// xwanPacketConn 把服务端报的来源地址换成内核要的 *net.UDPAddr。
type xwanPacketConn struct {
	*xwan.PacketConn
	lease *quicLease
	once  sync.Once
}

func (c *xwanPacketConn) Close() error {
	var err error
	c.once.Do(func() { err = c.PacketConn.Close(); c.lease.release() })
	return err
}

func (c *xwanPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	data, _, from, err := c.WaitReadFrom()
	return copy(b, data), from, err
}

// ReadPacket transfers the payload to the caller, so no release callback
// or intermediate receive buffer is needed.
func (c *xwanPacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	for {
		data, from, err := c.ReadPacket()
		if err != nil {
			return nil, nil, nil, err
		}
		if addr, err := netip.ParseAddrPort(from); err == nil {
			return data, nil, net.UDPAddrFromAddrPort(addr), nil
		}
	}
}
