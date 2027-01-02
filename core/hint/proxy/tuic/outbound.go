package tuic

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	outbound_netproxy "github.com/daeuniverse/outbound/netproxy"
	outbound_protocol "github.com/daeuniverse/outbound/protocol"
	_ "github.com/daeuniverse/outbound/protocol/tuic" // register tuic protocol

	"github.com/xtls/xray-core/common"
	xray_buf "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	xray_net "github.com/xtls/xray-core/common/net"
	xray_session "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"

	"github.com/v2rayA/v2raya-core/hint/tlsutil"
)

type dialerHolder struct {
	d outbound_netproxy.Dialer
}

type Client struct {
	config    *ClientConfig
	mu        sync.Mutex
	closed    atomic.Bool
	dialer    outbound_netproxy.Dialer
	dialerPtr atomic.Pointer[dialerHolder]
	dialerErr error
	newDialer func(internet.Dialer) (outbound_netproxy.Dialer, error)
}

// NewClient creates a new tuic outbound handler.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Address == "" {
		return nil, errors.New("tuic: no server address")
	}
	if config.Uuid == "" {
		return nil, errors.New("tuic: no UUID")
	}

	sni := config.Sni
	if sni == "" && !config.DisableSni {
		// extract host part from address (may be "host:port")
		host := config.Address
		if h, _, err := splitHostPort(host); err == nil {
			sni = h
		} else {
			sni = host
		}
	}

	alpn := config.Alpn
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}

	tlsCfg := &tls.Config{
		ServerName:         sni,
		NextProtos:         alpn,
		MinVersion:         tls.VersionTLS13,
		ClientSessionCache: tls.NewLRUClientSessionCache(16),
	}
	if config.PinnedPeerCertificateChainSha256 != "" {
		hash, err := tlsutil.ParsePinnedChain(config.PinnedPeerCertificateChainSha256)
		if err != nil {
			return nil, fmt.Errorf("tuic: invalid pinned peer certificate chain hash: %w", err)
		}
		tlsCfg.VerifyPeerCertificate = tlsutil.PinVerifier(hash)
		// Pin verification is self-contained against rawCerts, so the chain / host
		// checks can be bypassed. Without this a self-signed cert would always fail.
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- guarded by pinning
	}
	if config.DisableSni {
		tlsCfg.ServerName = ""
	}

	congestion := config.CongestionControl
	if congestion == "" {
		congestion = "bbr"
	}

	newDialer := func(dialer internet.Dialer) (outbound_netproxy.Dialer, error) {
		return outbound_protocol.NewDialer("tuic", xrayDialer{dialer: dialer}, outbound_protocol.Header{
			ProxyAddress: config.Address,
			TlsConfig:    tlsCfg,
			User:         config.Uuid,
			Password:     config.Password,
			Feature1:     congestion,
			IsClient:     true,
		})
	}

	return &Client{
		config:    config,
		newDialer: newDialer,
	}, nil
}

type xrayDialer struct {
	dialer internet.Dialer
}

type udpAddrPortReader interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
}

type udpAddrPortWriter interface {
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
}

func unwrapUDPAddrPort(pc net.PacketConn) (udpAddrPortReader, udpAddrPortWriter) {
	if w, ok := pc.(*xray_net.PacketConnWrapper); ok && w.PacketConn != nil {
		pc = w.PacketConn
	}
	r, _ := pc.(udpAddrPortReader)
	wr, _ := pc.(udpAddrPortWriter)
	return r, wr
}

func (d xrayDialer) DialContext(ctx context.Context, network, addr string) (outbound_netproxy.Conn, error) {
	destination, err := xrayDestination(network, addr)
	if err != nil {
		return nil, err
	}
	conn, err := d.dialer.Dial(ctx, destination)
	if err != nil {
		return nil, err
	}
	// QUIC-based protocols assert the underlay conn to netproxy.PacketConn,
	// whose ReadFrom/WriteTo signatures differ from net.PacketConn. xray's UDP
	// dial returns *xray_net.PacketConnWrapper, so adapt it here. With outbound
	// traffic counters on, xray hands back a *stat.CounterConnection around it,
	// which embeds net.Conn and therefore hides ReadFrom and WriteTo; unwrap it
	// or the QUIC stack below never sees a packet conn.
	if destination.Network == xray_net.Network_UDP {
		underlay := stat.TryUnwrapStatsConn(conn)
		if pc, ok := underlay.(net.PacketConn); ok {
			apReader, apWriter := unwrapUDPAddrPort(pc)
			return &packetConnAdapter{conn: conn, pc: pc, apReader: apReader, apWriter: apWriter}, nil
		}
		conn.Close()
		return nil, fmt.Errorf("tuic: UDP dial returned %T, which is not a net.PacketConn", underlay)
	}
	return conn, nil
}

type cachedUDPTarget struct {
	raw string
	udp *net.UDPAddr
	ap  netip.AddrPort
}

// packetConnAdapter adapts xray's UDP conn (net.Conn + net.PacketConn) to
// outbound's netproxy.PacketConn interface.
type packetConnAdapter struct {
	conn       net.Conn
	pc         net.PacketConn
	apReader   udpAddrPortReader
	apWriter   udpAddrPortWriter
	lastTarget atomic.Pointer[cachedUDPTarget]
}

func (a *packetConnAdapter) Read(b []byte) (int, error)  { return a.conn.Read(b) }
func (a *packetConnAdapter) Write(b []byte) (int, error) { return a.conn.Write(b) }
func (a *packetConnAdapter) Close() error                { return a.conn.Close() }
func (a *packetConnAdapter) SetDeadline(t time.Time) error {
	return a.conn.SetDeadline(t)
}
func (a *packetConnAdapter) SetReadDeadline(t time.Time) error {
	return a.conn.SetReadDeadline(t)
}
func (a *packetConnAdapter) SetWriteDeadline(t time.Time) error {
	return a.conn.SetWriteDeadline(t)
}

func (a *packetConnAdapter) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	if a.apReader != nil {
		return a.apReader.ReadFromUDPAddrPort(p)
	}
	n, addr, err := a.pc.ReadFrom(p)
	if err != nil {
		return n, netip.AddrPort{}, err
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		return n, ua.AddrPort(), nil
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return n, netip.AddrPort{}, err
	}
	return n, ap, nil
}

func (a *packetConnAdapter) WriteTo(p []byte, addr string) (int, error) {
	if cached := a.lastTarget.Load(); cached != nil && cached.raw == addr {
		if a.apWriter != nil && cached.ap.IsValid() {
			return a.apWriter.WriteToUDPAddrPort(p, cached.ap)
		}
		return a.pc.WriteTo(p, cached.udp)
	}
	var (
		udpAddr *net.UDPAddr
		ap      netip.AddrPort
	)
	if parsed, err := netip.ParseAddrPort(addr); err == nil {
		ap = parsed
		udpAddr = net.UDPAddrFromAddrPort(ap)
	} else {
		var resolveErr error
		udpAddr, resolveErr = net.ResolveUDPAddr("udp", addr)
		if resolveErr != nil {
			return 0, resolveErr
		}
		ap = udpAddr.AddrPort()
	}
	a.lastTarget.Store(&cachedUDPTarget{raw: addr, udp: udpAddr, ap: ap})
	if a.apWriter != nil && ap.IsValid() {
		return a.apWriter.WriteToUDPAddrPort(p, ap)
	}
	return a.pc.WriteTo(p, udpAddr)
}

func xrayDestination(network, addr string) (xray_net.Destination, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return xray_net.Destination{}, fmt.Errorf("tuic: invalid server address %q: %w", addr, err)
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return xray_net.Destination{}, fmt.Errorf("tuic: invalid server port %q: %w", port, err)
	}
	address := xray_net.ParseAddress(host)
	mn, err := outbound_netproxy.ParseMagicNetwork(network)
	if err == nil && mn.Network == "udp" {
		return xray_net.UDPDestination(address, xray_net.Port(portNumber)), nil
	}
	return xray_net.TCPDestination(address, xray_net.Port(portNumber)), nil
}

// splitHostPort splits a host:port string, returning host and port separately.
// It handles IPv6 addresses in brackets.
func splitHostPort(addr string) (host, port string, err error) {
	host, port, ok := strings.CutLast(addr, ":")
	if !ok {
		return addr, "", nil
	}
	// Strip brackets from IPv6.
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	return host, port, nil
}

func (c *Client) getOrCreateDialer(dialer internet.Dialer) (outbound_netproxy.Dialer, error) {
	if c.closed.Load() {
		return nil, io.ErrClosedPipe
	}
	if h := c.dialerPtr.Load(); h != nil {
		return h.d, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return nil, io.ErrClosedPipe
	}
	if c.dialer == nil && c.dialerErr == nil {
		c.dialer, c.dialerErr = c.newDialer(dialer)
		if c.dialer != nil && c.dialerErr == nil {
			c.dialerPtr.Store(&dialerHolder{d: c.dialer})
		}
	}
	return c.dialer, c.dialerErr
}

// Close implements common.Closable so xray shutdown closes tuic's QUIC pool cleanly.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return nil
	}
	c.closed.Store(true)
	d := c.dialer
	c.dialer = nil
	c.dialerPtr.Store(nil)
	c.mu.Unlock()
	if closer, ok := d.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// Process implements proxy.Outbound.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	d, err := c.getOrCreateDialer(dialer)
	if err != nil {
		return errors.New("tuic: failed to create dialer").Base(err)
	}
	outbounds := xray_session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	destination := ob.Target

	destAddr := destination.NetAddr()

	conn, err := d.DialContext(ctx, "tcp", destAddr)
	if err != nil {
		return errors.New("tuic: failed to dial destination").Base(err)
	}
	defer conn.Close()

	wrapped := &outboundConn{conn}
	postRequest := func() error {
		return xray_buf.Copy(link.Reader, xray_buf.NewWriter(wrapped))
	}
	getResponse := func() error {
		return xray_buf.Copy(xray_buf.NewReader(wrapped), link.Writer)
	}

	responseDoneAndCloseWriter := task.OnSuccess(getResponse, task.Close(link.Writer))
	if err := task.Run(ctx, postRequest, responseDoneAndCloseWriter); err != nil {
		return errors.New("tuic connection ends").Base(err)
	}

	return nil
}

// outboundConn wraps outbound_netproxy.Conn to expose io.Reader/Writer for xray's buf.
type outboundConn struct {
	c outbound_netproxy.Conn
}

func (n *outboundConn) Read(b []byte) (int, error)  { return n.c.Read(b) }
func (n *outboundConn) Write(b []byte) (int, error) { return n.c.Write(b) }

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
