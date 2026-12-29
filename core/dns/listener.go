package dns

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// Handler is the interface for processing DNS queries.
// Implementations must be safe for concurrent use.
type Handler interface {
	// HandleQuery processes a DNS query and returns a response.
	// The context may carry a deadline for timeout control.
	HandleQuery(ctx context.Context, query *DnsQuery) (*DnsResponse, error)
}

// serverPair holds UDP and TCP server instances for a single listen address.
type serverPair struct {
	udp *dns.Server
	tcp *dns.Server
}

// DnsListener listens for DNS queries on one or more addresses (UDP + TCP per address).
type DnsListener struct {
	config  *DnsListenerConfig
	handler Handler
	servers []serverPair
	wg      sync.WaitGroup
	ctx     context.Context
	cancel  context.CancelFunc
}

// NewDnsListener creates a new DnsListener with the given config and handler.
func NewDnsListener(config *DnsListenerConfig, handler Handler) *DnsListener {
	return &DnsListener{
		config:  config,
		handler: handler,
	}
}

type boundPair struct {
	addr        string
	udpConn     net.PacketConn
	tcpListener net.Listener
}

// listenerListenConfig sets SO_MARK=0x80 on Linux listener sockets (no-op on
// macOS/Windows and ignored when unprivileged) so replies sent back to LAN
// clients bypass transparent proxy OUTPUT chains unconditionally.
func listenerListenConfig() net.ListenConfig {
	return net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = setSocketMark(fd)
			})
		},
	}
}

// Start binds all configured UDP and TCP sockets before serving and waits for
// each dns.Server to enter its started state so Stop/Shutdown can never race
// with ActivateAndServe.
func (l *DnsListener) Start() error {
	if l.config == nil {
		return fmt.Errorf("dns listener: config is nil")
	}
	if l.handler == nil {
		return fmt.Errorf("dns listener: handler is nil")
	}
	if err := l.config.Validate(); err != nil {
		return fmt.Errorf("dns listener: invalid config: %w", err)
	}

	// Collect all listen addresses (primary + extras).
	allAddrs := make([]string, 0, 1+len(l.config.ExtraListenAddrs))
	allAddrs = append(allAddrs, l.config.ListenAddr)
	allAddrs = append(allAddrs, l.config.ExtraListenAddrs...)

	// Bind every address up front so a late bind failure closes earlier sockets
	// directly without racing ActivateAndServe/Shutdown.
	listenCfg := listenerListenConfig()
	bound := make([]boundPair, 0, len(allAddrs))
	closeBound := func() {
		for _, b := range bound {
			_ = b.udpConn.Close()
			_ = b.tcpListener.Close()
		}
	}
	for _, addr := range allAddrs {
		udpConn, err := listenCfg.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			closeBound()
			return fmt.Errorf("dns listener: %s: listen udp: %w", addr, err)
		}
		tcpListener, err := listenCfg.Listen(context.Background(), "tcp", addr)
		if err != nil {
			_ = udpConn.Close()
			closeBound()
			return fmt.Errorf("dns listener: %s: listen tcp: %w", addr, err)
		}
		bound = append(bound, boundPair{
			addr:        addr,
			udpConn:     udpConn,
			tcpListener: tcpListener,
		})
	}

	l.ctx, l.cancel = context.WithCancel(context.Background())
	timeout := time.Duration(l.config.Timeout) * time.Second

	for _, b := range bound {
		pair := l.serveBoundPair(b, timeout)
		l.servers = append(l.servers, pair)
	}

	return nil
}

// serveBoundPair activates UDP and TCP dns.Servers for an already-bound pair
// and waits until both servers report started (or exit early).
func (l *DnsListener) serveBoundPair(b boundPair, timeout time.Duration) serverPair {
	udpStarted := make(chan struct{})
	udpExited := make(chan struct{})
	var udpOnce sync.Once
	udpSrv := &dns.Server{
		Addr:              b.addr,
		Net:               "udp",
		PacketConn:        b.udpConn,
		Handler:           dns.HandlerFunc(l.handlePacket),
		UDPSize:           1452,
		ReadTimeout:       timeout,
		WriteTimeout:      timeout,
		NotifyStartedFunc: func() { udpOnce.Do(func() { close(udpStarted) }) },
	}

	tcpStarted := make(chan struct{})
	tcpExited := make(chan struct{})
	var tcpOnce sync.Once
	tcpSrv := &dns.Server{
		Addr:              b.addr,
		Net:               "tcp",
		Listener:          b.tcpListener,
		Handler:           dns.HandlerFunc(l.handlePacket),
		ReadTimeout:       timeout,
		WriteTimeout:      timeout,
		NotifyStartedFunc: func() { tcpOnce.Do(func() { close(tcpStarted) }) },
	}

	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		defer close(udpExited)
		log.Printf("[dns] UDP listener starting on %s", b.addr)
		if err := udpSrv.ActivateAndServe(); err != nil {
			log.Printf("[dns] UDP listener stopped: %v", err)
		}
	}()

	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		defer close(tcpExited)
		log.Printf("[dns] TCP listener starting on %s", b.addr)
		if err := tcpSrv.ActivateAndServe(); err != nil {
			log.Printf("[dns] TCP listener stopped: %v", err)
		}
	}()

	select {
	case <-udpStarted:
	case <-udpExited:
	}
	select {
	case <-tcpStarted:
	case <-tcpExited:
	}

	return serverPair{udp: udpSrv, tcp: tcpSrv}
}

// Stop gracefully shuts down all listeners.
func (l *DnsListener) Stop() error {
	if l.cancel != nil {
		l.cancel()
	}

	var lastErr error
	for _, pair := range l.servers {
		if pair.udp != nil {
			if err := pair.udp.Shutdown(); err != nil {
				log.Printf("[dns] UDP shutdown error: %v", err)
				lastErr = err
			}
		}
		if pair.tcp != nil {
			if err := pair.tcp.Shutdown(); err != nil {
				log.Printf("[dns] TCP shutdown error: %v", err)
				lastErr = err
			}
		}
	}

	l.wg.Wait()
	l.servers = nil

	if lastErr != nil {
		return fmt.Errorf("dns listener: shutdown error: %w", lastErr)
	}
	return nil
}

// handlePacket is the callback invoked by miekg/dns for each incoming query.
func (l *DnsListener) handlePacket(w dns.ResponseWriter, msg *dns.Msg) {
	if msg == nil {
		return
	}
	if len(msg.Question) == 0 {
		log.Printf("[dns] received message with no questions from %s", w.RemoteAddr())
		return
	}

	q := msg.Question[0]
	clientAddr := w.RemoteAddr()

	// A query carrying this process's own token has been sent back to us by an
	// upstream — a local resolver that forwards to v2rayA while a rule points
	// back at that resolver. Answering it would start the loop again.
	if carriesOwnToken(msg) {
		loopDetected(q, clientAddr)
		m := new(dns.Msg)
		m.SetRcode(msg, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}

	query := &DnsQuery{
		Name:   q.Name,
		QType:  QueryType(q.Qtype),
		rawReq: msg,
	}

	switch addr := clientAddr.(type) {
	case *net.UDPAddr:
		query.ClientIP = addr.IP
		maxLen := dns.MinMsgSize
		if opt := msg.IsEdns0(); opt != nil && int(opt.UDPSize()) > maxLen {
			maxLen = int(opt.UDPSize())
		}
		query.maxWireLen = maxLen
	case *net.TCPAddr:
		query.ClientIP = addr.IP
		query.maxWireLen = 65535
	default:
		query.maxWireLen = dns.MinMsgSize
	}

	if dnsDebugEnabled {
		dnsLogf("[dns] query: %s %s from %s", dns.Type(q.Qtype).String(), q.Name, clientAddr.String())
	}

	ctx, cancel := context.WithTimeout(l.ctx, time.Duration(l.config.Timeout)*time.Second)
	defer cancel()

	resp, err := l.handler.HandleQuery(ctx, query)
	if err != nil {
		log.Printf("[dns] error handling query %s %s: %v", dns.Type(q.Qtype).String(), q.Name, err)
		m := new(dns.Msg)
		m.SetReply(msg)
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
		return
	}

	if resp != nil && len(resp.wireReply) > 0 {
		_, writeErr := w.Write(resp.wireReply)
		releaseWireReplyBuf(resp.wirePoolBuf)
		if writeErr != nil {
			log.Printf("[dns] error writing response to %s: %v", clientAddr, writeErr)
		}
		return
	}

	var m *dns.Msg
	if resp != nil && resp.RawMsg != nil {
		if resp.ownedRawMsg {
			m = resp.RawMsg
		} else {
			// Copy before mutating headers/EDNS so any RawMsg shared with DnsCache
			// remains immutable.
			m = resp.RawMsg.Copy()
		}
		origRcode := m.Rcode
		m.SetReply(msg)
		m.Rcode = origRcode
	} else {
		m = new(dns.Msg)
		m.SetReply(msg)
		if resp != nil {
			m.Rcode = resp.Rcode
			m.Answer = resp.Answer
			m.Ns = resp.Authority
			m.Extra = resp.Additional
		}
	}

	sanitizeForClient(m, msg)
	if err := w.WriteMsg(m); err != nil {
		log.Printf("[dns] error writing response to %s: %v", clientAddr, err)
	}
}

// sanitizeForClient makes the response match what the client asked for.
// The upstream answer carries the module's own OPT record — with the loop
// token and whatever DO flag the upstream echoed — and, when the upstream
// was asked with DO, RRSIG records. A client that sent no OPT must get
// none back, and one that did gets a fresh OPT with its own DO bit;
// macOS's resolver waits out its full timeout on a response whose EDNS
// does not match its query.
func sanitizeForClient(m, query *dns.Msg) {
	clientOpt := query.IsEdns0()
	extra := m.Extra[:0:0]
	for _, rr := range m.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	m.Extra = extra
	wantSigs := clientOpt != nil && clientOpt.Do()
	if !wantSigs {
		m.Answer = dropSigs(m.Answer)
		m.Ns = dropSigs(m.Ns)
		m.Extra = dropSigs(m.Extra)
	}
	if clientOpt != nil {
		size := clientOpt.UDPSize()
		if size < dns.MinMsgSize {
			size = dns.MinMsgSize
		}
		m.SetEdns0(size, clientOpt.Do())
	}
}

func dropSigs(rrs []dns.RR) []dns.RR {
	out := rrs[:0:0]
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeRRSIG {
			out = append(out, rr)
		}
	}
	return out
}

// Healthy returns true if all listeners are active.
func (l *DnsListener) Healthy() bool {
	if len(l.servers) == 0 || l.ctx == nil {
		return false
	}
	select {
	case <-l.ctx.Done():
		return false
	default:
		return true
	}
}
