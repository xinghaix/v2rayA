package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/apernet/quic-go"
	v2dns "github.com/v2rayA/v2raya-core/dns"
	"github.com/v2rayA/v2raya-core/hint/tlsutil"
	"github.com/xtls/xray-core/main/commands/base"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
)

var cmdProbeCert = &base.Command{
	UsageLine: "{{.Exec}} probe-cert [-address host:port] [-network tcp|quic] [-sni name] [-alpn h3] [-obfs salamander] [-obfs-password pw] [-timeout 5s] [-bypass] [-iface name]",
	Short:     "Probe a TLS or QUIC peer certificate and print its SHA-256 fingerprint as JSON",
	Long:      "Probe a TLS (TCP) or QUIC (UDP) server's peer certificate without sending application data and emit JSON containing leafSha256, chainSha256, and systemValid.",
}

var (
	probeCertNetwork      = cmdProbeCert.Flag.String("network", "quic", "Transport network: tcp or quic")
	probeCertAddress      = cmdProbeCert.Flag.String("address", "", "Target host:port")
	probeCertSNI          = cmdProbeCert.Flag.String("sni", "", "TLS ServerName (SNI)")
	probeCertALPN         = cmdProbeCert.Flag.String("alpn", "", "Comma-separated ALPN protocol list")
	probeCertObfs         = cmdProbeCert.Flag.String("obfs", "", "Optional QUIC obfuscation (salamander)")
	probeCertObfsPassword = cmdProbeCert.Flag.String("obfs-password", "", "Password for salamander obfuscation")
	probeCertTimeout      = cmdProbeCert.Flag.Duration("timeout", 5*time.Second, "Probe timeout")
	probeCertBypass       = cmdProbeCert.Flag.Bool("bypass", false, "Bypass transparent proxy / TUN interception (SO_MARK / egress interface)")
	probeCertIface        = cmdProbeCert.Flag.String("iface", "", "Physical egress interface for macOS/Windows TUN bypass")
)

type certProbeOptions struct {
	Network      string
	Address      string
	SNI          string
	ALPN         []string
	Obfs         string
	ObfsPassword string
	Timeout      time.Duration
	Bypass       bool
	Iface        string
}

type certProbeResult struct {
	LeafSHA256  string `json:"leafSha256"`
	ChainSHA256 string `json:"chainSha256"`
	SystemValid bool   `json:"systemValid"`
	Subject     string `json:"subject,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
	NotAfter    string `json:"notAfter,omitempty"`
}

func init() {
	cmdProbeCert.Run = executeProbeCert
}

func executeProbeCert(cmd *base.Command, args []string) {
	if strings.TrimSpace(*probeCertAddress) == "" {
		fmt.Fprintln(os.Stderr, "probe-cert: -address is required")
		os.Exit(2)
	}
	var alpn []string
	for _, item := range strings.Split(*probeCertALPN, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			alpn = append(alpn, trimmed)
		}
	}
	res, err := runCertProbe(context.Background(), certProbeOptions{
		Network:      strings.ToLower(strings.TrimSpace(*probeCertNetwork)),
		Address:      strings.TrimSpace(*probeCertAddress),
		SNI:          strings.TrimSpace(*probeCertSNI),
		ALPN:         alpn,
		Obfs:         strings.ToLower(strings.TrimSpace(*probeCertObfs)),
		ObfsPassword: *probeCertObfsPassword,
		Timeout:      *probeCertTimeout,
		Bypass:       *probeCertBypass,
		Iface:        strings.TrimSpace(*probeCertIface),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "probe-cert: %v\n", err)
		os.Exit(1)
	}
	b, err := json.Marshal(res)
	if err != nil {
		fmt.Fprintf(os.Stderr, "probe-cert: marshal result: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(b))
}

func runCertProbe(parent context.Context, opts certProbeOptions) (*certProbeResult, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, opts.Timeout)
	defer cancel()

	var control func(string, string, syscall.RawConn) error
	if opts.Bypass {
		if opts.Iface != "" {
			v2dns.SetEgressInterface(opts.Iface)
			defer v2dns.SetEgressInterface("")
		}
		control = v2dns.DirectSocketControl
	}

	var rawCerts [][]byte
	var err error
	switch opts.Network {
	case "", "quic":
		rawCerts, err = probeQUICCerts(ctx, opts, control)
	case "tcp":
		rawCerts, err = probeTCPCerts(ctx, opts, control)
	default:
		return nil, fmt.Errorf("unsupported network %q (want tcp or quic)", opts.Network)
	}
	if err != nil {
		return nil, err
	}
	return summarizeRawCerts(rawCerts, opts.SNI)
}

func summarizeRawCerts(rawCerts [][]byte, serverName string) (*certProbeResult, error) {
	if len(rawCerts) == 0 {
		return nil, fmt.Errorf("peer presented no certificates")
	}
	leafSum := sha256.Sum256(rawCerts[0])
	chainSum := tlsutil.GenerateChainHash(rawCerts)
	res := &certProbeResult{
		LeafSHA256:  hex.EncodeToString(leafSum[:]),
		ChainSHA256: hex.EncodeToString(chainSum),
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			continue
		}
		certs = append(certs, c)
	}
	if len(certs) > 0 {
		leaf := certs[0]
		res.Subject = leaf.Subject.String()
		res.Issuer = leaf.Issuer.String()
		if !leaf.NotAfter.IsZero() {
			res.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
		}
		intermediates := x509.NewCertPool()
		for _, c := range certs[1:] {
			intermediates.AddCert(c)
		}
		verifyOpts := x509.VerifyOptions{
			DNSName:       serverName,
			Intermediates: intermediates,
			CurrentTime:   time.Now(),
		}
		if _, err := leaf.Verify(verifyOpts); err == nil {
			res.SystemValid = true
		}
	}
	return res, nil
}

func probeTCPCerts(ctx context.Context, opts certProbeOptions, control func(string, string, syscall.RawConn) error) ([][]byte, error) {
	dialer := &net.Dialer{Timeout: opts.Timeout, Control: control}
	rawConn, err := dialer.DialContext(ctx, "tcp", opts.Address)
	if err != nil {
		return nil, err
	}
	defer rawConn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	var captured [][]byte
	var mu sync.Mutex
	tlsCfg := &tls.Config{
		ServerName:         opts.SNI,
		NextProtos:         opts.ALPN,
		InsecureSkipVerify: true, // #nosec G402 -- intentional TOFU peer cert probe
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			mu.Lock()
			captured = cloneRawCerts(rawCerts)
			mu.Unlock()
			return nil
		},
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		mu.Lock()
		got := captured
		mu.Unlock()
		if len(got) > 0 {
			return got, nil
		}
		return nil, err
	}
	mu.Lock()
	got := captured
	mu.Unlock()
	if len(got) == 0 {
		for _, c := range tlsConn.ConnectionState().PeerCertificates {
			got = append(got, append([]byte(nil), c.Raw...))
		}
	}
	return got, nil
}

func probeQUICCerts(ctx context.Context, opts certProbeOptions, control func(string, string, syscall.RawConn) error) ([][]byte, error) {
	host, portStr, err := net.SplitHostPort(opts.Address)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", opts.Address, err)
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q: %w", portStr, err)
	}

	var remoteIP net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		remoteIP = parsed
	} else {
		resolver := &net.Resolver{
			PreferGo: control != nil,
		}
		if control != nil {
			d := &net.Dialer{Timeout: opts.Timeout, Control: control}
			resolver.Dial = d.DialContext
		}
		ips, err := resolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("lookup %q: %w", host, err)
		}
		// Prefer IPv4 when available, matching typical dual-stack client behavior.
		remoteIP = ips[0].IP
		for _, candidate := range ips {
			if candidate.IP.To4() != nil {
				remoteIP = candidate.IP
				break
			}
		}
	}
	remoteAddr := &net.UDPAddr{IP: remoteIP, Port: port}
	udpNet := "udp4"
	if remoteIP.To4() == nil {
		udpNet = "udp6"
	}

	lc := net.ListenConfig{Control: control}
	pktConn, err := lc.ListenPacket(ctx, udpNet, ":0")
	if err != nil {
		return nil, err
	}
	defer pktConn.Close()

	var transportConn net.PacketConn = pktConn
	if opts.Obfs == "salamander" {
		ob, err := salamander.NewSalamanderObfuscator([]byte(opts.ObfsPassword))
		if err != nil {
			return nil, fmt.Errorf("salamander: %w", err)
		}
		transportConn = &salamanderProbeConn{PacketConn: pktConn, obfs: ob}
	}

	tr := &quic.Transport{Conn: transportConn}
	defer tr.Close()

	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	var captured [][]byte
	var mu sync.Mutex
	tlsCfg := &tls.Config{
		ServerName:         opts.SNI,
		NextProtos:         alpn,
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // #nosec G402 -- intentional TOFU peer cert probe
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			mu.Lock()
			captured = cloneRawCerts(rawCerts)
			mu.Unlock()
			return nil
		},
	}
	quicCfg := &quic.Config{
		HandshakeIdleTimeout: opts.Timeout,
		DisablePathManager:   true,
	}
	conn, err := tr.Dial(ctx, remoteAddr, tlsCfg, quicCfg)
	if err != nil {
		mu.Lock()
		got := captured
		mu.Unlock()
		if len(got) > 0 {
			return got, nil
		}
		return nil, err
	}
	defer conn.CloseWithError(0, "")
	mu.Lock()
	got := captured
	mu.Unlock()
	if len(got) == 0 {
		for _, c := range conn.ConnectionState().TLS.PeerCertificates {
			got = append(got, append([]byte(nil), c.Raw...))
		}
	}
	return got, nil
}

func cloneRawCerts(rawCerts [][]byte) [][]byte {
	out := make([][]byte, len(rawCerts))
	for i, c := range rawCerts {
		out[i] = append([]byte(nil), c...)
	}
	return out
}

const salamanderSaltLen = 8

type salamanderProbeConn struct {
	net.PacketConn
	obfs *salamander.SalamanderObfuscator
}

func (c *salamanderProbeConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, len(p)+salamanderSaltLen)
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n <= salamanderSaltLen {
			continue
		}
		outLen := c.obfs.Deobfuscate(buf[:n], p)
		if outLen <= 0 {
			continue
		}
		return outLen, addr, nil
	}
}

func (c *salamanderProbeConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	out := make([]byte, len(p)+salamanderSaltLen)
	n := c.obfs.Obfuscate(p, out)
	if n == 0 {
		return 0, fmt.Errorf("salamander obfuscate failed")
	}
	if _, err := c.PacketConn.WriteTo(out[:n], addr); err != nil {
		return 0, err
	}
	return len(p), nil
}
