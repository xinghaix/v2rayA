package serverObj

import (
	"fmt"
	"net/url"
	"strings"
)

// CertPinTarget describes the TLS or QUIC endpoint parameters needed to probe
// a server's peer certificate for TOFU pinning.
type CertPinTarget struct {
	Network      string   // "tcp" or "quic"
	Address      string   // hostname or IP
	Port         int      // server port
	ServerName   string   // TLS ServerName (SNI)
	ALPN         []string // optional ALPN protocols
	Obfs         string   // optional QUIC obfuscation ("salamander")
	ObfsPassword string   // optional QUIC obfuscation password
}

// Key returns a canonical, lowercase lookup key for storing and retrieving
// auto-pinned certificate fingerprints for this TLS/QUIC endpoint.
func (t CertPinTarget) Key() string {
	return fmt.Sprintf("%s|%s|%d|%s|%s",
		strings.ToLower(strings.TrimSpace(t.Network)),
		strings.ToLower(strings.TrimSpace(t.Address)),
		t.Port,
		strings.ToLower(strings.TrimSpace(t.ServerName)),
		strings.ToLower(strings.TrimSpace(t.Obfs)),
	)
}

// CertPinnable is implemented by TLS/QUIC server types that support
// skip-cert-verify / allowInsecure auto-pinning and peer certificate probing.
type CertPinnable interface {
	IsSkipCertVerify() bool
	GetPinnedPeerCertSha256() string
	GetVerifyPeerCertByName() string
	CertPinTarget() (CertPinTarget, bool)
}

// ShouldAutoPin reports whether obj explicitly opts into skip-cert-verify /
// allowInsecure without an explicit user pin or hostname-verification override,
// returning the probe target needed to pin its certificate.
func ShouldAutoPin(obj ServerObj) (CertPinTarget, bool) {
	p, ok := obj.(CertPinnable)
	if !ok {
		return CertPinTarget{}, false
	}
	if !p.IsSkipCertVerify() {
		return CertPinTarget{}, false
	}
	if strings.TrimSpace(p.GetPinnedPeerCertSha256()) != "" || strings.TrimSpace(p.GetVerifyPeerCertByName()) != "" {
		return CertPinTarget{}, false
	}
	return p.CertPinTarget()
}

// ProbeTargetOf returns the TLS/QUIC certificate probe target for obj
// regardless of whether skip-cert-verify is set, for manual pin fetching.
func ProbeTargetOf(obj ServerObj) (CertPinTarget, bool) {
	p, ok := obj.(CertPinnable)
	if !ok {
		return CertPinTarget{}, false
	}
	return p.CertPinTarget()
}

func parseBoolFlag(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseAllowInsecure(q url.Values) bool {
	for _, key := range []string{
		"allowInsecure",
		"allow_insecure",
		"insecure",
		"skip-cert-verify",
		"skipCertVerify",
		"skip_cert_verify",
	} {
		if parseBoolFlag(q.Get(key)) {
			return true
		}
	}
	return false
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func effectiveAutoPin(explicitPin, verifyByName string, allowInsecure bool, autoPin string) string {
	if strings.TrimSpace(explicitPin) != "" {
		return explicitPin
	}
	if strings.TrimSpace(verifyByName) != "" || !allowInsecure {
		return ""
	}
	return strings.TrimSpace(autoPin)
}
