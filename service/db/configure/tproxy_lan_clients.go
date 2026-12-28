package configure

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

type LanClientFilterMode string

const (
	LanClientFilterAll   LanClientFilterMode = "all"
	LanClientFilterAllow LanClientFilterMode = "allow"
	LanClientFilterDeny  LanClientFilterMode = "deny"
)

type LanClientMatchType string

const (
	LanClientTypeMAC  LanClientMatchType = "mac"
	LanClientTypeIPv4 LanClientMatchType = "ipv4"
	LanClientTypeCIDR LanClientMatchType = "cidr"
	LanClientTypeIPv6 LanClientMatchType = "ipv6"
)

const (
	MaxTproxyLanClientEntries = 256
	MaxLanClientNoteRunes     = 64
)

type LanClientEntry struct {
	Value   string             `json:"value"`
	Type    LanClientMatchType `json:"type"`
	Note    string             `json:"note,omitempty"`
	Enabled bool               `json:"enabled"`
}

type TproxyLanClients struct {
	Mode       LanClientFilterMode `json:"mode"`
	ProxyLocal *bool               `json:"proxyLocal,omitempty"`
	Entries    []LanClientEntry    `json:"entries"`
}

func DefaultTproxyLanClients() TproxyLanClients {
	return TproxyLanClients{
		Mode:    LanClientFilterAll,
		Entries: []LanClientEntry{},
	}
}

func (c TproxyLanClients) IsFilterActive() bool {
	return c.Mode == LanClientFilterAllow || c.Mode == LanClientFilterDeny
}

// ShouldProxyLocal reports whether router/host-originated traffic (OUTPUT,
// loopback, and /etc/resolv.conf hijack) should be transparently intercepted.
// Mode "all" always intercepts host traffic. When a LAN client filter is
// active, "allow" defaults to false (preventing host services such as dnsmasq
// from leaking bypassed clients' DNS queries into v2raya_core) and "deny"
// defaults to true.
func (c TproxyLanClients) ShouldProxyLocal() bool {
	switch c.Mode {
	case LanClientFilterAllow:
		if c.ProxyLocal != nil {
			return *c.ProxyLocal
		}
		return false
	case LanClientFilterDeny:
		if c.ProxyLocal != nil {
			return *c.ProxyLocal
		}
		return true
	default:
		return true
	}
}

func (c TproxyLanClients) ActiveEntries() []LanClientEntry {
	if len(c.Entries) == 0 {
		return nil
	}
	out := make([]LanClientEntry, 0, len(c.Entries))
	for _, e := range c.Entries {
		if e.Enabled {
			out = append(out, e)
		}
	}
	return out
}

// ParseLanClientValue validates and canonicalizes a MAC, IPv4, IPv4 CIDR, or
// IPv6/IPv6 CIDR entry. Output is reconstructed solely from parsed Go network
// types so it is safe to interpolate into firewall commands.
func ParseLanClientValue(raw string) (string, LanClientMatchType, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("client address must not be empty")
	}
	// Try 6-byte IEEE 802 MAC first (colon or hyphen separated).
	if len(s) == 17 && (strings.Count(s, ":") == 5 || strings.Count(s, "-") == 5) {
		hw, err := net.ParseMAC(s)
		if err != nil || len(hw) != 6 {
			return "", "", fmt.Errorf("invalid MAC address %q", raw)
		}
		allZero := true
		allFF := true
		for _, b := range hw {
			if b != 0 {
				allZero = false
			}
			if b != 0xff {
				allFF = false
			}
		}
		if allZero || allFF || hw[0]&1 == 1 {
			return "", "", fmt.Errorf("MAC address %q must be a unicast address", raw)
		}
		return strings.ToUpper(hw.String()), LanClientTypeMAC, nil
	}
	// Try CIDR prefix before single IP.
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", "", fmt.Errorf("invalid CIDR %q", raw)
		}
		addr := p.Addr()
		if addr.Zone() != "" {
			return "", "", fmt.Errorf("CIDR %q must not include a zone", raw)
		}
		if p.Bits() == 0 {
			return "", "", fmt.Errorf("CIDR %q must not match the entire address space (/0)", raw)
		}
		if addr.Is4In6() {
			v4Bits := p.Bits() - 96
			if v4Bits <= 0 {
				return "", "", fmt.Errorf("invalid IPv4 CIDR %q", raw)
			}
			p = netip.PrefixFrom(addr.Unmap(), v4Bits)
			addr = p.Addr()
		}
		masked := p.Masked()
		if masked.Addr().IsMulticast() {
			return "", "", fmt.Errorf("CIDR %q must not be multicast", raw)
		}
		if addr.Is4() {
			return masked.String(), LanClientTypeCIDR, nil
		}
		return masked.String(), LanClientTypeIPv6, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", "", fmt.Errorf("invalid MAC, IP, or CIDR %q", raw)
	}
	if addr.Zone() != "" {
		return "", "", fmt.Errorf("IP address %q must not include a zone", raw)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return "", "", fmt.Errorf("IP address %q must be a unicast host address", raw)
	}
	if addr.Is4() {
		return addr.String(), LanClientTypeIPv4, nil
	}
	return addr.String(), LanClientTypeIPv6, nil
}

func sanitizeLanClientNote(raw string) (string, error) {
	note := strings.TrimSpace(raw)
	for _, r := range note {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("note must not contain control characters")
		}
	}
	if utf8.RuneCountInString(note) > MaxLanClientNoteRunes {
		return "", fmt.Errorf("note exceeds maximum length of %d characters", MaxLanClientNoteRunes)
	}
	return note, nil
}

// NormalizeTproxyLanClients validates and canonicalizes a LAN client filter
// configuration. Unknown modes, malformed addresses, and duplicate entries are
// rejected.
func NormalizeTproxyLanClients(in TproxyLanClients) (TproxyLanClients, error) {
	mode := LanClientFilterMode(strings.TrimSpace(string(in.Mode)))
	if mode == "" {
		mode = LanClientFilterAll
	}
	switch mode {
	case LanClientFilterAll, LanClientFilterAllow, LanClientFilterDeny:
	default:
		return TproxyLanClients{}, fmt.Errorf("invalid mode %q: expected all, allow, or deny", in.Mode)
	}
	if len(in.Entries) > MaxTproxyLanClientEntries {
		return TproxyLanClients{}, fmt.Errorf("too many entries (%d): maximum is %d", len(in.Entries), MaxTproxyLanClientEntries)
	}
	entries := make([]LanClientEntry, 0, len(in.Entries))
	seen := make(map[string]struct{}, len(in.Entries))
	for i, raw := range in.Entries {
		val, typ, err := ParseLanClientValue(raw.Value)
		if err != nil {
			return TproxyLanClients{}, fmt.Errorf("entry %d: %w", i+1, err)
		}
		if _, dup := seen[val]; dup {
			return TproxyLanClients{}, fmt.Errorf("duplicate client entry %q", val)
		}
		seen[val] = struct{}{}
		note, err := sanitizeLanClientNote(raw.Note)
		if err != nil {
			return TproxyLanClients{}, fmt.Errorf("entry %d: %w", i+1, err)
		}
		entries = append(entries, LanClientEntry{
			Value:   val,
			Type:    typ,
			Note:    note,
			Enabled: raw.Enabled,
		})
	}
	var proxyLocal *bool
	if mode == LanClientFilterAllow || mode == LanClientFilterDeny {
		v := (TproxyLanClients{Mode: mode, ProxyLocal: in.ProxyLocal}).ShouldProxyLocal()
		proxyLocal = &v
	}
	return TproxyLanClients{
		Mode:       mode,
		ProxyLocal: proxyLocal,
		Entries:    entries,
	}, nil
}
