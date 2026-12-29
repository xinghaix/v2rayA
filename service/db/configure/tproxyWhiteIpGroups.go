package configure

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	MaxTproxyWhiteIpCountryCodes = 64
	MaxTproxyWhiteIpCustomEntries = 4096
	TproxyWhiteIpNoneSentinel     = "NONE"
)

type TproxyWhiteIpGroups struct {
	CountryCodes []string `json:"countryCodes"`
	CustomIps    []string `json:"customIps"`
}

func isValidWhiteIpCountryCode(code string) bool {
	if len(code) == 0 || len(code) > 32 {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// NormalizeTproxyWhiteIpGroups validates and canonicalizes direct-bypass IP
// group entries before persistence and kernel firewall rule generation.
func NormalizeTproxyWhiteIpGroups(cfg TproxyWhiteIpGroups) (TproxyWhiteIpGroups, error) {
	codes := make([]string, 0, len(cfg.CountryCodes))
	seenCodes := make(map[string]struct{}, len(cfg.CountryCodes))
	for _, raw := range cfg.CountryCodes {
		code := strings.ToUpper(strings.TrimSpace(raw))
		if code == "" {
			continue
		}
		if !isValidWhiteIpCountryCode(code) {
			return TproxyWhiteIpGroups{}, fmt.Errorf("invalid country code %q", raw)
		}
		if code == TproxyWhiteIpNoneSentinel {
			continue
		}
		if _, dup := seenCodes[code]; dup {
			continue
		}
		seenCodes[code] = struct{}{}
		codes = append(codes, code)
	}
	if len(codes) > MaxTproxyWhiteIpCountryCodes {
		return TproxyWhiteIpGroups{}, fmt.Errorf("too many country codes: maximum is %d", MaxTproxyWhiteIpCountryCodes)
	}
	// Persist the explicit NONE sentinel when no built-in groups are selected so
	// startup seeding in pre_database.go does not restore PRIVATE on restart.
	if len(codes) == 0 {
		codes = []string{TproxyWhiteIpNoneSentinel}
	}

	customIps := make([]string, 0, len(cfg.CustomIps))
	seenIps := make(map[string]struct{}, len(cfg.CustomIps))
	for _, raw := range cfg.CustomIps {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var canonical string
		if strings.Contains(s, "/") {
			prefix, err := netip.ParsePrefix(s)
			if err != nil {
				return TproxyWhiteIpGroups{}, fmt.Errorf("invalid custom IP/CIDR %q", raw)
			}
			if prefix.Bits() == 0 {
				return TproxyWhiteIpGroups{}, fmt.Errorf("wildcard CIDR %q is not allowed in direct whitelist", raw)
			}
			canonical = prefix.Masked().String()
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil || addr.Zone() != "" {
				return TproxyWhiteIpGroups{}, fmt.Errorf("invalid custom IP/CIDR %q", raw)
			}
			canonical = addr.Unmap().String()
		}
		if _, dup := seenIps[canonical]; dup {
			continue
		}
		seenIps[canonical] = struct{}{}
		customIps = append(customIps, canonical)
	}
	if len(customIps) > MaxTproxyWhiteIpCustomEntries {
		return TproxyWhiteIpGroups{}, fmt.Errorf("too many custom IP entries: maximum is %d", MaxTproxyWhiteIpCustomEntries)
	}

	return TproxyWhiteIpGroups{
		CountryCodes: codes,
		CustomIps:    customIps,
	}, nil
}
