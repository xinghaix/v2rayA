package dns

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// GeositeEntryKind identifies the domain pattern type streamed from geosite.dat.
type GeositeEntryKind uint8

const (
	GeositeEntryExact GeositeEntryKind = iota
	GeositeEntrySuffix
	GeositeEntryRegex
	GeositeEntryKeyword
)

// GeositeResolver resolves a geosite tag (e.g. "cn", "geolocation-!cn")
// into domain and suffix patterns. Returns (domains, suffixes) where
// domains are for exact/full matching and suffixes for suffix matching.
// Nil means the tag is not recognized/loaded.
type GeositeResolver func(tag string) (domains, suffixes []string)

// GeositeStreamResolver streams geosite patterns directly into visit without
// materializing intermediate []string or protobuf struct slices.
// Returns true when tag was handled (whether or not entries were found).
type GeositeStreamResolver func(tag string, visit func(kind GeositeEntryKind, value []byte)) bool

// ExternalDomainMatcher builds a matcher for a geosite/ext expression (e.g.
// "geosite:cn", "geosite:google@cn", "ext:LoyalsoldierSite.dat:gfw").
// The returned function receives a normalized domain (ASCII-lowercased, no
// trailing dot). Returning (nil, true) means the expression was handled and
// skipped (e.g. missing tag); returning (nil, false) allows fallback expansion.
type ExternalDomainMatcher func(expr string) (match func(normDomain string) bool, handled bool)

// RuleMatcher is the interface for DNS query rule matchers.
type RuleMatcher interface {
	// Match checks whether the given query matches this rule.
	Match(query *DnsQuery) bool
	// Type returns the matcher type description (e.g., "domain", "ip", "querytype", "clientip").
	Type() string
	// Value returns the matcher value description.
	Value() string
}

// normalizeDomainForMatch strips a trailing dot and ASCII-lowercases s.
// When s is already lowercase ASCII, it returns a sub-slice of s with zero allocations.
func normalizeDomainForMatch(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := make([]byte, len(s))
			copy(b, s[:i])
			for j := i; j < len(s); j++ {
				c := s[j]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				b[j] = c
			}
			return string(b)
		}
	}
	return s
}

func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := make([]byte, len(s))
			copy(b, s[:i])
			for j := i; j < len(s); j++ {
				c := s[j]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				b[j] = c
			}
			return string(b)
		}
	}
	return s
}

// DomainRule matches DNS queries by domain name.
// It supports exact match, suffix match (wildcard), keyword match, and regex match.
type DomainRule struct {
	Domain    string
	IsSuffix  bool // true: match suffix like .example.com; false: exact match
	IsKeyword bool // true: substring match
	IsRegex   bool // true: regex match
	Re        *regexp.Regexp
}

// Match checks if the query domain matches this domain rule.
func (r *DomainRule) Match(query *DnsQuery) bool {
	name := normalizeDomainForMatch(query.Name)

	if r.IsRegex {
		return r.Re.MatchString(name)
	}

	if r.IsKeyword {
		kw := asciiLower(strings.TrimSpace(r.Domain))
		return kw != "" && strings.Contains(name, kw)
	}

	domain := normalizeDomainForMatch(r.Domain)
	if r.IsSuffix {
		// Suffix match: domain ".example.com" matches "sub.example.com",
		// whereas "example.com" matches "example.com" and "sub.example.com".
		if strings.HasPrefix(domain, ".") {
			return strings.HasSuffix(name, domain)
		}
		if name == domain {
			return true
		}
		return len(name) > len(domain) &&
			name[len(name)-len(domain)-1] == '.' &&
			strings.HasSuffix(name, domain)
	}

	return name == domain
}

// Type returns the matcher type.
func (r *DomainRule) Type() string {
	if r.IsRegex {
		return "domain_regex"
	}
	if r.IsKeyword {
		return "domain_keyword"
	}
	if r.IsSuffix {
		return "domain_suffix"
	}
	return "domain"
}

// Value returns the matcher value.
func (r *DomainRule) Value() string {
	return r.Domain
}

// DomainGroupMatcher compiles exact, suffix, subdomain-only, keyword, regex,
// and external (xray DomainReg) matchers from a single rule.
type DomainGroupMatcher struct {
	exact    compactDomainSet
	suffix   compactDomainSet
	subOnly  compactDomainSet
	keywords []string
	regexes  []*regexp.Regexp
	external []func(normDomain string) bool
	count    int
}

func (m *DomainGroupMatcher) addExact(d string) {
	norm := normalizeDomainForMatch(d)
	if norm == "" {
		return
	}
	if m.exact.addNormalizedString(norm) {
		m.count++
	}
}

func (m *DomainGroupMatcher) addExactBytes(b []byte) {
	var buf [256]byte
	norm := normalizeDomainBytes(b, &buf)
	if len(norm) == 0 {
		return
	}
	if m.exact.addNormalizedBytes(norm) {
		m.count++
	}
}

func (m *DomainGroupMatcher) addSuffix(d string) {
	norm := normalizeDomainForMatch(d)
	if norm == "" {
		return
	}
	if strings.HasPrefix(norm, ".") {
		trimmed := strings.TrimPrefix(norm, ".")
		if trimmed == "" {
			return
		}
		if m.subOnly.addNormalizedString(trimmed) {
			m.count++
		}
		return
	}
	if m.suffix.addNormalizedString(norm) {
		m.count++
	}
}

func (m *DomainGroupMatcher) addSuffixBytes(b []byte) {
	var buf [256]byte
	norm := normalizeDomainBytes(b, &buf)
	if len(norm) == 0 {
		return
	}
	if norm[0] == '.' {
		trimmed := norm[1:]
		if len(trimmed) == 0 {
			return
		}
		if m.subOnly.addNormalizedBytes(trimmed) {
			m.count++
		}
		return
	}
	if m.suffix.addNormalizedBytes(norm) {
		m.count++
	}
}

func (m *DomainGroupMatcher) addKeyword(kw string) {
	norm := asciiLower(strings.TrimSpace(kw))
	if norm == "" {
		return
	}
	m.keywords = append(m.keywords, norm)
	m.count++
}

func (m *DomainGroupMatcher) addKeywordBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	m.addKeyword(string(b))
}

func (m *DomainGroupMatcher) addRegex(re *regexp.Regexp) {
	if re == nil {
		return
	}
	m.regexes = append(m.regexes, re)
	m.count++
}

func (m *DomainGroupMatcher) addExternal(fn func(normDomain string) bool) {
	if fn == nil {
		return
	}
	m.external = append(m.external, fn)
	m.count++
}

func (m *DomainGroupMatcher) seal() {
	m.exact.seal()
	m.suffix.seal()
	m.subOnly.seal()
}

func (m *DomainGroupMatcher) Match(query *DnsQuery) bool {
	name := normalizeDomainForMatch(query.Name)
	if m.exact.len() > 0 && m.exact.contains(name) {
		return true
	}
	if m.suffix.len() > 0 {
		if m.suffix.contains(name) {
			return true
		}
		for rem := name; ; {
			dot := strings.IndexByte(rem, '.')
			if dot < 0 {
				break
			}
			rem = rem[dot+1:]
			if m.suffix.contains(rem) {
				return true
			}
		}
	}
	if m.subOnly.len() > 0 {
		for rem := name; ; {
			dot := strings.IndexByte(rem, '.')
			if dot < 0 {
				break
			}
			rem = rem[dot+1:]
			if m.subOnly.contains(rem) {
				return true
			}
		}
	}
	for _, kw := range m.keywords {
		if strings.Contains(name, kw) {
			return true
		}
	}
	for _, re := range m.regexes {
		if re.MatchString(name) {
			return true
		}
	}
	for _, fn := range m.external {
		if fn(name) {
			return true
		}
	}
	return false
}

func (m *DomainGroupMatcher) Type() string {
	return "domain_group"
}

func (m *DomainGroupMatcher) Value() string {
	return fmt.Sprintf("%d domain patterns", m.count)
}

// neverMatchRule ensures a rule whose domain constraints all failed to resolve
// (e.g. a missing geosite tag) fails closed instead of becoming a catch-all.
type neverMatchRule struct{}

func (neverMatchRule) Match(*DnsQuery) bool { return false }
func (neverMatchRule) Type() string         { return "never" }
func (neverMatchRule) Value() string        { return "unresolved" }

// IPRule matches DNS queries by response IP CIDR range.
// Note: This matcher is used for response IP-based filtering.
// For query-time matching, it checks against the query name's resolved IPs
// (pre-match mode) or is used in post-processing.
type IPRule struct {
	CIDR *net.IPNet
}

// Match checks if the client IP or any embedded IP matches this rule.
// For request-time use, this typically matches the query's ClientIP against
// the CIDR range. Response-time matching would check answer records.
func (r *IPRule) Match(query *DnsQuery) bool {
	if r.CIDR == nil {
		return false
	}
	return r.CIDR.Contains(query.ClientIP)
}

// Type returns the matcher type.
func (r *IPRule) Type() string {
	return "ip"
}

// Value returns the matcher value.
func (r *IPRule) Value() string {
	if r.CIDR == nil {
		return ""
	}
	return r.CIDR.String()
}

// QueryTypeRule matches DNS queries by query type (A, AAAA, etc.).
type QueryTypeRule struct {
	QType QueryType
}

// Match checks if the query type matches this rule.
func (r *QueryTypeRule) Match(query *DnsQuery) bool {
	return r.QType == query.QType
}

// Type returns the matcher type.
func (r *QueryTypeRule) Type() string {
	return "query_type"
}

// Value returns the matcher value.
func (r *QueryTypeRule) Value() string {
	return fmt.Sprintf("%d", uint16(r.QType))
}

// ClientIPRule matches DNS queries by client IP CIDR range.
type ClientIPRule struct {
	CIDR *net.IPNet
}

// Match checks if the query's client IP matches this rule.
func (r *ClientIPRule) Match(query *DnsQuery) bool {
	if r.CIDR == nil || query.ClientIP == nil {
		return false
	}
	return r.CIDR.Contains(query.ClientIP)
}

// Type returns the matcher type.
func (r *ClientIPRule) Type() string {
	return "client_ip"
}

// Value returns the matcher value.
func (r *ClientIPRule) Value() string {
	if r.CIDR == nil {
		return ""
	}
	return r.CIDR.String()
}

// OrMatcher matches if ANY of its child matchers match (OR logic).
// It is used to group matchers from the same rule field together,
// so that multiple domain patterns from a geosite expansion are OR-ed.
type OrMatcher struct {
	Matchers []RuleMatcher
}

// Match returns true if any child matcher matches.
func (m *OrMatcher) Match(query *DnsQuery) bool {
	for _, matcher := range m.Matchers {
		if matcher.Match(query) {
			return true
		}
	}
	return false
}

// Type returns the matcher type.
func (m *OrMatcher) Type() string {
	return "or_group"
}

// Value returns a description of the group.
func (m *OrMatcher) Value() string {
	return fmt.Sprintf("%d matchers", len(m.Matchers))
}

// parseCIDR parses a CIDR string and returns the IPNet.
// Supports both regular CIDR (e.g., "10.0.0.0/8") and single IP (e.g., "10.0.0.1").
func parseCIDR(s string) (*net.IPNet, error) {
	if strings.Contains(s, "/") {
		_, cidr, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		return cidr, nil
	}
	// Single IP: treat as /32 for IPv4 or /128 for IPv6
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address %q", s)
	}
	if ip.To4() != nil {
		_, cidr, err := net.ParseCIDR(s + "/32")
		if err != nil {
			return nil, err
		}
		return cidr, nil
	}
	_, cidr, err := net.ParseCIDR(s + "/128")
	if err != nil {
		return nil, err
	}
	return cidr, nil
}

// BuildMatchers constructs a list of RuleMatcher from a DnsRule configuration.
//
// Matching semantics: within each field group, matchers are OR-ed (any one match
// is sufficient); across different field groups, matchers are AND-ed (all groups
// must match). For example, a rule with domain=["geosite:cn"] and query_type=[A]
// matches if the domain is in geosite:cn AND the query type is A.
//
// If a resolver is provided, geosite tags (e.g. "geosite:cn") are expanded into
// individual domain matchers, all grouped into a single OR group.
func BuildMatchers(rule *DnsRule, resolver GeositeResolver) ([]RuleMatcher, error) {
	return BuildMatchersWithStream(rule, resolver, nil)
}

func isExternalDomainExpr(d string) bool {
	return strings.HasPrefix(d, "geosite:") ||
		strings.HasPrefix(d, "ext:") ||
		strings.HasPrefix(d, "ext-domain:") ||
		strings.HasPrefix(d, "ext-site:")
}

// BuildMatchersWithStream behaves like BuildMatchers but prefers streamResolver
// when non-nil so large geosite tags populate compactDomainSet directly without
// allocating intermediate []string slices.
func BuildMatchersWithStream(rule *DnsRule, resolver GeositeResolver, streamResolver GeositeStreamResolver) ([]RuleMatcher, error) {
	return BuildMatchersWithResolvers(rule, resolver, streamResolver, nil)
}

// BuildMatchersWithResolvers constructs RuleMatchers from a DnsRule, preferring
// externalMatcher for geosite:/ext: expressions (so core/main can share xray's
// geodata.DomainReg matchers with zero duplicate residency) and falling back to
// streamResolver / resolver when externalMatcher is nil or declines an expression.
func BuildMatchersWithResolvers(rule *DnsRule, resolver GeositeResolver, streamResolver GeositeStreamResolver, externalMatcher ExternalDomainMatcher) ([]RuleMatcher, error) {
	// Collect matchers by field group. Each group uses OR logic internally.
	var domainGroup DomainGroupMatcher
	var singleDomain *DomainRule
	var ipMatchers []RuleMatcher
	var qtypeMatchers []RuleMatcher
	var clientIPMatchers []RuleMatcher
	hasDomainConstraint := false

	flushSingle := func() {
		if singleDomain == nil {
			return
		}
		switch {
		case singleDomain.IsRegex:
			domainGroup.addRegex(singleDomain.Re)
		case singleDomain.IsKeyword:
			domainGroup.addKeyword(singleDomain.Domain)
		case singleDomain.IsSuffix:
			domainGroup.addSuffix(singleDomain.Domain)
		default:
			domainGroup.addExact(singleDomain.Domain)
		}
		singleDomain = nil
	}

	addExact := func(d string) {
		norm := normalizeDomainForMatch(d)
		if norm == "" {
			return
		}
		if domainGroup.count == 0 && singleDomain == nil {
			singleDomain = &DomainRule{Domain: norm}
			return
		}
		flushSingle()
		domainGroup.addExact(norm)
	}

	addSuffix := func(d string) {
		norm := normalizeDomainForMatch(d)
		if norm == "" {
			return
		}
		if domainGroup.count == 0 && singleDomain == nil {
			singleDomain = &DomainRule{Domain: norm, IsSuffix: true}
			return
		}
		flushSingle()
		domainGroup.addSuffix(norm)
	}

	addKeyword := func(kw string) {
		norm := asciiLower(strings.TrimSpace(kw))
		if norm == "" {
			return
		}
		if domainGroup.count == 0 && singleDomain == nil {
			singleDomain = &DomainRule{Domain: norm, IsKeyword: true}
			return
		}
		flushSingle()
		domainGroup.addKeyword(norm)
	}

	addRegex := func(pattern string) error {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("invalid domain regex %q: %w", pattern, err)
		}
		if domainGroup.count == 0 && singleDomain == nil {
			singleDomain = &DomainRule{Domain: pattern, IsRegex: true, Re: re}
			return nil
		}
		flushSingle()
		domainGroup.addRegex(re)
		return nil
	}

	addGeositeEntry := func(dom string) {
		switch {
		case strings.HasPrefix(dom, "regexp:"):
			if re, err := regexp.Compile(strings.TrimPrefix(dom, "regexp:")); err == nil {
				domainGroup.addRegex(re)
			}
		case strings.HasPrefix(dom, "keyword:"):
			domainGroup.addKeyword(strings.TrimPrefix(dom, "keyword:"))
		default:
			domainGroup.addExact(dom)
		}
	}

	expandGeositeTag := func(tag string) {
		flushSingle()
		if streamResolver != nil {
			handled := streamResolver(tag, func(kind GeositeEntryKind, value []byte) {
				switch kind {
				case GeositeEntryExact:
					domainGroup.addExactBytes(value)
				case GeositeEntrySuffix:
					domainGroup.addSuffixBytes(value)
				case GeositeEntryKeyword:
					domainGroup.addKeywordBytes(value)
				case GeositeEntryRegex:
					if re, err := regexp.Compile(string(value)); err == nil {
						domainGroup.addRegex(re)
					}
				}
			})
			if handled {
				return
			}
		}
		if resolver == nil {
			return
		}
		doms, suffs := resolver(tag)
		if len(doms) > 0 {
			domainGroup.exact.reserve(domainGroup.exact.len()+len(doms), 16)
		}
		if len(suffs) > 0 {
			domainGroup.suffix.reserve(domainGroup.suffix.len()+len(suffs), 16)
		}
		for _, dom := range doms {
			addGeositeEntry(dom)
		}
		for _, suf := range suffs {
			domainGroup.addSuffix(suf)
		}
	}

	addExternalExpr := func(expr string) {
		if externalMatcher != nil {
			if fn, handled := externalMatcher(expr); handled {
				if fn != nil {
					flushSingle()
					domainGroup.addExternal(fn)
				}
				return
			}
		}
		if strings.HasPrefix(expr, "geosite:") {
			expandGeositeTag(strings.TrimPrefix(expr, "geosite:"))
		}
	}

	// ── Domain group (OR): exact + suffix + keyword + regex + geosite/ext ──
	for _, d := range rule.Domain {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		hasDomainConstraint = true
		switch {
		case isExternalDomainExpr(d):
			addExternalExpr(d)
		case strings.HasPrefix(d, "domain:"):
			addSuffix(strings.TrimPrefix(d, "domain:"))
		case strings.HasPrefix(d, "full:"):
			addExact(strings.TrimPrefix(d, "full:"))
		case strings.HasPrefix(d, "keyword:"):
			addKeyword(strings.TrimPrefix(d, "keyword:"))
		case strings.HasPrefix(d, "regexp:"):
			if err := addRegex(strings.TrimPrefix(d, "regexp:")); err != nil {
				return nil, err
			}
		default:
			addExact(d)
		}
	}

	for _, d := range rule.DomainSuffix {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		hasDomainConstraint = true
		if isExternalDomainExpr(d) {
			addExternalExpr(d)
			continue
		}
		addSuffix(strings.TrimPrefix(d, "domain:"))
	}

	for _, d := range rule.DomainKeyword {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		hasDomainConstraint = true
		addKeyword(strings.TrimPrefix(d, "keyword:"))
	}

	for _, d := range rule.DomainRegex {
		if d == "" {
			continue
		}
		hasDomainConstraint = true
		if err := addRegex(strings.TrimPrefix(d, "regexp:")); err != nil {
			return nil, err
		}
	}

	if singleDomain != nil && domainGroup.count > 0 {
		flushSingle()
	}

	// ── IP group (OR) ──
	for _, ipStr := range rule.IP {
		cidr, err := parseCIDR(ipStr)
		if err != nil {
			return nil, fmt.Errorf("invalid IP CIDR %q: %w", ipStr, err)
		}
		ipMatchers = append(ipMatchers, &IPRule{CIDR: cidr})
	}

	// ── QueryType group (OR) ──
	for _, qt := range rule.QueryType {
		qtypeMatchers = append(qtypeMatchers, &QueryTypeRule{QType: qt})
	}

	// ── ClientIP group (OR) ──
	for _, cipStr := range rule.ClientIP {
		cidr, err := parseCIDR(cipStr)
		if err != nil {
			return nil, fmt.Errorf("invalid client IP CIDR %q: %w", cipStr, err)
		}
		clientIPMatchers = append(clientIPMatchers, &ClientIPRule{CIDR: cidr})
	}

	// ── Build final list: each group is OR internally, AND across groups ──
	var matchers []RuleMatcher

	if singleDomain != nil {
		matchers = append(matchers, singleDomain)
	} else if domainGroup.count > 0 {
		domainGroup.seal()
		groupCopy := domainGroup
		matchers = append(matchers, &groupCopy)
	} else if hasDomainConstraint {
		// All specified domain patterns failed to resolve (e.g. missing geosite
		// tag): fail closed rather than turning a scoped rule into a catch-all.
		matchers = append(matchers, neverMatchRule{})
	}
	if len(ipMatchers) > 0 {
		if len(ipMatchers) == 1 {
			matchers = append(matchers, ipMatchers[0])
		} else {
			matchers = append(matchers, &OrMatcher{Matchers: ipMatchers})
		}
	}
	if len(qtypeMatchers) > 0 {
		if len(qtypeMatchers) == 1 {
			matchers = append(matchers, qtypeMatchers[0])
		} else {
			matchers = append(matchers, &OrMatcher{Matchers: qtypeMatchers})
		}
	}
	if len(clientIPMatchers) > 0 {
		if len(clientIPMatchers) == 1 {
			matchers = append(matchers, clientIPMatchers[0])
		} else {
			matchers = append(matchers, &OrMatcher{Matchers: clientIPMatchers})
		}
	}

	return matchers, nil
}

// MatchAll checks if all matcher groups match the query (AND across groups).
// Within each group (e.g. OrMatcher), the semantics is OR (any one matches).
// Empty matchers list means no constraints — matches everything.
func MatchAll(matchers []RuleMatcher, query *DnsQuery) bool {
	if len(matchers) == 0 {
		// Empty matchers means no constraints — matches everything.
		return true
	}
	for _, m := range matchers {
		if !m.Match(query) {
			return false
		}
	}
	return true
}
