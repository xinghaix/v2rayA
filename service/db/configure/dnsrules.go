package configure

import (
	"fmt"
	"strings"

	jsoniter "github.com/json-iterator/go"
	"github.com/v2rayA/v2rayA/db"
)

// MaxDnsUpstreamsPerRule caps per-rule upstream count to keep latency budgets
// and connection pools bounded.
const MaxDnsUpstreamsPerRule = 5

// DnsRule 代表一条 DNS 服务器规则。
// Server 是主 DNS 服务器地址，例如 "1.0.0.1"、"https://dns.google/dns-query"、"localhost"。
// Upstreams 是按优先级排序的多个 DNS 服务器列表（首项为主服务器，后续为备用或并发服务器）。
// Domains 是换行分隔的域名模式列表；空字符串表示该服务器作为"兜底"DNS。
// Outbound 是路由出口标签，例如 "direct" 或 "proxy"。
//
// 新字段（向后兼容扩展）：
//   - Upstream: 主上游 DNS 地址（与 Server 语义一致，新配置使用）
//   - Upstreams: 有序多上游 DNS 列表（主备顺序或并发列表）
//   - Domain: 域名匹配模式（与 Domains 语义一致，新配置使用）
//   - IP: IP 匹配（CIDR 格式）
//   - QueryType: DNS 查询类型 A/AAAA/CNAME/TXT/MX/SRV/NS/PTR/SOA/*
//   - ClientIP: 客户端 IP 匹配
//   - Action: route/reject/bypass
//   - Policy: single/parallel/fallback
//   - RuleID: 规则唯一标识
type DnsRule struct {
	// 原始字段（向后兼容）
	Server   string `json:"server"`
	Domains  string `json:"domains"`
	Outbound string `json:"outbound"`

	// 新扩展字段
	ID        int      `json:"id" gorm:"primaryKey"`
	Domain    string   `json:"domain"`
	IP        string   `json:"ip"`
	QueryType string   `json:"queryType"`
	ClientIP  string   `json:"clientIP"`
	Upstream  string   `json:"upstream"`
	Upstreams []string `json:"upstreams,omitempty"`
	Action    string   `json:"action"`
	Policy    string   `json:"policy"`
	RuleID    string   `json:"ruleId"`
}

// OrderedUpstreams returns the trimmed, deduplicated upstream addresses in
// priority order (primary first). It prefers Upstreams when non-empty and
// falls back to newline-separated Upstream or Server values.
func (r DnsRule) OrderedUpstreams() []string {
	var raw []string
	if len(r.Upstreams) > 0 {
		raw = r.Upstreams
	} else {
		single := r.Upstream
		if strings.TrimSpace(single) == "" {
			single = r.Server
		}
		if strings.TrimSpace(single) != "" {
			raw = strings.Split(single, "\n")
		}
	}
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, dup := seen[entry]; dup {
			continue
		}
		seen[entry] = struct{}{}
		out = append(out, entry)
	}
	return out
}

// ValidateDnsPolicy checks whether policy is a recognized DNS query policy.
func ValidateDnsPolicy(policy string) error {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "", "single", "fallback", "parallel":
		return nil
	default:
		return fmt.Errorf("unknown DNS policy %q; use single, fallback, or parallel", policy)
	}
}

// NormalizeDnsPolicy resolves the effective query policy for upstreamCount servers.
func NormalizeDnsPolicy(policy string, upstreamCount int) string {
	if upstreamCount <= 1 {
		return "single"
	}
	if strings.EqualFold(strings.TrimSpace(policy), "parallel") {
		return "parallel"
	}
	return "fallback"
}

// DefaultDnsRules 是内置的默认 DNS 规则。
var DefaultDnsRules = []DnsRule{
	{Server: "localhost", Domains: "geosite:private", Outbound: "direct"},
	{Server: "223.5.5.5", Domains: "geosite:cn", Outbound: "direct"},
	{Server: "1.0.0.1", Domains: "", Outbound: "proxy"},
}

// GetDnsRulesNotNil 返回用户配置的 DNS 规则，若未配置则返回 DefaultDnsRules。
func GetDnsRulesNotNil() []DnsRule {
	b, err := db.GetRaw("system", "dnsRules")
	if err == nil && len(b) > 0 {
		var rules []DnsRule
		if e := jsoniter.Unmarshal(b, &rules); e == nil && len(rules) > 0 {
			return rules
		}
	}
	return DefaultDnsRules
}

// SetDnsRules 将 DNS 规则持久化到数据库。
func SetDnsRules(rules []DnsRule) error {
	return db.Set("system", "dnsRules", rules)
}
