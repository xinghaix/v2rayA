package v2ray

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
)

// ReqRuleMeta describes a single generated routing rule for request chain enrichment.
type ReqRuleMeta struct {
	RuleTag           string
	RuleDesc          string
	TargetGroup       string
	Strategy          string
	UsesActiveDefault bool
}

// ReqOutboundMeta describes an outbound tag generated in Template.Outbounds.
type ReqOutboundMeta struct {
	Tag        string
	NodeName   string
	Protocol   string
	GroupName  string
	StaticDeps []string
	Isolated   bool
}

// ReqBalancerMeta describes a balancer group generated in Template.Routing.Balancers.
type ReqBalancerMeta struct {
	Tag         string
	Strategy    string
	FallbackTag string
}

// ReqMeta is an immutable snapshot of routing, balancer, outbound, and DNS rule
// metadata captured at the end of NewTemplate for enriching core request traces.
type ReqMeta struct {
	ActiveOutbound    string
	EffectiveOutbound string
	ActiveFallback    string
	Rules             map[string]ReqRuleMeta
	Outbounds         map[string]ReqOutboundMeta
	Balancers         map[string]ReqBalancerMeta
	DNSRules          map[string]string
}

func (t *Template) buildReqMeta() {
	preferred := configure.GetActiveOutbound()
	effective := t.EffectiveOutbound
	fallbackNote := ""
	if preferred != "" && effective != "" && preferred != effective {
		fallbackNote = fmt.Sprintf("active group %s is empty -> fallback to %s", preferred, effective)
	}

	meta := &ReqMeta{
		ActiveOutbound:    preferred,
		EffectiveOutbound: effective,
		ActiveFallback:    fallbackNote,
		Rules:             make(map[string]ReqRuleMeta, len(t.Routing.Rules)),
		Outbounds:         make(map[string]ReqOutboundMeta, len(t.Outbounds)),
		Balancers:         make(map[string]ReqBalancerMeta, len(t.Routing.Balancers)),
		DNSRules:          parseDNSRuleDescriptions(t.DnsModuleConfig),
	}

	for _, b := range t.Routing.Balancers {
		if b.Tag == "" {
			continue
		}
		strategy := b.Strategy.Type
		if configured := t.GroupStrategies[b.Tag]; configured != "" {
			strategy = configured
		}
		meta.Balancers[b.Tag] = ReqBalancerMeta{
			Tag:         b.Tag,
			Strategy:    strategy,
			FallbackTag: b.FallbackTag,
		}
	}

	for _, o := range t.Outbounds {
		if o.Tag == "" {
			continue
		}
		om := ReqOutboundMeta{
			Tag:      o.Tag,
			Protocol: o.Protocol,
			Isolated: o.Protocol == "blackhole" && o.Tag != "block",
		}
		if sInfo := t.serverInfoMap[o.Tag]; sInfo != nil {
			if sInfo.Info != nil {
				om.NodeName = sInfo.Info.GetName()
			}
			om.GroupName = sInfo.OutboundName
		}
		if om.NodeName == "" {
			om.NodeName = unwrapGroupWrapperTag(o.Tag)
		}
		if om.GroupName == "" && len(o.Balancers) > 0 {
			om.GroupName = o.Balancers[0]
		}
		if o.ProxySettings != nil && o.ProxySettings.Tag != "" {
			om.StaticDeps = append(om.StaticDeps, o.ProxySettings.Tag)
		}
		meta.Outbounds[o.Tag] = om
	}

	seen := make(map[string]int, len(t.Routing.Rules))
	for i := range t.Routing.Rules {
		r := &t.Routing.Rules[i]
		if r.OutboundTag == "api-out" {
			continue
		}
		baseTag := strings.TrimSpace(r.RuleTag)
		if baseTag == "" {
			baseTag = fmt.Sprintf("rule:%d", i+1)
		}
		seen[baseTag]++
		tag := baseTag
		if seen[baseTag] > 1 {
			tag = fmt.Sprintf("%s#%d", baseTag, seen[baseTag])
		}
		r.RuleTag = tag

		targetGroup := r.BalancerTag
		if targetGroup == "" {
			targetGroup = r.OutboundTag
		}
		strategy := ""
		if b, ok := meta.Balancers[targetGroup]; ok {
			strategy = b.Strategy
		} else if targetGroup != "" && targetGroup != "direct" && targetGroup != "block" {
			strategy = "single"
		}

		usesActiveDefault := isDefaultProxyRuleTag(baseTag) && targetGroup != "" && targetGroup == effective
		meta.Rules[tag] = ReqRuleMeta{
			RuleTag:           tag,
			RuleDesc:          describeRoutingRule(baseTag, r),
			TargetGroup:       targetGroup,
			Strategy:          strategy,
			UsesActiveDefault: usesActiveDefault,
		}
	}

	t.ReqMeta = meta
}

func unwrapGroupWrapperTag(tag string) string {
	if strings.HasPrefix(tag, "『") && strings.HasSuffix(tag, "』") {
		inner := strings.TrimSuffix(strings.TrimPrefix(tag, "『"), "』")
		if inner != "" {
			return inner
		}
	}
	return tag
}

func isDefaultProxyRuleTag(baseTag string) bool {
	switch {
	case strings.HasPrefix(baseTag, "whitelist:"),
		strings.HasPrefix(baseTag, "gfwlist:"),
		baseTag == "transparent:global",
		baseTag == "default:catch-all",
		baseTag == "routingA:default":
		return true
	default:
		return false
	}
}

func describeRoutingRule(baseTag string, r *coreObj.RoutingRule) string {
	switch baseTag {
	case "builtin:apple-push":
		return "domain:push.apple.com"
	case "whitelist:geolocation-!cn":
		return "geosite:geolocation-!cn"
	case "whitelist:google":
		return "geosite:google"
	case "whitelist:cn-domain":
		return "geosite:cn"
	case "whitelist:hk-mo-ip":
		return "geoip:hk,mo"
	case "whitelist:private-cn-ip":
		return "geoip:private,cn"
	case "gfwlist:gfw":
		return "gfwlist:gfw"
	case "gfwlist:greatfire":
		return "gfwlist:greatfire"
	case "gfwlist:geolocation-!cn":
		return "geosite:geolocation-!cn"
	case "gfwlist:telegram-ip":
		return "gfwlist:telegram-ip"
	case "gfwlist:default-direct":
		return "gfwlist:default -> direct"
	case "transparent:global":
		return "transparent:global"
	case "tun:dns-direct":
		return "tun:dns-direct (port:53)"
	case "default:catch-all":
		return "default (0-65535)"
	case "routingA:default":
		return "routingA:default"
	}
	if strings.HasPrefix(baseTag, "server-whitelist") {
		if len(r.Domain) > 0 {
			return "server-whitelist: " + r.Domain[0]
		}
		if len(r.IP) > 0 {
			return "server-whitelist: " + r.IP[0]
		}
		return "server-whitelist"
	}
	if strings.HasPrefix(baseTag, "custom:") {
		parts := strings.Split(baseTag, ":")
		if len(parts) >= 3 && parts[2] == "direct" {
			return "custom inbound: " + parts[1]
		}
		if len(parts) >= 3 && parts[2] == "default" {
			return "custom inbound default: " + parts[1]
		}
	}
	var conds []string
	if len(r.Domain) > 0 {
		conds = append(conds, summarizeRuleList("domain", r.Domain))
	}
	if len(r.IP) > 0 {
		conds = append(conds, summarizeRuleList("ip", r.IP))
	}
	if r.Port != "" {
		conds = append(conds, "port:"+r.Port)
	}
	if r.Network != "" {
		conds = append(conds, "net:"+r.Network)
	}
	if len(r.Protocol) > 0 {
		conds = append(conds, "proto:"+strings.Join(r.Protocol, ","))
	}
	if len(r.Source) > 0 {
		conds = append(conds, summarizeRuleList("src", r.Source))
	}
	if len(conds) > 0 {
		if strings.HasPrefix(baseTag, "routingA:") {
			return "routingA: " + strings.Join(conds, " && ")
		}
		return strings.Join(conds, " && ")
	}
	return baseTag
}

func summarizeRuleList(prefix string, items []string) string {
	if len(items) == 0 {
		return ""
	}
	if len(items) == 1 {
		return prefix + "(" + items[0] + ")"
	}
	if len(items) == 2 {
		return prefix + "(" + items[0] + ", " + items[1] + ")"
	}
	return fmt.Sprintf("%s(%s, +%d)", prefix, items[0], len(items)-1)
}

func parseDNSRuleDescriptions(raw json.RawMessage) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	var cfg struct {
		Rules []struct {
			ID           string   `json:"id"`
			Domain       []string `json:"domain"`
			DomainSuffix []string `json:"domain_suffix"`
			DomainRegex  []string `json:"domain_regex"`
			Action       string   `json:"action"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.Rules) == 0 {
		return nil
	}
	out := make(map[string]string, len(cfg.Rules))
	for _, r := range cfg.Rules {
		if r.ID == "" {
			continue
		}
		var parts []string
		if len(r.Domain) > 0 {
			parts = append(parts, summarizeRuleList("domain", r.Domain))
		}
		if len(r.DomainSuffix) > 0 {
			parts = append(parts, summarizeRuleList("suffix", r.DomainSuffix))
		}
		if len(r.DomainRegex) > 0 {
			parts = append(parts, summarizeRuleList("regex", r.DomainRegex))
		}
		if len(parts) > 0 {
			out[r.ID] = "dns: " + strings.Join(parts, ", ")
		} else {
			out[r.ID] = "dns: " + r.ID
		}
	}
	return out
}
