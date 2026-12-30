package v2ray

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mohae/deepcopy"
	"github.com/v2rayA/RoutingA"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
	"github.com/v2rayA/v2rayA/kernel/iptables"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

func (t *Template) outNames() map[string]bool {
	tags := make(map[string]bool)
	for _, o := range t.Outbounds {
		if len(o.Balancers) > 0 {
			for _, groupName := range o.Balancers {
				tags[groupName] = true
			}
		} else {
			tags[o.Tag] = false
		}
	}
	return tags
}

func (t *Template) FirstProxyOutboundName(filter func(outboundName string, isGroup bool) bool) (outboundName string, isGroup bool) {
	if filter == nil {
		filter = func(outboundName string, isGroup bool) bool {
			return true
		}
	}
	// deduplicate
	m := make(map[string]struct{})

	for _, o := range t.Outbounds {
		if o.Protocol == "blackhole" || o.Protocol == "dns" {
			continue
		}
		switch o.Tag {
		case "direct", "block", "dns-out":
			continue
		}
		if len(o.Balancers) > 0 {
			for _, v := range o.Balancers {
				if _, ok := m[v]; !ok {
					if filter(v, true) {
						return v, true
					}
					m[v] = struct{}{}
				}
			}
		} else {
			if filter(o.Tag, false) {
				return o.Tag, false
			}
		}
	}
	return
}

func (t *Template) proxyOutboundSet() (map[string]struct{}, []string) {
	available := make(map[string]struct{})
	var order []string
	for _, o := range t.Outbounds {
		if o.Protocol == "blackhole" || o.Protocol == "dns" {
			continue
		}
		switch o.Tag {
		case "direct", "block", "dns-out", "api-out":
			continue
		}
		if len(o.Balancers) > 0 {
			for _, v := range o.Balancers {
				if _, ok := available[v]; !ok {
					available[v] = struct{}{}
					order = append(order, v)
				}
			}
		} else if o.Tag != "" {
			if _, ok := available[o.Tag]; !ok {
				available[o.Tag] = struct{}{}
				order = append(order, o.Tag)
			}
		}
	}
	return available, order
}

func (t *Template) resolveEffectiveOutbound() string {
	preferred := configure.GetActiveOutbound()
	available, order := t.proxyOutboundSet()
	effective := configure.ResolveEffectiveOutboundForAvailable(preferred, available, order)
	if effective != "" && preferred != "" && preferred != effective {
		log.Warn("[v2ray] active outbound group %q has no connected servers; falling back to %q", preferred, effective)
	}
	t.EffectiveOutbound = effective
	return effective
}

func (t *Template) defaultProxyOutboundName() string {
	if t.EffectiveOutbound != "" {
		return t.EffectiveOutbound
	}
	name, _ := t.FirstProxyOutboundName(nil)
	return name
}

// dnsRuleToLines converts a configure.DnsRule to the "server -> outbound" line format
// and the domain list used for the DNS server object.
// Returns (serverLine, []domains). serverLine is empty if server is empty.
func (t *Template) AppendRoutingRuleByMode(mode configure.RulePortMode, inbounds []string) (err error) {
	firstOutboundTag := t.defaultProxyOutboundName()
	// apple pushing. #495 #479
	t.Routing.Rules = append(t.Routing.Rules, coreObj.RoutingRule{
		Type:        "field",
		RuleTag:     "builtin:apple-push",
		OutboundTag: "direct",
		InboundTag:  deepcopy.Copy(inbounds).([]string),
		Domain:      []string{"domain:push-apple.com.akadns.net", "domain:push.apple.com"},
	})
	useSeparateLoyalsoldier := asset.DoesV2rayAssetExist("LoyalsoldierSite.dat") && !asset.SameRuntimeAsset("LoyalsoldierSite.dat", "geosite.dat")
	switch mode {
	case configure.WhitelistMode:
		// foreign domains with intranet IP should be proxied first rather than directly connected
		if useSeparateLoyalsoldier {
			t.Routing.Rules = append(t.Routing.Rules,
				coreObj.RoutingRule{
					Type:        "field",
					RuleTag:     "whitelist:geolocation-!cn",
					OutboundTag: firstOutboundTag,
					InboundTag:  deepcopy.Copy(inbounds).([]string),
					Domain:      []string{"ext:LoyalsoldierSite.dat:geolocation-!cn"},
				})
		} else {
			t.Routing.Rules = append(t.Routing.Rules,
				coreObj.RoutingRule{
					Type:        "field",
					RuleTag:     "whitelist:geolocation-!cn",
					OutboundTag: firstOutboundTag,
					InboundTag:  deepcopy.Copy(inbounds).([]string),
					Domain:      []string{"geosite:geolocation-!cn"},
				})
		}
		t.Routing.Rules = append(t.Routing.Rules,
			coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "whitelist:google",
				OutboundTag: firstOutboundTag,
				InboundTag:  deepcopy.Copy(inbounds).([]string),
				// https://github.com/v2rayA/v2rayA/issues/285
				Domain: []string{"geosite:google"},
			},
			coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "whitelist:cn-domain",
				OutboundTag: "direct",
				InboundTag:  deepcopy.Copy(inbounds).([]string),
				Domain:      []string{"geosite:cn"},
			},
			coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "whitelist:hk-mo-ip",
				OutboundTag: firstOutboundTag,
				InboundTag:  deepcopy.Copy(inbounds).([]string),
				IP:          []string{"geoip:hk", "geoip:mo"},
			},
			coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "whitelist:private-cn-ip",
				OutboundTag: "direct",
				InboundTag:  deepcopy.Copy(inbounds).([]string),
				IP:          []string{"geoip:private", "geoip:cn"},
			},
		)
	case configure.GfwlistMode:
		if useSeparateLoyalsoldier {
			t.Routing.Rules = append(t.Routing.Rules,
				coreObj.RoutingRule{
					Type:        "field",
					RuleTag:     "gfwlist:gfw",
					OutboundTag: firstOutboundTag,
					InboundTag:  deepcopy.Copy(inbounds).([]string),
					Domain:      []string{"ext:LoyalsoldierSite.dat:gfw"},
				},
				coreObj.RoutingRule{
					Type:        "field",
					RuleTag:     "gfwlist:greatfire",
					OutboundTag: firstOutboundTag,
					InboundTag:  deepcopy.Copy(inbounds).([]string),
					Domain:      []string{"ext:LoyalsoldierSite.dat:greatfire"},
				})
		} else if asset.DoesV2rayAssetExist("LoyalsoldierSite.dat") {
			t.Routing.Rules = append(t.Routing.Rules,
				coreObj.RoutingRule{
					Type:        "field",
					RuleTag:     "gfwlist:gfw",
					OutboundTag: firstOutboundTag,
					InboundTag:  deepcopy.Copy(inbounds).([]string),
					Domain:      []string{"geosite:gfw"},
				},
				coreObj.RoutingRule{
					Type:        "field",
					RuleTag:     "gfwlist:greatfire",
					OutboundTag: firstOutboundTag,
					InboundTag:  deepcopy.Copy(inbounds).([]string),
					Domain:      []string{"geosite:greatfire"},
				})
		} else {
			t.Routing.Rules = append(t.Routing.Rules,
				coreObj.RoutingRule{
					Type:        "field",
					RuleTag:     "gfwlist:geolocation-!cn",
					OutboundTag: firstOutboundTag,
					InboundTag:  deepcopy.Copy(inbounds).([]string),
					Domain:      []string{"geosite:geolocation-!cn"},
				})
		}

		t.Routing.Rules = append(t.Routing.Rules,
			coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "gfwlist:telegram-ip",
				OutboundTag: firstOutboundTag,
				InboundTag:  deepcopy.Copy(inbounds).([]string),
				// From: https://github.com/Loyalsoldier/geoip/blob/release/text/telegram.txt
				IP: []string{"91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/21", "91.108.16.0/21", "91.108.56.0/22",
					"95.161.64.0/20", "149.154.160.0/20", "185.76.151.0/24", "2001:67c:4e8::/48", "2001:b28:f23c::/47",
					"2001:b28:f23f::/48", "2a0a:f280:203::/48"},
			},
			coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "gfwlist:default-direct",
				OutboundTag: "direct",
				InboundTag:  deepcopy.Copy(inbounds).([]string),
			},
		)
	case configure.RoutingAMode:
		if err := parseRoutingA(t, deepcopy.Copy(inbounds).([]string)); err != nil {
			return err
		}
	}
	return nil
}

func (t *Template) activeRulePortInbounds() []string {
	var inbounds []string
	for _, want := range []string{"rule-http", "rule-socks", "vmess"} {
		for _, ib := range t.Inbounds {
			if ib.Tag == want {
				inbounds = append(inbounds, want)
				break
			}
		}
	}
	return inbounds
}

func transparentMatchesRulePortMode(setting *configure.Setting) bool {
	if !IsTransparentOn(setting) {
		return false
	}
	switch setting.Transparent {
	case configure.TransparentFollowRule:
		return true
	case configure.TransparentWhitelist:
		return setting.RulePortMode == configure.WhitelistMode
	case configure.TransparentGfwlist:
		return setting.RulePortMode == configure.GfwlistMode
	default:
		return false
	}
}

func (t *Template) setRulePortRouting() error {
	inbounds := t.activeRulePortInbounds()
	if transparentMatchesRulePortMode(t.Setting) {
		inbounds = append(inbounds, "transparent")
		t.transparentModeMerged = true
	}
	if len(inbounds) == 0 {
		// RoutingA scripts may still declare custom outbounds or explicit
		// inboundTag rules even when rule ports are disabled.
		if t.Setting.RulePortMode != configure.RoutingAMode {
			return nil
		}
		inbounds = []string{"rule-http", "rule-socks"}
	}
	return t.AppendRoutingRuleByMode(t.Setting.RulePortMode, inbounds)
}
var routingAHardcodeRegexp = regexp.MustCompile(`\$\$.+?\$\$`)

func parseRoutingA(t *Template, routingInboundTags []string) error {
	lines := strings.Split(configure.GetRoutingA(), "\n")
	for i := range lines {
		if !strings.Contains(lines[i], "$$") {
			continue
		}
		hardcodes := routingAHardcodeRegexp.FindAllString(lines[i], -1)
		for _, hardcode := range hardcodes {
			env := strings.TrimSuffix(strings.TrimPrefix(hardcode, "$$"), "$$")
			val, ok := os.LookupEnv(env)
			if !ok {
				log.Error("RoutingA: Environment variable \"%v\" is not found", env)
			} else {
				log.Info("RoutingA: Environment variable %v=%v", env, strconv.Quote(val))
			}
			lines[i] = strings.Replace(lines[i], hardcode, val, 1)
		}
	}
	rules, err := RoutingA.Parse(strings.Join(lines, "\n"))
	if err != nil {
		log.Warn("parseRoutingA: %v", err)
		return err
	}
	effectiveDefault := t.defaultProxyOutboundName()
	defaultOutbound := effectiveDefault
	reservedOrGroup := make(map[string]struct{})
	for name := range t.outNames() {
		reservedOrGroup[name] = struct{}{}
	}
	for _, name := range configure.GetOutbounds() {
		reservedOrGroup[name] = struct{}{}
	}
	for _, reserved := range []string{"proxy", "direct", "block", "dns-out", "api-out"} {
		reservedOrGroup[reserved] = struct{}{}
	}
	for _, rule := range rules {
		switch rule := rule.(type) {
		case RoutingA.Define:
			switch rule.Name {
			case "inbound", "outbound":
				switch o := rule.Value.(type) {
				case RoutingA.Bound:
					if rule.Name == "outbound" {
						if _, conflict := reservedOrGroup[o.Name]; conflict {
							return fmt.Errorf("RoutingA outbound %q conflicts with an existing proxy group or reserved outbound name", o.Name)
						}
					}
					proto := o.Value
					switch proto.Name {
					case "http", "socks":
						if len(proto.NamedParams["address"]) < 1 ||
							len(proto.NamedParams["port"]) < 1 {
							continue
						}
						port, err := strconv.Atoi(proto.NamedParams["port"][0])
						if err != nil {
							continue
						}
						server := coreObj.Server{
							Port:    port,
							Address: proto.NamedParams["address"][0],
						}
						if unames := proto.NamedParams["user"]; len(unames) > 0 {
							passwords := proto.NamedParams["pass"]
							levels := proto.NamedParams["level"]
							for i, uname := range unames {
								u := coreObj.OutboundUser{
									User: uname,
								}
								if i < len(passwords) {
									u.Pass = passwords[i]
								}
								if i < len(levels) {
									level, err := strconv.Atoi(levels[i])
									if err == nil {
										u.Level = level
									}
								}
								server.Users = append(server.Users, u)
							}
						}
						switch rule.Name {
						case "outbound":
							t.Outbounds = append(t.Outbounds, coreObj.OutboundObject{
								Tag:      o.Name,
								Protocol: o.Value.Name,
								Settings: coreObj.Settings{
									Servers: []coreObj.Server{
										server,
									},
								},
							})
						case "inbound":
							// DEPRECATED: inbound definition in RoutingA is no longer supported.
							// Log a warning and skip creating the inbound.
							log.Warn("parseRoutingA: inbound definition '%s' is deprecated and will be ignored. "+
								"Use custom inbound settings with RoutingA rules instead.", o.Name)
						}
					case "freedom":
						settings := coreObj.Settings{}
						var streamSettings *coreObj.StreamSettings
						if len(proto.NamedParams["domainStrategy"]) > 0 {
							streamSettings = &coreObj.StreamSettings{
								Sockopt: &coreObj.Sockopt{
									DomainStrategy: proto.NamedParams["domainStrategy"][0],
								},
							}
						}
						if len(proto.NamedParams["redirect"]) > 0 {
							settings.Redirect = proto.NamedParams["redirect"][0]
						}
						if len(proto.NamedParams["userLevel"]) > 0 {
							level, err := strconv.Atoi(proto.NamedParams["userLevel"][0])
							if err == nil {
								settings.UserLevel = &level
							}
						}
						t.Outbounds = append(t.Outbounds, coreObj.OutboundObject{
							Tag:            o.Name,
							Protocol:       o.Value.Name,
							Settings:       settings,
							StreamSettings: streamSettings,
						})
					}
				}
			}
		}
	}
	outboundTags := t.outNames()
	resolveTarget := func(target string) string {
		if target == configure.DefaultOutboundName && effectiveDefault != "" {
			return effectiveDefault
		}
		return target
	}
	routingAIdx := 0
	for _, rule := range rules {
		switch rule := rule.(type) {
		case RoutingA.Define:
			switch rule.Name {
			case "default":
				switch v := rule.Value.(type) {
				case string:
					defaultOutbound = resolveTarget(v)
					if _, ok := outboundTags[defaultOutbound]; !ok {
						return fmt.Errorf(`your RoutingA rules depend on the outbound "%v", thus you should select at least one server in this outbound`, v)
					}
				}
			}
		case RoutingA.Routing:
			routingAIdx++
			rr := deepcopy.Copy(coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "routingA:" + strconv.Itoa(routingAIdx),
				OutboundTag: resolveTarget(rule.Out),
				InboundTag:  routingInboundTags,
			}).(coreObj.RoutingRule)
			for _, f := range rule.And {
				switch f.Name {
				case "domain", "domains":
					for k, vv := range f.NamedParams {
						for _, v := range vv {
							if k == "contains" {
								rr.Domain = append(rr.Domain, v)
								continue
							}
							if k == "ext" {
								datFilenameAndTag := strings.SplitN(v, ":", 2)
								if len(datFilenameAndTag) < 2 {
									return fmt.Errorf("RoutingA ext value %q is missing its tag; expected ext:\"file.dat:tag\"", v)
								}
								if !asset.DoesV2rayAssetExist(datFilenameAndTag[0]) {
									return fmt.Errorf("RoutingA ext file %q is not in the asset directory", datFilenameAndTag[0])
								}
							}
							rr.Domain = append(rr.Domain, fmt.Sprintf("%v:%v", k, v))
						}
					}
					// unnamed param is not recommended
					rr.Domain = append(rr.Domain, f.Params...)
				case "ip":
					for k, vv := range f.NamedParams {
						for _, v := range vv {
							if k == "ext" {
								datFilenameAndTag := strings.SplitN(v, ":", 2)
								if len(datFilenameAndTag) < 2 {
									return fmt.Errorf("RoutingA ext value %q is missing its tag; expected ext:\"file.dat:tag\"", v)
								}
								if !asset.DoesV2rayAssetExist(datFilenameAndTag[0]) {
									return fmt.Errorf("RoutingA ext file %q is not in the asset directory", datFilenameAndTag[0])
								}
							}
							rr.IP = append(rr.IP, fmt.Sprintf("%v:%v", k, v))
						}
					}
					rr.IP = append(rr.IP, f.Params...)
				case "network":
					rr.Network = strings.Join(f.Params, ",")
				case "port":
					rr.Port = strings.Join(f.Params, ",")
				case "sourcePort":
					rr.SourcePort = strings.Join(f.Params, ",")
				case "protocol":
					rr.Protocol = f.Params
				case "source":
					rr.Source = f.Params
				case "user":
					rr.User = f.Params
				case "inboundTag":
					rr.InboundTag = f.Params
				}
			}
			if rr.OutboundTag != "" {
				if _, ok := outboundTags[rr.OutboundTag]; !ok {
					return fmt.Errorf(`your RoutingA rules depend on the outbound "%v", thus you should select at least one server in this outbound`, rr.OutboundTag)
				}
			}
			t.Routing.Rules = append(t.Routing.Rules, rr)
		}
	}
	t.Routing.Rules = append(t.Routing.Rules, coreObj.RoutingRule{
		Type:        "field",
		RuleTag:     "routingA:default",
		OutboundTag: defaultOutbound,
		InboundTag:  slices.Clone(routingInboundTags),
	})
	return nil
}

// parseRoutingARules parses RoutingA rule text and returns routing rules
// filtered by the given inboundTag. This is used for custom inbound RoutingA rules.
// It does NOT create any inbounds or outbounds - only routing rules.
func parseRoutingARules(rulesText string, inboundTag string) (rules []coreObj.RoutingRule, err error) {
	lines := strings.Split(rulesText, "\n")
	hardcodeReplacement := regexp.MustCompile(`\$\$.+?\$\$`)
	for i := range lines {
		hardcodes := hardcodeReplacement.FindAllString(lines[i], -1)
		for _, hardcode := range hardcodes {
			env := strings.TrimSuffix(strings.TrimPrefix(hardcode, "$$"), "$$")
			val, ok := os.LookupEnv(env)
			if !ok {
				log.Error("parseRoutingARules: Environment variable \"%v\" is not found", env)
			} else {
				log.Info("parseRoutingARules: Environment variable %v=%v", env, strconv.Quote(val))
			}
			lines[i] = strings.Replace(lines[i], hardcode, val, 1)
		}
	}
	parsedRules, err := RoutingA.Parse(strings.Join(lines, "\n"))
	if err != nil {
		return nil, err
	}
	customRuleIdx := 0
	for _, rule := range parsedRules {
		switch rule := rule.(type) {
		case RoutingA.Routing:
			customRuleIdx++
			rr := deepcopy.Copy(coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "custom:" + inboundTag + ":routingA:" + strconv.Itoa(customRuleIdx),
				OutboundTag: rule.Out,
				InboundTag:  []string{inboundTag},
			}).(coreObj.RoutingRule)
			for _, f := range rule.And {
				switch f.Name {
				case "domain", "domains":
					for k, vv := range f.NamedParams {
						for _, v := range vv {
							if k == "contains" {
								rr.Domain = append(rr.Domain, v)
								continue
							}
							if k == "ext" {
								datFilenameAndTag := strings.SplitN(v, ":", 2)
								if len(datFilenameAndTag) < 2 {
									return nil, fmt.Errorf("RoutingA ext value %q is missing its tag; expected ext:\"file.dat:tag\"", v)
								}
								if !asset.DoesV2rayAssetExist(datFilenameAndTag[0]) {
									return nil, fmt.Errorf("RoutingA ext file %q is not in the asset directory", datFilenameAndTag[0])
								}
							}
							rr.Domain = append(rr.Domain, fmt.Sprintf("%v:%v", k, v))
						}
					}
					rr.Domain = append(rr.Domain, f.Params...)
				case "ip":
					for k, vv := range f.NamedParams {
						for _, v := range vv {
							if k == "ext" {
								datFilenameAndTag := strings.SplitN(v, ":", 2)
								if len(datFilenameAndTag) < 2 {
									return nil, fmt.Errorf("RoutingA ext value %q is missing its tag; expected ext:\"file.dat:tag\"", v)
								}
								if !asset.DoesV2rayAssetExist(datFilenameAndTag[0]) {
									return nil, fmt.Errorf("RoutingA ext file %q is not in the asset directory", datFilenameAndTag[0])
								}
							}
							rr.IP = append(rr.IP, fmt.Sprintf("%v:%v", k, v))
						}
					}
					rr.IP = append(rr.IP, f.Params...)
				case "network":
					rr.Network = strings.Join(f.Params, ",")
				case "port":
					rr.Port = strings.Join(f.Params, ",")
				case "sourcePort":
					rr.SourcePort = strings.Join(f.Params, ",")
				case "protocol":
					rr.Protocol = f.Params
				case "source":
					rr.Source = f.Params
				case "user":
					rr.User = f.Params
				case "inboundTag":
					rr.InboundTag = f.Params
				}
			}
			if rr.OutboundTag != "" {
				rules = append(rules, rr)
			}
		}
	}
	return rules, nil
}

func (t *Template) setTransparentRouting() (err error) {
	// With DNS interception off in tun mode the core no longer relays port
	// 53, so a query that still reaches the device must leave the host
	// directly instead of joining the transparent proxy chain, which would
	// send it to a proxy's port 53. The rule goes first so it wins over the
	// mode's own rules.
	if t.Setting.TransparentType == configure.TransparentTun && !dnsInterceptionEnabled(t.Setting) {
		t.Routing.Rules = append([]coreObj.RoutingRule{{
			Type:        "field",
			RuleTag:     "tun:dns-direct",
			InboundTag:  []string{"transparent"},
			OutboundTag: "direct",
			Port:        "53",
		}}, t.Routing.Rules...)
	}
	if t.transparentModeMerged {
		return nil
	}
	defaultOutbound := t.defaultProxyOutboundName()
	switch t.Setting.Transparent {
	case configure.TransparentProxy:
		// Global transparent: route all transparent inbound to default outbound
		t.Routing.Rules = append(t.Routing.Rules, coreObj.RoutingRule{
			Type:        "field",
			RuleTag:     "transparent:global",
			InboundTag:  []string{"transparent"},
			OutboundTag: defaultOutbound,
		})
	case configure.TransparentWhitelist:
		return t.AppendRoutingRuleByMode(configure.WhitelistMode, []string{"transparent"})
	case configure.TransparentGfwlist:
		return t.AppendRoutingRuleByMode(configure.GfwlistMode, []string{"transparent"})
	case configure.TransparentFollowRule:
		// transparent mode is the same as rule
		for i := range t.Routing.Rules {
			if (slices.Contains(t.Routing.Rules[i].InboundTag, "rule-http") ||
				slices.Contains(t.Routing.Rules[i].InboundTag, "rule-socks")) &&
				!slices.Contains(t.Routing.Rules[i].InboundTag, "transparent") {
				t.Routing.Rules[i].InboundTag = append(t.Routing.Rules[i].InboundTag, "transparent")
			}
		}
	}
	return nil
}
func (t *Template) AppendDokodemoTProxy(tproxy string, port int, tag string) {
	// Follow the "Allow connections from LAN" (PortSharing) toggle, the same way
	// the socks/http inbounds and dns-in already do. Redirected/forwarded traffic
	// (e.g. docker bridge containers, which the PREROUTING transparent rules
	// REDIRECT to the bridge interface address) can only reach the inbound when
	// it listens on 0.0.0.0; since v2.4 the loopback-only default broke those
	// flows entirely.
	listenAddr := "127.0.0.1"
	if t.Setting != nil && t.Setting.PortSharing {
		listenAddr = "0.0.0.0"
	}
	dokodemo := coreObj.Inbound{
		Listen:   listenAddr,
		Port:     port,
		Protocol: "dokodemo-door",
		Sniffing: coreObj.Sniffing{
			Enabled:      true,
			DestOverride: []string{"http", "tls"},
		},
		Settings: &coreObj.InboundSettings{Network: "tcp,udp"},
		Tag:      tag,
	}
	dokodemo.StreamSettings = &coreObj.StreamSettings{Sockopt: &coreObj.Sockopt{Tproxy: &tproxy}}
	dokodemo.Settings.FollowRedirect = true
	t.Inbounds = append(t.Inbounds, dokodemo)
}

func (t *Template) updatePrivateRouting() {
	privateAddrs, _ := iptables.GetLocalCIDR()
	if len(privateAddrs) == 0 {
		return
	}
	for i := range t.Routing.Rules {
		for j := range t.Routing.Rules[i].IP {
			if t.Routing.Rules[i].IP[j] == "geoip:private" {
				t.Routing.Rules[i].IP = append(t.Routing.Rules[i].IP, privateAddrs...)
				break
			}
		}
	}
}

func (t *Template) optimizeGeoipMemoryOccupation() {
	if asset.DoesV2rayAssetExist("geoip-only-cn-private.dat") {
		for i := range t.Routing.Rules {
			for j := range t.Routing.Rules[i].IP {
				switch t.Routing.Rules[i].IP[j] {
				case "geoip:private", "geoip:cn":
					t.Routing.Rules[i].IP[j] = "ext:geoip-only-cn-private.dat:" + strings.TrimPrefix(t.Routing.Rules[i].IP[j], "geoip:")
				}
			}
		}
	}
}

func (t *Template) setWhitelistRouting(whitelist []Addr) {
	var rules []coreObj.RoutingRule
	for _, addr := range whitelist {
		if net.ParseIP(addr.host) != nil {
			rules = append(rules, coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "server-whitelist",
				OutboundTag: "direct",
				IP:          []string{addr.host},
				Port:        addr.port,
			})
		} else {
			rules = append(rules, coreObj.RoutingRule{
				Type:        "field",
				RuleTag:     "server-whitelist",
				OutboundTag: "direct",
				Domain:      []string{addr.host},
				Port:        addr.port,
			})
		}
	}
	if len(rules) > 0 {
		t.Routing.Rules = append(rules, t.Routing.Rules...)
	}
}

func (t *Template) setGroupRouting() {
	outbounds := t.outNames()
	for i := range t.Routing.Rules {
		if t.Routing.Rules[i].OutboundTag != "" && outbounds[t.Routing.Rules[i].OutboundTag] == true {
			t.Routing.Rules[i].BalancerTag, t.Routing.Rules[i].OutboundTag = t.Routing.Rules[i].OutboundTag, ""
		}
	}
}

func (t *Template) setVmessInboundRouting() {
	if configure.GetPortsNotNil().Vmess <= 0 {
		return
	}
	for i := range t.Routing.Rules {
		if (slices.Contains(t.Routing.Rules[i].InboundTag, "rule-http") ||
			slices.Contains(t.Routing.Rules[i].InboundTag, "rule-socks")) &&
			!slices.Contains(t.Routing.Rules[i].InboundTag, "vmess") {
			t.Routing.Rules[i].InboundTag = append(t.Routing.Rules[i].InboundTag, "vmess")
		}
	}
}
