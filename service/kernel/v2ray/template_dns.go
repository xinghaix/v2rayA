package v2ray

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"

	jsoniter "github.com/json-iterator/go"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/common/resolv"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/iptables"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

type Addr struct {
	host string
	port string
	udp  bool
}

// setDNS 生成新 DNS 模块的配置，嵌入 xray JSON 供 v2raya-core 读取。
// v2raya-core 启动时解析此配置并启动独立 DNS 监听器，v2rayA 不参与 DNS 查询处理。
func (t *Template) setDNS(serverInfos []serverInfo) error {
	if !dnsServiceEnabled(t.Setting) {
		t.DnsModuleConfig = nil
		return nil
	}
	return t.generateDnsModuleConfig(serverInfos)
}

// dnsModuleListenAddr is the DNS module's primary listener. The stored
// setting defaults to 0.0.0.0:52353 (NewSetting and MigrateSetting write
// it), so that value is treated as "not chosen": it stays on loopback
// unless the box serves other hosts — port sharing, or IP forwarding for
// a LAN behind it, whose clients' queries the PREROUTING REDIRECT delivers
// to this host's LAN address. Any other value is the user's and is used
// as is.
func dnsModuleListenAddr(setting *configure.Setting) string {
	const stock = "0.0.0.0:52353"
	if setting.DnsListenAddr != "" && setting.DnsListenAddr != stock {
		return setting.DnsListenAddr
	}
	if setting.PortSharing || setting.IpForward {
		return stock
	}
	return "127.0.0.1:52353"
}

// dnsModuleExtraListenAddrs adds the 127.2.0.17:53 listener the resolv.conf
// hijack points at, but only when port 53 is free for it: a resolver bound
// to the wildcard address would make the bind fail and the core exit.
func dnsModuleExtraListenAddrs(setting *configure.Setting) []string {
	addrs := []string{}
	// Every extra address here exists to catch a query that a REDIRECT rule
	// or a hijacked resolver sends to it. Service mode leaves the firewall
	// and the resolvers alone, so the module keeps only its configured
	// address there.
	if !dnsInterceptionEnabled(setting) {
		return addrs
	}
	// The ip6tables REDIRECT sends an application's IPv6 DNS query to ::1,
	// which a loopback IPv4 primary listener does not cover. A wildcard
	// primary listener is dual-stack already and a second bind would fail.
	host, _, _ := net.SplitHostPort(dnsModuleListenAddr(setting))
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() && ip.To4() != nil && iptables.IsIPv6Supported() {
		addrs = append(addrs, net.JoinHostPort("::1", dnsModulePort(setting)))
	}
	// macOS's system resolver is pointed at loopback port 53 in tun mode
	// (see tun_core_darwin.go); the Linux resolv.conf hijack points at
	// 127.2.0.17. Nothing sends to either on Windows.
	switch runtime.GOOS {
	case "darwin":
		if setting.TransparentType == configure.TransparentTun && IsTransparentOn(setting) {
			// The system resolver is pointed at loopback in tun mode. If
			// another resolver already owns the port, leave it to that one
			// rather than start a core that cannot bind.
			if err := probeListen("127.0.0.1:53"); err != nil {
				log.Warn("DNS module will not listen on 127.0.0.1:53, the system resolver keeps using whatever answers there: %v", err)
				return addrs
			}
			return append(addrs, "127.0.0.1:53")
		}
		return addrs
	case "linux":
	default:
		return addrs
	}
	// The tproxy rules hand LAN clients' queries to 127.2.0.17 on the
	// module's port and the OUTPUT REDIRECT lands local queries on
	// 127.0.0.1; a primary listener on a specific address covers neither.
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
		if !ip.IsLoopback() {
			addrs = append(addrs, net.JoinHostPort("127.0.0.1", dnsModulePort(setting)))
		}
		addrs = append(addrs, net.JoinHostPort("127.2.0.17", dnsModulePort(setting)))
	}
	if could, err := CouldLocalDnsListen(); !could {
		log.Warn("DNS module will not listen on 127.2.0.17:53: %v", err)
		return addrs
	}
	return append(addrs, "127.2.0.17:53")
}

// CheckDnsUpstream rejects an upstream the DNS module cannot query. The
// module speaks plain UDP and TCP, DNS over TLS and DNS over HTTPS;
// quic:// (DoQ) used to be accepted here and then failed on every query.
func CheckDnsUpstream(upstream string) error {
	scheme, rest, found := strings.Cut(upstream, "://")
	if !found {
		if strings.TrimSpace(upstream) == "" {
			return fmt.Errorf("DNS upstream is empty")
		}
		return nil
	}
	switch strings.ToLower(scheme) {
	case "udp", "tcp", "tls":
		if rest == "" {
			return fmt.Errorf("DNS upstream %q has no address after the scheme", upstream)
		}
		return nil
	case "https":
		if u, err := url.Parse(upstream); err != nil || u.Hostname() == "" {
			return fmt.Errorf("DNS upstream %q is not a URL with a host", upstream)
		}
		return nil
	case "quic":
		return fmt.Errorf("DNS upstream %q: DNS over QUIC is not supported; use an address (8.8.8.8), tls://host or https://host/dns-query", upstream)
	default:
		return fmt.Errorf("DNS upstream %q: unknown scheme %q; use an address, tcp://, tls:// or https://", upstream, scheme)
	}
}

// directDnsServers lists the plain udp/tcp IP upstreams of the DNS rules
// that go out directly, host:port. They come before any built-in public
// resolver wherever the service or the core needs one of its own.
func directDnsServers() []string {
	var out []string
	for _, rule := range configure.MigrateDnsRules(configure.GetDnsRulesNotNil()) {
		if rule.Outbound != "" && rule.Outbound != "direct" {
			continue
		}
		for _, addr := range rule.OrderedUpstreams() {
			if strings.Contains(addr, "://") {
				scheme, rest, _ := strings.Cut(addr, "://")
				scheme = strings.ToLower(scheme)
				if scheme != "udp" && scheme != "tcp" {
					continue
				}
				addr = rest
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				host, port = addr, "53"
			}
			ip := net.ParseIP(host)
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			out = append(out, net.JoinHostPort(host, port))
		}
	}
	return common.Deduplicate(out)
}

func init() {
	resolv.PreferredServers = directDnsServers
}

// generateDnsModuleConfig 生成新 DNS 模块的 JSON 配置，嵌入 xray JSON 配置文件。
// v2raya-core 启动时解析此配置并启动独立 DNS 监听器，v2rayA 不参与 DNS 查询处理。
//
// 生成的配置结构对应 core/dns/config.go 中的 DnsModuleConfig。
func (t *Template) generateDnsModuleConfig(serverInfos []serverInfo) error {
	setting := t.Setting
	if setting == nil {
		setting = configure.GetSettingNotNil()
	}

	listenAddr := dnsModuleListenAddr(setting)

	// 获取 SOCKS 入站端口（用于 proxy_map）
	socksPort := 20170
	if p := configure.GetPortsNotNil(); p != nil && p.Socks5 > 0 {
		socksPort = p.Socks5
	}

	// 读取当前系统 DNS（保存原始配置，用于 v2raya-core 的 bootstrap 解析）。
	// 此时 /etc/resolv.conf 尚未被劫持，读取的是真实的系统 DNS。
	// 规则里直连的明文上游排在其后，公共 DNS 只在这些都不可用时才轮到。
	systemDns := systemDnsServersFn()
	directDns := directDnsServers()
	bootstrapDns := common.Deduplicate(append(append([]string(nil), systemDns...), directDns...))

	cfg := map[string]interface{}{
		"listener": map[string]interface{}{
			"listen_addr":        listenAddr,
			"extra_listen_addrs": dnsModuleExtraListenAddrs(setting),
			"timeout":            5,
		},
		"cache": map[string]interface{}{
			"enabled":   setting.DnsCacheEnabled,
			"size":      setting.DnsCacheSize,
			"min_ttl":   setting.DnsCacheMinTTL,
			"max_ttl":   setting.DnsCacheMaxTTL,
			"prefetch":  setting.DnsPrefetch,
			"neg_cache": setting.DnsNegativeCache,
		},
		"proxy_map":     make(map[string]interface{}),
		"bootstrap":     make([]string, 0),
		"bootstrap_dns": bootstrapDns,
		// The module's own upstream sockets bind here on Windows and macOS,
		// where there is no socket mark to keep them out of the TUN.
		"egress_interface": TunEgressInterfaceIfTun(setting),
		"upstreams":        make([]map[string]interface{}, 0),
		"rules":            make([]map[string]interface{}, 0),
	}

	// 应用默认值
	cache := cfg["cache"].(map[string]interface{})
	if cache["size"].(int) <= 0 {
		cache["size"] = 4096
	}
	if cache["min_ttl"].(int) <= 0 {
		cache["min_ttl"] = 60
	}
	if cache["max_ttl"].(int) <= 0 {
		cache["max_ttl"] = 86400
	}

	// 获取并迁移 DNS 规则
	rules := configure.GetDnsRulesNotNil()
	migrated := configure.MigrateDnsRules(rules)

	// 扫描所有 DNS 规则中引用的出站标签，构建 proxy_map
	// （仅当标签非 direct/block 时创建映射，指向本地 SOCKS 入站端口）
	proxyMap := cfg["proxy_map"].(map[string]interface{})
	bootstrapList := cfg["bootstrap"].([]string)

	// 用于上游去重的 key
	type upstreamKey struct {
		addr  string
		proto string
		tag   string
	}
	seenUpstream := make(map[upstreamKey]int) // key → index in upstreams list
	upstreams := cfg["upstreams"].([]map[string]interface{})
	rulesList := cfg["rules"].([]map[string]interface{})
	var defaultUpstreams []string
	seenDefaultUpstream := make(map[string]struct{})
	defaultPolicy := ""
	catchAllCount := 0
	localhostUpstream := resolveLocalhostDnsUpstream(setting, systemDns)
	sameLoyalsoldierSite := asset.SameRuntimeAsset("LoyalsoldierSite.dat", "geosite.dat")

	for _, rule := range migrated {
		rawUpstreams := rule.OrderedUpstreams()
		if len(rawUpstreams) == 0 {
			continue
		}

		outboundTag := rule.Outbound
		if outboundTag == "" {
			outboundTag = "direct"
		}

		// 构建 proxy_map：为每个非直连的出站标签创建 SOCKS5 映射
		if outboundTag != "direct" && outboundTag != "block" {
			if _, exists := proxyMap[outboundTag]; !exists {
				proxyMap[outboundTag] = fmt.Sprintf("127.0.0.1:%d", socksPort)
			}
		}

		ruleUpstreamIDs := make([]string, 0, len(rawUpstreams))
		seenInRule := make(map[string]struct{}, len(rawUpstreams))

		for _, upstreamAddr := range rawUpstreams {
			// "localhost" 表示宿主系统解析器（优先使用 /etc/resolv.conf 中非本模块监听的真实上游，
			// 无可用系统 DNS 时回退 127.0.0.1:53，避免在无本地 53 服务的容器/NAS 上必报 connection refused）
			if strings.EqualFold(upstreamAddr, "localhost") {
				upstreamAddr = localhostUpstream
			}

			// 解析协议和地址，确保端口默认值正确
			proto := "udp"
			addr := upstreamAddr
			needDefaultPort := false

			if scheme, rest, found := strings.Cut(upstreamAddr, "://"); found {
				switch strings.ToLower(scheme) {
				case "https":
					proto = "https"
					// DoH 地址保留完整 URL，端口由 URL 隐含
					addr = "https://" + rest
				case "udp":
					proto = "udp"
					addr = rest
					needDefaultPort = true
				case "tcp":
					proto = "tcp"
					addr = rest
					needDefaultPort = true
				case "tls":
					proto = "tcp-tls"
					addr = rest
					needDefaultPort = true
				case "quic":
					proto = "quic"
					addr = rest
					needDefaultPort = true
				default:
					addr = upstreamAddr
					needDefaultPort = true
				}
			} else {
				needDefaultPort = true
			}

			// 如果地址中没有端口号，根据协议类型补充默认端口
			if needDefaultPort {
				if _, _, err := net.SplitHostPort(addr); err != nil {
					switch proto {
					case "https":
						// DoH URL 包含完整地址，不需追加端口
					case "tcp-tls", "tls":
						addr = net.JoinHostPort(addr, "853")
					default:
						addr = net.JoinHostPort(addr, "53")
					}
				}
			}

			// Only direct upstreams need local bootstrap resolution. Proxied upstreams
			// pass their hostname to the proxy outbound for remote resolution so local
			// plaintext DNS cannot poison foreign DoH/DoT domains.
			if outboundTag == "direct" {
				bootHost := addr
				if proto == "https" {
					if u, err := url.Parse(addr); err == nil {
						bootHost = u.Hostname()
					}
				} else if host, _, err := net.SplitHostPort(addr); err == nil {
					bootHost = host
				}
				if bootHost != "" && net.ParseIP(bootHost) == nil {
					bootstrapList = append(bootstrapList, bootHost)
				}
			}

			// 上游去重（相同地址+协议+代理标签的上游只创建一个实例）
			key := upstreamKey{addr: addr, proto: proto, tag: outboundTag}
			upstreamID := fmt.Sprintf("upstream-%d", len(upstreams))
			if idx, ok := seenUpstream[key]; ok {
				upstreamID = fmt.Sprintf("upstream-%d", idx)
			} else {
				seenUpstream[key] = len(upstreams)
				upstreams = append(upstreams, map[string]interface{}{
					"id":        upstreamID,
					"addr":      addr,
					"protocol":  proto,
					"proxy_tag": outboundTag,
					"bootstrap": false,
				})
			}

			if _, dup := seenInRule[upstreamID]; !dup {
				seenInRule[upstreamID] = struct{}{}
				ruleUpstreamIDs = append(ruleUpstreamIDs, upstreamID)
			}
		}

		if len(ruleUpstreamIDs) == 0 {
			continue
		}

		// 解析域名匹配规则
		var domains, suffixes, keywords, regexes []string
		domainStr := rule.Domain
		if domainStr == "" {
			domainStr = rule.Domains
		}
		if domainStr != "" {
			for _, d := range strings.Split(strings.TrimSpace(domainStr), "\n") {
				d = strings.TrimSpace(d)
				if d == "" {
					continue
				}
				switch {
				case strings.HasPrefix(d, "domain:"):
					suffixes = append(suffixes, strings.TrimPrefix(d, "domain:"))
				case strings.HasPrefix(d, "full:"):
					domains = append(domains, strings.TrimPrefix(d, "full:"))
				case strings.HasPrefix(d, "keyword:"):
					keywords = append(keywords, strings.TrimPrefix(d, "keyword:"))
				case strings.HasPrefix(d, "regexp:"):
					regexes = append(regexes, strings.TrimPrefix(d, "regexp:"))
				case sameLoyalsoldierSite && strings.HasPrefix(d, "ext:LoyalsoldierSite.dat:"):
					domains = append(domains, "geosite:"+strings.TrimPrefix(d, "ext:LoyalsoldierSite.dat:"))
				default:
					domains = append(domains, d)
				}
			}
		}

		// 解析 IP 匹配
		var ips []string
		if rule.IP != "" {
			for _, ip := range strings.Split(rule.IP, ",") {
				ip = strings.TrimSpace(ip)
				if ip != "" {
					ips = append(ips, ip)
				}
			}
		}

		// 解析客户端 IP
		var clientIPs []string
		if rule.ClientIP != "" {
			for _, cidr := range strings.Split(rule.ClientIP, ",") {
				cidr = strings.TrimSpace(cidr)
				if cidr != "" {
					clientIPs = append(clientIPs, cidr)
				}
			}
		}

		policy := configure.NormalizeDnsPolicy(rule.Policy, len(ruleUpstreamIDs))

		// 构建规则配置（仅在有匹配条件时）
		if len(domains) > 0 || len(suffixes) > 0 || len(keywords) > 0 || len(regexes) > 0 || len(clientIPs) > 0 || len(ips) > 0 {
			ruleID := rule.RuleID
			if ruleID == "" {
				ruleID = fmt.Sprintf("rule-%d", len(rulesList))
			}

			action := rule.Action
			if action == "" {
				action = "route"
			}

			rc := map[string]interface{}{
				"id":            ruleID,
				"upstream":      ruleUpstreamIDs[0],
				"action":        action,
				"policy":        policy,
				"domain":        domains,
				"domain_suffix": suffixes,
				"ip":            ips,
				"client_ip":     clientIPs,
			}
			if len(keywords) > 0 {
				rc["domain_keyword"] = keywords
			}
			if len(regexes) > 0 {
				rc["domain_regex"] = regexes
			}
			if len(ruleUpstreamIDs) > 1 {
				rc["upstreams"] = ruleUpstreamIDs
			}

			// 解析查询类型
			if rule.QueryType != "" && rule.QueryType != "*" {
				var qtypes []string
				for _, qt := range strings.Split(rule.QueryType, ",") {
					qt = strings.TrimSpace(qt)
					if qt != "" {
						qtypes = append(qtypes, strings.ToUpper(qt))
					}
				}
				rc["query_type"] = qtypes
			}

			rulesList = append(rulesList, rc)
		} else {
			// Catch-all rules preserve exact rule & server order so reordering
			// them defines primary → backup fallback semantics.
			catchAllCount++
			for _, id := range ruleUpstreamIDs {
				if _, dup := seenDefaultUpstream[id]; dup {
					continue
				}
				seenDefaultUpstream[id] = struct{}{}
				defaultUpstreams = append(defaultUpstreams, id)
			}
			if catchAllCount == 1 {
				defaultPolicy = policy
			} else {
				defaultPolicy = "fallback"
			}
		}
	}
	// Without a catch-all rule the module keeps its own fallback (the last
	// upstream in the list), which is what every earlier release did.

	// 节点服务器域名必须直连解析：若命中默认（代理）上游，查询经 dispatcher
	// 路由到代理出站，而代理出站连接节点又需要解析节点域名，形成死锁，
	// 导致节点域名永远解析失败、代理通道完全不可用。
	var nodeDomains, endpointOrder []string
	endpointDomains := make(map[string][]string)
	domainEndpoints := make(map[string]string)
	for _, info := range serverInfos {
		host := info.Info.GetHostname()
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		endpoint, err := NormalizeNodeDNS(info.NodeDns, setting)
		if err != nil {
			log.Warn("Saved node DNS %q for node %q is invalid in the current configuration; using auto: %v", info.NodeDns, host, err)
			endpoint = "auto"
		}
		if endpoint == "auto" {
			nodeDomains = append(nodeDomains, host)
			continue
		}
		domainKey := strings.ToLower(strings.TrimSuffix(host, "."))
		if previous, ok := domainEndpoints[domainKey]; ok && previous != endpoint {
			log.Warn("Saved node DNS %q for node %q conflicts with %q; using the first endpoint", endpoint, host, previous)
			endpoint = previous
		}
		domainEndpoints[domainKey] = endpoint
		if _, ok := endpointDomains[endpoint]; !ok {
			endpointOrder = append(endpointOrder, endpoint)
		}
		endpointDomains[endpoint] = append(endpointDomains[endpoint], host)
	}
	nodeDomains = common.Deduplicate(nodeDomains)
	if len(nodeDomains) > 0 {
		nodeUpstreamAddr := "223.5.5.5:53"
		for _, s := range append(append([]string(nil), directDns...), bootstrapDns...) {
			if host, _, err := net.SplitHostPort(s); err == nil {
				if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
					nodeUpstreamAddr = s
					break
				}
			}
		}
		// 不能 append 到末尾：模块以最后一个非 bootstrap 上游作为默认上游
		upstreams = append([]map[string]interface{}{{
			"id":        "upstream-node",
			"addr":      nodeUpstreamAddr,
			"protocol":  "udp",
			"proxy_tag": "direct",
			"bootstrap": false,
		}}, upstreams...)
		rulesList = append([]map[string]interface{}{{
			"id":            "rule-node",
			"upstream":      "upstream-node",
			"action":        "route",
			"policy":        "single",
			"domain":        nil,
			"domain_suffix": nodeDomains,
			"ip":            nil,
			"client_ip":     nil,
		}}, rulesList...)
	}

	var subscriptionUpstreams, subscriptionRules []map[string]interface{}
	for i, endpoint := range endpointOrder {
		addr, protocol := nodeDNSUpstream(endpoint)
		id := fmt.Sprintf("upstream-node-subscription-%d", i)
		subscriptionUpstreams = append(subscriptionUpstreams, map[string]interface{}{
			"id": id, "addr": addr, "protocol": protocol,
			"proxy_tag": "direct", "bootstrap": false,
		})
		subscriptionRules = append(subscriptionRules, map[string]interface{}{
			"id": fmt.Sprintf("rule-node-subscription-%d", i), "upstream": id,
			"action": "route", "policy": "single",
			"domain": common.Deduplicate(endpointDomains[endpoint]),
		})
	}
	// Keep node upstreams before the ordinary default, and exact subscription
	// rules before the historical auto suffix rule and user DNS rules. A host
	// carrying both an explicit endpoint and auto therefore uses the explicit
	// one, while the suffix rule still covers its subdomains.
	upstreams = append(subscriptionUpstreams, upstreams...)
	rulesList = append(subscriptionRules, rulesList...)

	cfg["upstreams"] = upstreams
	cfg["rules"] = rulesList
	defaultUpstream := ""
	if len(defaultUpstreams) > 0 {
		defaultUpstream = defaultUpstreams[0]
	}
	cfg["default_upstream"] = defaultUpstream
	if len(defaultUpstreams) > 1 {
		cfg["default_upstreams"] = defaultUpstreams
		cfg["default_policy"] = configure.NormalizeDnsPolicy(defaultPolicy, len(defaultUpstreams))
	}

	// bootstrap 列表去重
	bootstrapList = common.Deduplicate(bootstrapList)
	cfg["bootstrap"] = bootstrapList

	// 序列化为 JSON
	raw, err := jsoniter.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal dns module config: %w", err)
	}
	t.DnsModuleConfig = json.RawMessage(raw)

	return nil
}

var systemDnsServersFn = getSystemDnsServers

// resolveLocalhostDnsUpstream translates the "localhost" sentinel in DNS rules
// into the host's first usable pre-hijack resolver from /etc/resolv.conf,
// skipping any address owned by this service's own DNS listeners. It falls
// back to 127.0.0.1:53 only when no usable host resolver is available so
// private-domain rules never leak to public DNS.
func resolveLocalhostDnsUpstream(setting *configure.Setting, systemServers []string) string {
	for _, srv := range systemServers {
		host, port, err := net.SplitHostPort(srv)
		if err != nil {
			host, port = srv, "53"
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if ip.Equal(net.ParseIP("127.2.0.17")) || nodeDNSIsListener(ip, port, setting) {
			continue
		}
		return net.JoinHostPort(ip.String(), port)
	}
	return "127.0.0.1:53"
}

// getSystemDnsServers 读取当前系统的 DNS 服务器列表（从 /etc/resolv.conf）。
// 在劫持发生前调用，保存原始 DNS 供 v2raya-core bootstrap 使用。
func getSystemDnsServers() []string {
	data, err := os.ReadFile(resolvPath)
	if err != nil {
		return nil
	}
	// while the file is ours, the system's own resolvers are in the backup;
	// the hijacked content would hand the module its own address
	if strings.HasPrefix(string(data), HijackFlag) {
		if backup, err := os.ReadFile(resolvBackupPath); err == nil {
			data = backup
		} else {
			return nil
		}
	}
	var servers []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "nameserver") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				ip := parts[1]
				if net.ParseIP(ip) != nil {
					servers = append(servers, net.JoinHostPort(ip, "53"))
				}
			}
		}
	}
	return servers
}

// probeListen reports whether both the UDP and the TCP side of addr can be
// bound right now.
func probeListen(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	pc.Close()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	l.Close()
	return nil
}

// NormalizeNodeDNS accepts only IP endpoints, so resolving the upstream
// cannot depend on the very node it is meant to resolve.
func NormalizeNodeDNS(value string, setting *configure.Setting) (string, error) {
	input := value
	value = strings.TrimSpace(value)
	if value == "" || value == "auto" {
		return "auto", nil
	}
	invalid := func() (string, error) {
		return "", common.Coded("NODE_DNS_INVALID", fmt.Errorf("invalid node DNS %q: use a pure-IP UDP, TCP, TLS or HTTPS endpoint other than this service's DNS listener", input), nil)
	}
	if !strings.Contains(value, "://") {
		if ip := net.ParseIP(value); ip != nil {
			value = net.JoinHostPort(ip.String(), "53")
		}
		value = "udp://" + value
	}
	u, err := url.Parse(value)
	if err != nil || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return invalid()
	}
	port := ""
	switch u.Scheme {
	case "udp", "tcp":
		port = "53"
	case "tls":
		port = "853"
	case "https":
		port = "443"
	default:
		return invalid()
	}
	if u.Scheme != "https" && (u.Path != "" || u.RawQuery != "" || u.ForceQuery) {
		return invalid()
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() ||
		(ip.To4() == nil && !strings.HasPrefix(u.Host, "[")) {
		return invalid()
	}
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p < 1 || p > 65535 {
			return invalid()
		}
		port = strconv.Itoa(p)
	} else if strings.HasSuffix(u.Host, ":") {
		return invalid()
	}
	if setting == nil {
		setting = configure.GetSettingNotNil()
	}
	if u.Scheme == "udp" || u.Scheme == "tcp" {
		if nodeDNSIsListener(ip, port, setting) {
			return invalid()
		}
	}

	u.Host = net.JoinHostPort(ip.String(), port)
	return u.String(), nil
}

func nodeDNSIsListener(ip net.IP, port string, setting *configure.Setting) bool {
	// This is deliberately not dnsModuleExtraListenAddrs: that one probes for
	// free ports, and the running core already owns the extra listeners, so
	// probing here would miss the very addresses it is meant to reject.
	listeners := []string{dnsModuleListenAddr(setting)}
	if dnsInterceptionEnabled(setting) {
		listeners = append(listeners, net.JoinHostPort("::1", dnsModulePort(setting)))
		switch runtime.GOOS {
		case "linux":
			listeners = append(listeners, "127.2.0.17:53", net.JoinHostPort("127.2.0.17", dnsModulePort(setting)), net.JoinHostPort("127.0.0.1", dnsModulePort(setting)))
		case "darwin":
			if setting.TransparentType == configure.TransparentTun && IsTransparentOn(setting) {
				listeners = append(listeners, "127.0.0.1:53")
			}
		}
	}
	for _, addr := range listeners {
		host, listenPort, _ := net.SplitHostPort(addr)
		if port != listenPort {
			continue
		}
		listenIP := net.ParseIP(host)
		if ip.Equal(listenIP) {
			return true
		}
		if host == "" || listenIP.IsUnspecified() {
			if ip.IsLoopback() {
				return true
			}
			addrs, _ := net.InterfaceAddrs()
			for _, addr := range addrs {
				localIP, _, _ := net.ParseCIDR(addr.String())
				if ip.Equal(localIP) {
					return true
				}
			}
		}
	}
	return false
}

func nodeDNSUpstream(value string) (addr, protocol string) {
	u, _ := url.Parse(value)
	addr, protocol = u.Host, u.Scheme
	if protocol == "https" {
		addr = value
	} else if protocol == "tls" {
		protocol = "tcp-tls"
	}
	return
}
