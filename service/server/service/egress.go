package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/v2rayA/v2rayA/common/httpClient"
	"github.com/v2rayA/v2rayA/common/parseGeoIP"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

const (
	egressCacheTTL       = 30 * time.Second
	egressAttemptTimeout = 2500 * time.Millisecond
	egressStackTimeout   = 6 * time.Second
	egressFlightTimeout  = 8 * time.Second
	egressMaxBodyBytes   = 8192
)

type EgressEndpoint struct {
	IP          string `json:"ip"`
	CountryCode string `json:"countryCode,omitempty"`
}

type EgressGroupResult struct {
	IPv4 *EgressEndpoint `json:"ipv4,omitempty"`
	IPv6 *EgressEndpoint `json:"ipv6,omitempty"`
}

type ProxyEgressResult struct {
	Running           bool            `json:"running"`
	ActiveOutbound    string          `json:"activeOutbound"`
	EffectiveOutbound string          `json:"effectiveOutbound"`
	Group             string          `json:"group"`
	Fallback          bool            `json:"fallback,omitempty"`
	IPv4              *EgressEndpoint `json:"ipv4,omitempty"`
	IPv6              *EgressEndpoint `json:"ipv6,omitempty"`
	UnavailableReason string          `json:"unavailableReason,omitempty"`
}

type EgressResult struct {
	Direct    EgressGroupResult `json:"direct"`
	Proxy     ProxyEgressResult `json:"proxy"`
	CheckedAt int64             `json:"checkedAt"`
}

type EgressOptions struct {
	Outbound string
	Refresh  bool
}

var (
	// Probe endpoint chains ordered for fast, CAPTCHA-free responses.
	// Direct chains dial with tcp4/tcp6 explicitly via DirectDialer (bypassing
	// transparent proxy / TUN and environment proxy variables).
	directIPv4ProbeURLs = []string{
		"https://myip.ipip.net/ip",
		"https://ip.3322.net",
		"https://api.bilibili.com/x/web-interface/zone",
		"https://ipv4.icanhazip.com/cdn-cgi/trace",
		"https://api4.ipify.org",
	}
	directIPv6ProbeURLs = []string{
		"https://myip.ipip.net/ip",
		"https://api.bilibili.com/x/web-interface/zone",
		"https://ipv6.icanhazip.com/cdn-cgi/trace",
		"https://v6.ident.me",
	}
	// Proxy chains use dedicated pure-A (IPv4-only) and pure-AAAA (IPv6-only)
	// endpoints plus literal IP fallbacks so the remote exit node's IPv4 and
	// IPv6 stacks are tested independently even when the local host has no IPv6.
	proxyIPv4ProbeURLs = []string{
		"https://ipv4.icanhazip.com/cdn-cgi/trace",
		"https://api4.ipify.org",
		"https://v4.ident.me",
		"https://1.1.1.1/cdn-cgi/trace",
	}
	proxyIPv6ProbeURLs = []string{
		"https://ipv6.icanhazip.com/cdn-cgi/trace",
		"https://api6.ipify.org",
		"https://v6.ident.me",
		"https://[2606:4700:4700::1111]/cdn-cgi/trace",
	}

	nonPublicPrefixes = mustParsePrefixes(
		// IPv4 special-purpose ranges not excluded by netip.Addr.IsPrivate
		"100.64.0.0/10",   // RFC 6598 CGNAT
		"192.0.0.0/24",    // IETF Protocol Assignments
		"192.0.2.0/24",    // TEST-NET-1
		"198.18.0.0/15",   // Benchmarking / FakeIP
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"240.0.0.0/4",     // Reserved / Broadcast
		// IPv6 special-purpose ranges not excluded by netip.Addr.IsPrivate
		"100::/64",       // Discard-Only (RFC 6666)
		"2001:db8::/32",  // Documentation
		"2001:2::/48",    // Benchmarking
		"2001:10::/28",   // ORCHID
		"64:ff9b::/96",   // IPv4-IPv6 Translation
		"64:ff9b:1::/48", // Local-Use IPv4-IPv6 Translation
		"fec0::/10",      // Deprecated Site-Local
	)

	egressLookupCountries = parseGeoIP.LookupCountries
	egressNow             = time.Now
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsPublicAddr reports whether addr is a globally routable public IP address.
// Loopback, private (RFC 1918 / ULA), link-local, multicast, CGNAT, FakeIP,
// documentation, and reserved addresses are all rejected.
func IsPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

type egressCacheEntry struct {
	key       string
	result    EgressResult
	expiresAt time.Time
}

type egressFlight struct {
	done   chan struct{}
	result EgressResult
}

var (
	egressCacheMu  sync.Mutex
	egressCacheGen uint64
	egressCache    *egressCacheEntry
	egressFlights  = make(map[string]*egressFlight)
)

// ResetEgressCache clears cached egress probe results. Intended for tests and
// explicit invalidation.
func ResetEgressCache() {
	egressCacheMu.Lock()
	egressCacheGen++
	egressCache = nil
	egressCacheMu.Unlock()
}

type egressProbePlan struct {
	cacheKey          string
	running           bool
	paused            bool
	activeOutbound    string
	effectiveOutbound string
	targetGroup       string
	fallback          bool
	proxyURL          string
	useEphemeralCore  bool
	unavailableReason string
}

func buildEgressProbePlan(requestedOutbound string) egressProbePlan {
	activeOutbound := configure.GetActiveOutbound()
	running := v2ray.ProcessManager.ServiceRunning()
	paused := v2ray.ProcessManager.NetworkPaused()
	runningTmpl := v2ray.ProcessManager.GetRunningTemplate()

	effectiveOutbound := ""
	if runningTmpl != nil {
		effectiveOutbound = runningTmpl.EffectiveOutbound
	}
	if effectiveOutbound == "" {
		effectiveOutbound = configure.ResolveEffectiveOutbound()
	}

	plan := egressProbePlan{
		running:           running,
		paused:            paused,
		activeOutbound:    activeOutbound,
		effectiveOutbound: effectiveOutbound,
	}

	target := strings.TrimSpace(requestedOutbound)
	if target == "" || target == activeOutbound || target == effectiveOutbound {
		plan.targetGroup = effectiveOutbound
		if plan.targetGroup == "" {
			plan.targetGroup = activeOutbound
		}
		plan.fallback = activeOutbound != "" && effectiveOutbound != "" && effectiveOutbound != activeOutbound
	} else {
		plan.targetGroup = target
	}

	if !running {
		if paused {
			plan.unavailableReason = "paused"
		} else {
			plan.unavailableReason = "stopped"
		}
	} else if plan.targetGroup == "" {
		plan.unavailableReason = "empty"
	} else if runningTmpl != nil && plan.targetGroup == effectiveOutbound {
		if proxyURL := findDefaultProxyURL(runningTmpl); proxyURL != "" {
			plan.proxyURL = proxyURL
		} else if proxyURL := findDirectCustomInboundURL(runningTmpl, plan.targetGroup); proxyURL != "" {
			plan.proxyURL = proxyURL
		} else if hasConnectedMembers(plan.targetGroup) {
			plan.useEphemeralCore = true
		} else {
			plan.unavailableReason = "no_inbound"
		}
	} else {
		if proxyURL := findDirectCustomInboundURL(runningTmpl, plan.targetGroup); proxyURL != "" {
			plan.proxyURL = proxyURL
		} else if hasConnectedMembers(plan.targetGroup) {
			plan.useEphemeralCore = true
		} else {
			plan.unavailableReason = "empty"
		}
	}

	var tmplGen uint64
	if runningTmpl != nil {
		tmplGen = runningTmpl.Generation
	}

	plan.cacheKey = fmt.Sprintf(
		"run=%t|pause=%t|gen=%d|req=%s|act=%s|eff=%s|grp=%s|url=%s|eph=%t|unavail=%s|fp=%s",
		plan.running,
		plan.paused,
		tmplGen,
		requestedOutbound,
		plan.activeOutbound,
		plan.effectiveOutbound,
		plan.targetGroup,
		plan.proxyURL,
		plan.useEphemeralCore,
		plan.unavailableReason,
		outboundFingerprint(plan.targetGroup),
	)
	return plan
}

func findDefaultProxyURL(tmpl *v2ray.Template) string {
	if tmpl == nil {
		return ""
	}
	var httpPort int
	for _, ib := range tmpl.Inbounds {
		if ib.Port <= 0 {
			continue
		}
		switch ib.Tag {
		case "socks", "socks_ipv4":
			if ib.Protocol == "socks" {
				return "socks5://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(ib.Port))
			}
		case "http", "http_ipv4":
			if ib.Protocol == "http" && httpPort == 0 {
				httpPort = ib.Port
			}
		}
	}
	if httpPort > 0 {
		return "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort))
	}
	return ""
}

func findDirectCustomInboundURL(tmpl *v2ray.Template, outbound string) string {
	if tmpl == nil || outbound == "" {
		return ""
	}
	activePorts := make(map[int]string, len(tmpl.Inbounds))
	for _, ib := range tmpl.Inbounds {
		if ib.Port > 0 {
			activePorts[ib.Port] = ib.Protocol
		}
	}
	for _, ci := range configure.GetCustomInbounds() {
		if ci.Port <= 0 || ci.OutboundType != "direct" || ci.Outbound != outbound {
			continue
		}
		if proto, ok := activePorts[ci.Port]; !ok || proto != ci.Protocol {
			continue
		}
		scheme := "http"
		if ci.Protocol == "socks" {
			scheme = "socks5"
		}
		u := &url.URL{
			Scheme: scheme,
			Host:   net.JoinHostPort("127.0.0.1", strconv.Itoa(ci.Port)),
		}
		if ci.Username != "" || ci.Password != "" {
			u.User = url.UserPassword(ci.Username, ci.Password)
		}
		return u.String()
	}
	return ""
}

func hasConnectedMembers(outbound string) bool {
	if outbound == "" {
		return false
	}
	members := configure.GetConnectedServersByOutbound(outbound)
	return members != nil && members.Len() > 0
}

func outboundFingerprint(outbound string) string {
	if outbound == "" {
		return ""
	}
	var b strings.Builder
	setting := configure.GetOutboundSetting(outbound)
	b.WriteString(setting.Selected)
	b.WriteByte('|')
	b.WriteString(v2ray.ProcessManager.SelectedTag(outbound))
	b.WriteByte('|')
	if members := configure.GetConnectedServersByOutbound(outbound); members != nil {
		for _, m := range members.Get() {
			b.WriteString(string(m.TYPE))
			b.WriteByte(':')
			b.WriteString(strconv.Itoa(m.Sub))
			b.WriteByte(':')
			b.WriteString(strconv.Itoa(m.ID))
			b.WriteByte(',')
		}
	}
	return b.String()
}

// GetEgress probes both domestic direct (IPv4/IPv6) and active proxy
// (IPv4/IPv6) public egress IPs and ISO country codes.
func GetEgress(ctx context.Context, opts EgressOptions) (EgressResult, error) {
	plan := buildEgressProbePlan(opts.Outbound)
	now := egressNow()

	egressCacheMu.Lock()
	if !opts.Refresh && egressCache != nil && egressCache.key == plan.cacheKey && now.Before(egressCache.expiresAt) {
		cached := egressCache.result
		egressCacheMu.Unlock()
		return cached, nil
	}
	flightKey := plan.cacheKey
	if opts.Refresh {
		flightKey = "refresh:" + plan.cacheKey
	}
	if f, ok := egressFlights[flightKey]; ok {
		egressCacheMu.Unlock()
		select {
		case <-ctx.Done():
			return EgressResult{}, ctx.Err()
		case <-f.done:
			return f.result, nil
		}
	}
	f := &egressFlight{done: make(chan struct{})}
	egressFlights[flightKey] = f
	startGen := egressCacheGen
	egressCacheMu.Unlock()

	go func() {
		flightCtx, cancel := context.WithTimeout(context.Background(), egressFlightTimeout)
		res := executeEgressProbe(flightCtx, plan)
		cancel()

		egressCacheMu.Lock()
		f.result = res
		if egressCacheGen == startGen {
			egressCache = &egressCacheEntry{
				key:       plan.cacheKey,
				result:    res,
				expiresAt: egressNow().Add(egressCacheTTL),
			}
		}
		delete(egressFlights, flightKey)
		close(f.done)
		egressCacheMu.Unlock()
	}()

	select {
	case <-ctx.Done():
		return EgressResult{}, ctx.Err()
	case <-f.done:
		return f.result, nil
	}
}

type rawProbeHit struct {
	addr        netip.Addr
	hintCountry string
}

func executeEgressProbe(ctx context.Context, plan egressProbePlan) EgressResult {
	res := EgressResult{
		Proxy: ProxyEgressResult{
			Running:           plan.running,
			ActiveOutbound:    plan.activeOutbound,
			EffectiveOutbound: plan.effectiveOutbound,
			Group:             plan.targetGroup,
			Fallback:          plan.fallback,
			UnavailableReason: plan.unavailableReason,
		},
		CheckedAt: egressNow().UnixMilli(),
	}

	var (
		directV4 *rawProbeHit
		directV6 *rawProbeHit
		proxyV4  *rawProbeHit
		proxyV6  *rawProbeHit
		wg       sync.WaitGroup
	)

	const ipv6GraceAfterV4 = 2 * time.Second
	runDualStack := func(
		probeV4 func(context.Context) *rawProbeHit,
		probeV6 func(context.Context) *rawProbeHit,
		outV4 **rawProbeHit,
		outV6 **rawProbeHit,
	) {
		v6Ctx, cancelV6 := context.WithCancel(ctx)
		v6Done := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			hit := probeV4(ctx)
			*outV4 = hit
			if hit != nil {
				// IPv4 succeeded: allow healthy IPv6 up to 2s to finish, then cancel
				// so blackholed IPv6 networks do not stall the egress card for 6s.
				timer := time.NewTimer(ipv6GraceAfterV4)
				select {
				case <-v6Done:
					timer.Stop()
				case <-ctx.Done():
					timer.Stop()
					cancelV6()
				case <-timer.C:
					cancelV6()
				}
			}
		}()
		go func() {
			defer wg.Done()
			defer close(v6Done)
			defer cancelV6()
			*outV6 = probeV6(v6Ctx)
		}()
	}

	bypass := v2ray.IsTransparentOn(configure.GetSettingNotNil())
	runDualStack(
		func(c context.Context) *rawProbeHit { return probeDirectStack(c, false, bypass) },
		func(c context.Context) *rawProbeHit { return probeDirectStack(c, true, bypass) },
		&directV4,
		&directV6,
	)

	if plan.running && plan.unavailableReason == "" {
		if plan.proxyURL != "" {
			runDualStack(
				func(c context.Context) *rawProbeHit { return probeProxyStack(c, plan.proxyURL, false) },
				func(c context.Context) *rawProbeHit { return probeProxyStack(c, plan.proxyURL, true) },
				&proxyV4,
				&proxyV6,
			)
		} else if plan.useEphemeralCore {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v4, v6, ok := probeGroupViaEphemeralCore(ctx, plan.targetGroup)
				proxyV4 = v4
				proxyV6 = v6
				if !ok {
					res.Proxy.UnavailableReason = "no_inbound"
				}
			}()
		}
	}

	wg.Wait()

	// Resolve country codes in one single pass over geoip.dat; fall back to
	// trace loc= hints when geoip.dat is missing or has no match.
	var addrs []netip.Addr
	for _, hit := range []*rawProbeHit{directV4, directV6, proxyV4, proxyV6} {
		if hit != nil && hit.addr.IsValid() {
			addrs = append(addrs, hit.addr)
		}
	}
	geoMap, _ := egressLookupCountries("geoip.dat", addrs)

	toEndpoint := func(hit *rawProbeHit) *EgressEndpoint {
		if hit == nil || !hit.addr.IsValid() {
			return nil
		}
		cc := geoMap[hit.addr]
		if cc == "" {
			cc = hit.hintCountry
		}
		return &EgressEndpoint{
			IP:          hit.addr.String(),
			CountryCode: cc,
		}
	}

	res.Direct.IPv4 = toEndpoint(directV4)
	res.Direct.IPv6 = toEndpoint(directV6)
	res.Proxy.IPv4 = toEndpoint(proxyV4)
	res.Proxy.IPv6 = toEndpoint(proxyV6)
	res.CheckedAt = egressNow().UnixMilli()
	return res
}

func probeDirectStack(ctx context.Context, ipv6 bool, bypass bool) *rawProbeHit {
	urls := directIPv4ProbeURLs
	network := "tcp4"
	if ipv6 {
		urls = directIPv6ProbeURLs
		network = "tcp6"
	}

	stackCtx, cancel := context.WithTimeout(ctx, egressStackTimeout)
	defer cancel()

	dialer := httpClient.DirectDialer(egressAttemptTimeout, bypass)
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, addr)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, target := range urls {
		if stackCtx.Err() != nil {
			break
		}
		hit, err := fetchEgressEndpoint(stackCtx, client, target, ipv6)
		if hit != nil {
			return hit
		}
		if ipv6 && isUnreachableStackErr(err) {
			return nil
		}
	}
	return nil
}

func probeProxyStack(ctx context.Context, proxyRawURL string, ipv6 bool) *rawProbeHit {
	parsed, err := url.Parse(proxyRawURL)
	if err != nil {
		return nil
	}
	urls := proxyIPv4ProbeURLs
	if ipv6 {
		urls = proxyIPv6ProbeURLs
	}

	stackCtx, cancel := context.WithTimeout(ctx, egressStackTimeout)
	defer cancel()

	transport := &http.Transport{
		Proxy:             http.ProxyURL(parsed),
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, target := range urls {
		if stackCtx.Err() != nil {
			break
		}
		hit, _ := fetchEgressEndpoint(stackCtx, client, target, ipv6)
		if hit != nil {
			return hit
		}
	}
	return nil
}

func fetchEgressEndpoint(ctx context.Context, client *http.Client, targetURL string, wantIPv6 bool) (*rawProbeHit, error) {
	reqCtx, cancel := context.WithTimeout(ctx, egressAttemptTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Connection", "close")
	req.Header.Set("User-Agent", "curl/8.5.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, egressMaxBodyBytes))
	if err != nil {
		return nil, err
	}
	addr, cc, ok := ParseEgressResponse(body, wantIPv6)
	if !ok {
		return nil, fmt.Errorf("no public %s ip in response", stackName(wantIPv6))
	}
	return &rawProbeHit{addr: addr, hintCountry: cc}, nil
}

func stackName(ipv6 bool) string {
	if ipv6 {
		return "ipv6"
	}
	return "ipv4"
}

func isUnreachableStackErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "address family not supported") ||
		strings.Contains(msg, "cannot assign requested address") ||
		strings.Contains(msg, "unreachable network")
}

// ParseEgressResponse parses plain-text IP, Cloudflare cdn-cgi/trace, or JSON
// IP echo responses and returns the normalized public IP matching wantIPv6
// along with an optional ISO-2 country code hint.
func ParseEgressResponse(body []byte, wantIPv6 bool) (netip.Addr, string, bool) {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return netip.Addr{}, "", false
	}

	var rawIP string
	var hintCC string

	switch {
	case strings.HasPrefix(text, "{"):
		var obj struct {
			IP   string `json:"ip"`
			Data struct {
				Addr string `json:"addr"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(text), &obj); err == nil {
			if obj.IP != "" {
				rawIP = obj.IP
			} else if obj.Data.Addr != "" {
				rawIP = obj.Data.Addr
			}
		}
	case strings.Contains(text, "ip="):
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if k, v, ok := strings.Cut(line, "="); ok {
				switch strings.TrimSpace(k) {
				case "ip":
					rawIP = strings.TrimSpace(v)
				case "loc":
					cc := strings.ToUpper(strings.TrimSpace(v))
					if parseGeoIP.IsISO2CountryCode(cc) {
						hintCC = cc
					}
				}
			}
		}
	default:
		fields := strings.Fields(text)
		if len(fields) > 0 {
			rawIP = fields[0]
		}
	}

	rawIP = strings.TrimSpace(rawIP)
	if rawIP == "" {
		return netip.Addr{}, "", false
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		return netip.Addr{}, "", false
	}
	addr = addr.Unmap()
	if addr.Is6() != wantIPv6 {
		return netip.Addr{}, "", false
	}
	if !IsPublicAddr(addr) {
		return netip.Addr{}, "", false
	}
	return addr, hintCC, true
}

func probeGroupViaEphemeralCore(ctx context.Context, outbound string) (*rawProbeHit, *rawProbeHit, bool) {
	members := configure.GetConnectedServersByOutbound(outbound)
	if members == nil || members.Len() == 0 {
		return nil, nil, false
	}
	selectedLink := configure.GetOutboundSetting(outbound).Selected
	loc := configure.NewLocator()
	subs := loc.Subscriptions()
	var chosen serverObj.ServerObj
	var chosenRef *configure.NodeRef
	for _, m := range members.Get() {
		sr, err := loc.Locate(m)
		if err != nil || sr == nil || sr.ServerObj == nil {
			continue
		}
		if ok, _ := isSupportedObj(sr.ServerObj); !ok {
			continue
		}
		if chosen == nil {
			chosen = sr.ServerObj
			chosenRef = m
		}
		if selectedLink != "" && sr.ServerObj.ExportToURL() == selectedLink {
			chosen = sr.ServerObj
			chosenRef = m
			break
		}
	}
	if chosen == nil {
		return nil, nil, false
	}

	setting := *configure.GetSettingNotNil()
	var chosenSub *configure.SubscriptionRaw
	if chosenRef != nil && chosenRef.TYPE == configure.SubscriptionServerType && chosenRef.Sub >= 0 && chosenRef.Sub < len(subs) {
		chosenSub = &subs[chosenRef.Sub]
	}
	chosenAutoPin := configure.EffectiveAutoPinCert(&setting, chosenSub)
	setting.MuxOn = configure.No
	tmpl := v2ray.NewEmptyTemplate(&setting)
	defer tmpl.Close()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, false
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	pluginPort := 0
	if chosen.NeedPluginPort() {
		pl, perr := net.Listen("tcp", "127.0.0.1:0")
		if perr != nil {
			return nil, nil, false
		}
		pluginPort = pl.Addr().(*net.TCPAddr).Port
		_ = pl.Close()
	}

	portStr := strconv.Itoa(port)
	if err := tmpl.InsertMappingOutboundWithAutoPin(chosen, portStr, false, pluginPort, "socks", chosenAutoPin); err != nil {
		return nil, nil, false
	}
	tmpl.Inbounds[len(tmpl.Inbounds)-1].Listen = "127.0.0.1"
	tmpl.Routing.DomainStrategy = "AsIs"
	addHosts(tmpl, []serverObj.ServerObj{chosen})
	tmpl.SetOutboundSockopt()
	// Ensure no stray API / stats listeners interfere with the running core.
	tmpl.API = nil
	tmpl.Stats = nil
	tmpl.Policy = nil
	tmpl.MultiObservatory = nil
	tmpl.Observatory = nil
	tmpl.Log = &coreObj.Log{Loglevel: "none"}

	stop, err := startProbeCore(ctx, tmpl, []string{portStr})
	if err != nil {
		return nil, nil, false
	}
	defer stop()

	proxyURL := "socks5://127.0.0.1:" + portStr
	var (
		v4 *rawProbeHit
		v6 *rawProbeHit
		wg sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		v4 = probeProxyStack(ctx, proxyURL, false)
	}()
	go func() {
		defer wg.Done()
		v6 = probeProxyStack(ctx, proxyURL, true)
	}()
	wg.Wait()
	return v4, v6, true
}
