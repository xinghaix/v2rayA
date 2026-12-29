package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/common/httpClient"
	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

const (
	clashMetaUA  = "clash.meta"
	clashVergeUA = "clash-verge/v2.2.3"
	chromeUA     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)

// SubscriptionFetchResult describes how a subscription import or update succeeded.
type SubscriptionFetchResult struct {
	Route          string `json:"route"`
	FallbackUsed   bool   `json:"fallbackUsed,omitempty"`
	UAFallbackUsed bool   `json:"uaFallbackUsed,omitempty"`
	UserAgentUsed  string `json:"userAgentUsed,omitempty"`
	NodeCount      int    `json:"nodeCount"`
	PrevNodeCount  int    `json:"prevNodeCount,omitempty"`
	SkippedNodes   int    `json:"skippedNodes,omitempty"`
}

type httpStatusError struct {
	StatusCode int
	Status     string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("subscription server answered %s", e.Status)
}

var proxySubscriptionClient = func() (*http.Client, error) {
	ports := configure.GetPortsNotNil()
	if ports.Socks5 > 0 {
		return httpClient.GetHttpClientWithv2rayAProxy()
	}
	if ports.Http > 0 {
		return httpClient.GetHttpClientWithProxy("http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(ports.Http)))
	}
	return nil, fmt.Errorf("no local proxy inbound port is enabled")
}

var pacSubscriptionClient = func() (*http.Client, error) {
	ports := configure.GetPortsNotNil()
	if ports.HttpWithPac <= 0 {
		return nil, fmt.Errorf("local rule proxy port is disabled")
	}
	return httpClient.GetHttpClientWithv2rayAPac()
}

var proxyRouteAvailable = func() bool {
	if !v2ray.ProcessManager.Running() {
		return false
	}
	ports := configure.GetPortsNotNil()
	if ports.Socks5 <= 0 && ports.Http <= 0 {
		return false
	}
	connected := configure.GetConnectedServers()
	return connected != nil && connected.Len() > 0
}

func defaultSubscriptionUserAgent() string {
	return fmt.Sprintf("v2rayA/%s WebRequestHelper", conf.Version)
}

func resolveSubscriptionUserAgent(setting *configure.Setting, subUA, overrideUA string) (header string, preset string) {
	raw := strings.TrimSpace(overrideUA)
	if raw == "" {
		raw = strings.TrimSpace(subUA)
	}
	if raw == "" && setting != nil {
		raw = strings.TrimSpace(setting.SubscriptionUserAgent)
	}
	switch raw {
	case "", configure.SubscriptionUADefault:
		return defaultSubscriptionUserAgent(), configure.SubscriptionUADefault
	case configure.SubscriptionUAClashMeta:
		return clashMetaUA, configure.SubscriptionUAClashMeta
	case configure.SubscriptionUAClashVerge:
		return clashVergeUA, configure.SubscriptionUAClashVerge
	case configure.SubscriptionUAChrome:
		return chromeUA, configure.SubscriptionUAChrome
	default:
		return raw, "custom"
	}
}

type uaCandidate struct {
	preset string
	header string
}

func fallbackUserAgents(triedHeader string) []uaCandidate {
	candidates := []uaCandidate{
		{preset: configure.SubscriptionUAClashMeta, header: clashMetaUA},
		{preset: configure.SubscriptionUAChrome, header: chromeUA},
	}
	out := make([]uaCandidate, 0, len(candidates))
	for _, c := range candidates {
		if c.header != triedHeader {
			out = append(out, c)
		}
	}
	return out
}

func isAuthOrExpiryError(err error) bool {
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		switch statusErr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusGone:
			return true
		}
	}
	var coded *common.CodedError
	if errors.As(err, &coded) && coded.Code == "SUBSCRIPTION_SUSPICIOUS_UPDATE" {
		return true
	}
	return false
}

type combinedRouteError struct {
	message string
	errs    []error
}

func (e *combinedRouteError) Error() string {
	return e.message
}

func (e *combinedRouteError) Unwrap() []error {
	return e.errs
}

func buildFetchRoutes(mode configure.ProxyMode, bypassProxy bool) ([]string, error) {
	if bypassProxy {
		return []string{"direct"}, nil
	}
	switch mode {
	case configure.ProxyModeDirect:
		return []string{"direct"}, nil
	case configure.ProxyModeProxy:
		return []string{"proxy"}, nil
	case configure.ProxyModePac:
		return []string{"pac"}, nil
	case configure.ProxyModeAutoProxy:
		if proxyRouteAvailable() {
			return []string{"proxy", "direct"}, nil
		}
		return []string{"direct"}, nil
	case configure.ProxyModeAutoDirect:
		if proxyRouteAvailable() {
			return []string{"direct", "proxy"}, nil
		}
		return []string{"direct"}, nil
	default:
		return nil, common.Coded(
			"BAD_REQUEST",
			fmt.Errorf("invalid fetch mode %q; use direct, proxy, pac, auto_proxy or auto_direct", string(mode)),
			map[string]interface{}{"fetchMode": string(mode)},
		)
	}
}

func clientForSubscriptionRoute(route string) (*http.Client, error) {
	switch route {
	case "proxy":
		return proxySubscriptionClient()
	case "pac":
		return pacSubscriptionClient()
	default:
		return directSubscriptionClient(), nil
	}
}

func parseSubscriptionRawBytes(b []byte) (infos []serverObj.ServerObj, status string, err error) {
	infos, status, _, err = parseSubscriptionRawBytesWithSkipped(b)
	return infos, status, err
}

func parseSubscriptionRawBytesWithSkipped(b []byte) (infos []serverObj.ServerObj, status string, skipped int, err error) {
	if int64(len(b)) > maxSubscriptionDocumentSize {
		return nil, "", 0, fmt.Errorf("subscription document exceeds the 32 MiB limit")
	}
	// base64 decode. trapBOM due to https://github.com/v2rayA/v2rayA/issues/612
	raw, err := common.Base64StdDecode(string(trapBOM(b)))
	if err != nil {
		raw, _ = common.Base64URLDecode(string(b))
	}
	infos, status, skipped, err = ResolveByLinesWithSkipped(raw)
	if err != nil {
		return nil, "", skipped, err
	}
	if len(infos) == 0 {
		// an update that replaced the list with nothing would drop every
		// node; treat an unparseable or empty body as a failed fetch
		return nil, "", skipped, common.Coded("SUBSCRIPTION_EMPTY", fmt.Errorf("no server found in the subscription response"), nil)
	}
	return infos, status, skipped, nil
}

func resolveSubscriptionWithUA(ctx context.Context, source string, client *http.Client, userAgent string, timeout time.Duration) (infos []serverObj.ServerObj, meta subscriptionMetadata, err error) {
	defer func() {
		if err != nil {
			var coded *common.CodedError
			if !errors.As(err, &coded) {
				err = common.Coded("SUBSCRIPTION_FETCH_FAILED", err, map[string]interface{}{
					"host":   subscriptionHost(source),
					"detail": err.Error(),
				})
			}
		}
	}()

	c := *client
	if timeout > 0 {
		c.Timeout = timeout
	} else if c.Timeout < 30*time.Second {
		c.Timeout = 30 * time.Second
	}
	if userAgent == "" {
		userAgent = defaultSubscriptionUserAgent()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, meta, err
	}
	req.Header.Set("User-Agent", userAgent)
	res, err := c.Do(req)
	if err != nil {
		return nil, meta, err
	}
	defer res.Body.Close()
	if res.StatusCode >= 400 {
		return nil, meta, &httpStatusError{StatusCode: res.StatusCode, Status: res.Status}
	}
	b, err := readSubscriptionBody(res)
	if err != nil {
		return nil, meta, err
	}
	infos, status, skipped, err := parseSubscriptionRawBytesWithSkipped(b)
	if err != nil {
		return nil, meta, err
	}
	// The Subscription-Userinfo header is the standard form of the usage; a
	// STATUS= line in the body is the provider's own prose for the same
	// numbers. Showing both printed every figure twice in two formats.
	sui := parseSubscriptionUserInfo(res.Header.Get("Subscription-Userinfo"))
	if sui.Known() {
		status = sui.String()
	}
	return infos, subscriptionMetadata{
		info:         status,
		profileTitle: parseProfileTitle(res.Header.Get("Profile-Title")),
		skippedNodes: skipped,
	}, nil
}

func fetchSubscriptionWithPlan(ctx context.Context, source string, options SubscriptionFetchOptions, subUA string, totalTimeout time.Duration) ([]serverObj.ServerObj, subscriptionMetadata, SubscriptionFetchResult, error) {
	if err := configure.ValidateProxyMode(configure.ProxyMode(strings.TrimSpace(options.FetchMode)), true); err != nil {
		return nil, subscriptionMetadata{}, SubscriptionFetchResult{}, common.Coded("BAD_REQUEST", err, map[string]interface{}{"fetchMode": options.FetchMode})
	}
	setting := configure.GetSettingNotNil()
	mode := setting.ProxyModeWhenSubscribe
	if strings.TrimSpace(options.FetchMode) != "" {
		mode = configure.ProxyMode(strings.TrimSpace(options.FetchMode))
	}
	routes, err := buildFetchRoutes(mode, options.BypassProxy)
	if err != nil {
		return nil, subscriptionMetadata{}, SubscriptionFetchResult{}, err
	}
	if options.BypassProxy {
		host := options.Host
		if host == "" {
			host = subscriptionHost(source)
		}
		if options.SubscriptionID > 0 {
			log.Info("[Subscriptions] Consented direct download for subscription %d from %s", options.SubscriptionID, host)
		} else {
			log.Info("[Subscriptions] Consented direct download for manual import from %s", host)
		}
	}
	primaryUA, primaryPreset := resolveSubscriptionUserAgent(setting, subUA, options.UserAgent)
	autoRetryUA := setting.SubscriptionAutoRetryUA
	if totalTimeout <= 0 {
		totalTimeout = 30 * time.Second
	}

	var firstErr error
	var routeErrors []string
	var routeErrs []error
	host := subscriptionHost(source)

	for idx, route := range routes {
		if ctx.Err() != nil {
			return nil, subscriptionMetadata{}, SubscriptionFetchResult{}, ctx.Err()
		}
		client, err := clientForSubscriptionRoute(route)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			routeErrs = append(routeErrs, err)
			routeErrors = append(routeErrors, fmt.Sprintf("%s: %v", route, err))
			continue
		}
		attemptTimeout := totalTimeout
		if len(routes) > 1 && idx < len(routes)-1 {
			attemptTimeout = totalTimeout / 2
			if attemptTimeout > 15*time.Second {
				attemptTimeout = 15 * time.Second
			}
			if attemptTimeout < 10*time.Second && totalTimeout >= 10*time.Second {
				attemptTimeout = 10 * time.Second
			}
		}

		nodes, meta, err := resolveSubscriptionWithUA(ctx, source, client, primaryUA, attemptTimeout)
		if err == nil {
			res := SubscriptionFetchResult{
				Route:         route,
				FallbackUsed:  idx > 0,
				UserAgentUsed: primaryPreset,
				NodeCount:     len(nodes),
				SkippedNodes:  meta.skippedNodes,
			}
			if idx > 0 {
				log.Info("[Subscriptions] Fetched from %s via fallback route %s", host, route)
			}
			return nodes, meta, res, nil
		}

		// When Cloudflare/WAF rejects our default User-Agent with HTTP 403,
		// retry with compatible client User-Agents on the same route before
		// falling back to another route.
		var statusErr *httpStatusError
		if autoRetryUA && ctx.Err() == nil && errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusForbidden {
			for _, candidate := range fallbackUserAgents(primaryUA) {
				if ctx.Err() != nil {
					break
				}
				retryNodes, retryMeta, retryErr := resolveSubscriptionWithUA(ctx, source, client, candidate.header, attemptTimeout)
				if retryErr == nil {
					log.Info("[Subscriptions] Fetched from %s via route %s after 403 compatibility UA fallback (%s)", host, route, candidate.preset)
					return retryNodes, retryMeta, SubscriptionFetchResult{
						Route:          route,
						FallbackUsed:   idx > 0,
						UAFallbackUsed: true,
						UserAgentUsed:  candidate.preset,
						NodeCount:      len(retryNodes),
						SkippedNodes:   retryMeta.skippedNodes,
					}, nil
				}
				err = retryErr
				var retryStatus *httpStatusError
				if !errors.As(retryErr, &retryStatus) || retryStatus.StatusCode != http.StatusForbidden {
					break
				}
			}
		}

		if firstErr == nil {
			firstErr = err
		}
		routeErrs = append(routeErrs, err)
		detail := err.Error()
		var coded *common.CodedError
		if errors.As(err, &coded) {
			if d, ok := coded.Params["detail"].(string); ok && d != "" {
				detail = d
			}
		}
		routeErrors = append(routeErrors, fmt.Sprintf("%s: %s", route, detail))
	}

	if len(routes) <= 1 && firstErr != nil {
		return nil, subscriptionMetadata{}, SubscriptionFetchResult{}, firstErr
	}
	combined := strings.Join(routeErrors, "; ")
	return nil, subscriptionMetadata{}, SubscriptionFetchResult{}, common.Coded(
		"SUBSCRIPTION_FETCH_FAILED",
		&combinedRouteError{message: combined, errs: routeErrs},
		map[string]interface{}{
			"host":   host,
			"detail": combined,
		},
	)
}

var placeholderNodeKeywords = []string{
	"订阅已过期",
	"订阅过期",
	"订阅失效",
	"链接已过期",
	"链接过期",
	"链接失效",
	"请重新开启",
	"重新开启订阅",
	"请重新获取",
	"订阅已关闭",
	"订阅保护",
	"流量已用尽",
	"流量不足",
	"套餐已过期",
	"套餐到期",
	"账号已过期",
	"账户已过期",
	"请续费",
	"官网获取",
	"subscription expired",
	"link expired",
	"token expired",
	"traffic exhausted",
	"out of traffic",
	"plan expired",
	"please renew",
	"subscription disabled",
}

func isPlaceholderNoticeName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, kw := range placeholderNodeKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// checkSuspiciousSubscriptionUpdate catches common temporary-subscription
// failure responses that return HTTP 200 with 1–2 notice/expired placeholder
// nodes instead of HTTP 4xx, which would otherwise overwrite a valid server list.
func checkSuspiciousSubscriptionUpdate(oldServers []configure.ServerRaw, newNodes []serverObj.ServerObj) (suspicious bool, reason string, sampleNames []string) {
	if len(oldServers) == 0 || len(newNodes) == 0 {
		return false, "", nil
	}
	for i := 0; i < len(newNodes) && i < 3; i++ {
		name := strings.TrimSpace(newNodes[i].GetName())
		if name == "" {
			name = newNodes[i].GetHostname()
		}
		sampleNames = append(sampleNames, name)
	}
	placeholderCount := 0
	for _, node := range newNodes {
		if isPlaceholderNoticeName(node.GetName()) {
			placeholderCount++
		}
	}
	if placeholderCount == len(newNodes) {
		return true, "placeholder_nodes", sampleNames
	}
	if len(oldServers) >= 5 && len(newNodes) <= 2 && len(newNodes)*5 <= len(oldServers) {
		return true, "cliff_drop", sampleNames
	}
	return false, "", nil
}

func suspiciousUpdateError(oldCount, newCount int, reason string, sampleNames []string) error {
	return common.Coded(
		"SUBSCRIPTION_SUSPICIOUS_UPDATE",
		fmt.Errorf("update blocked to protect existing servers: node count dropped from %d to %d (%s)", oldCount, newCount, reason),
		map[string]interface{}{
			"oldCount":    oldCount,
			"newCount":    newCount,
			"reason":      reason,
			"sampleNames": sampleNames,
		},
	)
}
