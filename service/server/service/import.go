package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	url2 "net/url"
	"strings"
	"time"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/pkg/util/log"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/common/resolv"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/touch"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

func PluginManagerValidateLink(url string) bool {
	if pm := conf.GetEnvironmentConfig().PluginManager; pm != "" {
		_, err := serverObj.NewFromLink(serverObj.PluginManagerScheme, url)
		return err == nil
	} else {
		return false
	}
}

func subscriptionHost(source string) string {
	u, err := url2.Parse(source)
	if err != nil || u.Hostname() == "" {
		return "unknown host"
	}
	return u.Hostname()
}

// Import guesses whether url is a server link or a subscription address
// from its scheme. Callers that know which one they hold should use
// ImportServer or ImportSubscription instead; this wrapper only exists for
// clients that predate the "kind" field of POST /api/import.
func Import(url string, which *configure.NodeRef) (err error) {
	return ImportWithOptions(url, which, SubscriptionFetchOptions{})
}

// ImportWithOptions imports a link and applies options if it is a subscription.
func ImportWithOptions(url string, which *configure.NodeRef, options SubscriptionFetchOptions) (err error) {
	_, err = ImportWithOptionsDetailed(url, which, options)
	return err
}

// ImportWithOptionsDetailed imports a link and returns fetch metadata when importing a subscription.
func ImportWithOptionsDetailed(url string, which *configure.NodeRef, options SubscriptionFetchOptions) (*SubscriptionFetchResult, error) {
	log.Trace("Import: received url=%v, which=%+v", url, which)
	if strings.TrimSpace(options.Content) != "" {
		return ImportSubscriptionDetailed(url, options)
	}
	url = strings.TrimSpace(url)
	if lines := strings.Split(url, "\n"); len(lines) >= 2 || strings.HasPrefix(url, "{") {
		return nil, ImportServer(url, which)
	}
	// "http" and "https" are deliberately absent: a bare http(s) URL has
	// always meant a subscription here, and single HTTP proxy nodes are
	// written as http-proxy:// or https-proxy://.
	// "ssr" stays so an ssr:// link reaches the server importer, which
	// answers that ShadowsocksR is not supported instead of treating the
	// link as a subscription address.
	supportedPrefix := []string{"vmess", "vless", "ss", "ssr", "trojan", "trojan-go", "http-proxy",
		"https-proxy", "socks5", "http2", "juicity", "tuic", "hysteria", "hysteria2", "anytls",
		"shadowsocks", "shadowsocksr", "hy1", "hy2", "mcore", "mcp", "plugin", "wireguard"}
	for i := range supportedPrefix {
		supportedPrefix[i] += "://"
	}
	urlLower := strings.ToLower(url)
	if PluginManagerValidateLink(url) || common.HasAnyPrefix(urlLower, supportedPrefix) {
		return nil, ImportServer(url, which)
	}
	if isBareHttpProxyLink(url) {
		return nil, ImportServer(url, which)
	}
	return ImportSubscriptionDetailed(url, options)
}

// isBareHttpProxyLink recognises the one http(s) URL shape that cannot be a
// subscription address: credentials, a port, and nothing else. A subscription
// address always carries a path or a query, and never credentials. Clients
// that send "kind" never reach this guess.
func isBareHttpProxyLink(rawURL string) bool {
	u, err := url2.Parse(rawURL)
	if err != nil || u.User == nil || u.User.String() == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return false
	}
	if u.RawQuery != "" {
		return false
	}
	return u.Path == "" || u.Path == "/"
}

// ImportServer imports one server link, or several separated by newlines,
// or a JSON config. A non-nil which with ID > 0 replaces that server instead
// of appending.
func ImportServer(url string, which *configure.NodeRef) (err error) {
	resolv.CheckResolvConf()
	url = strings.TrimSpace(url)
	if lines := strings.Split(url, "\n"); len(lines) >= 2 || strings.HasPrefix(url, "{") {
		infos, _, err := ResolveByLines(url)
		if err != nil {
			return fmt.Errorf("failed to resolve addresses: %w", err)
		}
		if len(infos) == 0 {
			return nil
		}
		batch := make([]*configure.ServerRaw, len(infos))
		for i, info := range infos {
			batch[i] = &configure.ServerRaw{ServerObj: info}
		}
		if err = configure.AppendServers(batch); err != nil {
			return fmt.Errorf("failed to import %d servers: %w", len(batch), err)
		}
		return nil
	}
	{
		var obj serverObj.ServerObj
		obj, err = ResolveURL(url)
		if err != nil {
			log.Warn("Could not parse server link: %v", err)
			return
		}
		if which != nil && which.ID > 0 {
			// the request is to modify a server
			ind := which.ID - 1
			log.Info("Import: modifying server. ind=%v, which.ID=%v, which.TYPE=%v", ind, which.ID, which.TYPE)
			if which.TYPE != configure.ServerType {
				// Also support modifying subscription servers if the frontend allows it
				// but for now, we primarily care about ServerType
				if which.TYPE != configure.SubscriptionServerType {
					log.Warn("Import: unsupported touch type for modification: %v", which.TYPE)
					return fmt.Errorf("cannot edit an item of type %q; only server and subscriptionServer can be edited", which.TYPE)
				}
			}

			switch which.TYPE {
			case configure.ServerType:
				if ind < 0 || ind >= configure.GetLenServers() {
					log.Warn("Import: invalid server index: %v", ind)
					return common.Coded("SERVER_NOT_FOUND", fmt.Errorf("server #%d does not exist (there are %d servers); reload the page", which.ID, configure.GetLenServers()), map[string]interface{}{
						"id":    which.ID,
						"count": configure.GetLenServers(),
					})
				}
				if err = configure.SetServer(ind, &configure.ServerRaw{ServerObj: obj}); err != nil {
					log.Warn("Import: SetServer failed: %v", err)
					return
				}
			case configure.SubscriptionServerType:
				// a subscription node lives inside its subscription; update only that row
				// in place without rewriting sibling servers.
				if which.Sub < 0 || ind < 0 {
					log.Warn("Import: invalid subscription server index: sub=%v ind=%v", which.Sub, ind)
					return common.Coded("SUBSCRIPTION_SERVER_NOT_FOUND", fmt.Errorf("server #%d of subscription #%d does not exist; reload the page", which.ID, which.Sub+1), map[string]interface{}{
						"id":  which.ID,
						"sub": which.Sub + 1,
					})
				}
				if err = configure.SetSubscriptionServer(which.Sub, ind, &configure.ServerRaw{ServerObj: obj}); err != nil {
					if errors.Is(err, sql.ErrNoRows) {
						log.Warn("Import: invalid subscription server index: sub=%v ind=%v", which.Sub, ind)
						return common.Coded("SUBSCRIPTION_SERVER_NOT_FOUND", fmt.Errorf("server #%d of subscription #%d does not exist; reload the page", which.ID, which.Sub+1), map[string]interface{}{
							"id":  which.ID,
							"sub": which.Sub + 1,
						})
					}
					log.Warn("Import: SetSubscriptionServer failed: %v", err)
					return
				}
			}
			log.Info("Import: modified %v %v", which.TYPE, which.ID)
			ResetEgressCache()
			css := configure.GetConnectedServers()
			if css.Len() > 0 {
				for _, cs := range css.Get() {
					if which.TYPE == cs.TYPE && which.ID == cs.ID {
						log.Info("Import: updating connected v2ray config")
						if err = v2ray.UpdateV2RayConfig(); err != nil {
							log.Warn("Import: UpdateV2RayConfig failed: %v", err)
							return
						}
					}
				}
			}
		} else {
			// append a server
			log.Info("Import: appending a new server")
			err = configure.AppendServers([]*configure.ServerRaw{{ServerObj: obj}})
		}
	}
	return
}

func normalizeSubscriptionURL(raw string) string {
	source := strings.TrimSpace(raw)
	if source == "" {
		return ""
	}
	if u, err := url2.Parse(source); err == nil {
		switch strings.ToLower(u.Scheme) {
		case "sub":
			payload := source[len(u.Scheme)+3:]
			if decoded, e := common.Base64StdDecode(payload); e == nil {
				return decoded
			}
			if decoded, e := common.Base64URLDecode(payload); e == nil {
				return decoded
			}
		case "":
			u.Scheme = "http"
			return u.String()
		}
	}
	return source
}

func makeLocalSubscriptionAddress(remarks string) string {
	slug := strings.TrimSpace(remarks)
	slug = strings.Map(func(r rune) rune {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.':
			return r
		default:
			return '-'
		}
	}, slug)
	slug = strings.Trim(slug, "-.")
	if slug == "" {
		slug = "offline"
	}
	return fmt.Sprintf("%s://%s-%d", configure.LocalSubscriptionScheme, slug, time.Now().UnixNano())
}

// ImportSubscription fetches url (or the base64 payload of a sub:// link),
// parses the server list it returns and stores it as a new subscription.
func ImportSubscription(url string) (err error) {
	return ImportSubscriptionWithOptions(url, SubscriptionFetchOptions{})
}

// ImportSubscriptionWithOptions imports a subscription with one-shot download options.
func ImportSubscriptionWithOptions(url string, options SubscriptionFetchOptions) (err error) {
	_, err = ImportSubscriptionDetailed(url, options)
	return err
}

// ImportSubscriptionDetailed imports a subscription (remote URL or offline file/text)
// and returns fetch details.
func ImportSubscriptionDetailed(url string, options SubscriptionFetchOptions) (*SubscriptionFetchResult, error) {
	if err := configure.ValidateProxyMode(configure.ProxyMode(strings.TrimSpace(options.FetchMode)), true); err != nil {
		return nil, common.Coded("BAD_REQUEST", err, map[string]interface{}{"fetchMode": options.FetchMode})
	}
	if err := configure.ValidateSubscriptionUserAgent(options.UserAgent); err != nil {
		return nil, err
	}
	resolv.CheckResolvConf()
	url = strings.TrimSpace(url)

	var source string
	var infos []serverObj.ServerObj
	var meta subscriptionMetadata
	var result SubscriptionFetchResult
	var err error
	savedUA := strings.TrimSpace(options.UserAgent)

	if strings.TrimSpace(options.Content) != "" {
		var status string
		var skipped int
		infos, status, skipped, err = parseSubscriptionRawBytesWithSkipped([]byte(options.Content))
		if err != nil {
			return nil, err
		}
		meta = subscriptionMetadata{info: status, skippedNodes: skipped}
		if url != "" {
			source = normalizeSubscriptionURL(url)
		} else {
			source = makeLocalSubscriptionAddress(options.Remarks)
		}
		result = SubscriptionFetchResult{
			Route:        "offline",
			NodeCount:    len(infos),
			SkippedNodes: skipped,
		}
	} else {
		source = url
		if u, parseErr := url2.Parse(source); parseErr == nil {
			switch strings.ToLower(u.Scheme) {
			case "sub":
				// strip the "sub://" (case-insensitive) scheme, then base64 decode
				// the payload
				payload := source[len(u.Scheme)+3:]
				var e error
				if source, e = common.Base64StdDecode(payload); e != nil {
					if source, e = common.Base64URLDecode(payload); e != nil {
						err := fmt.Errorf("sub:// link payload is not valid base64; expected sub://BASE64(subscription URL)")
						return nil, common.Coded("SUBSCRIPTION_FETCH_FAILED", err, map[string]interface{}{
							"host":   "unknown host",
							"detail": err.Error(),
						})
					}
				}
			case "":
				u.Scheme = "http"
				source = u.String()
			}
		}
		fetchOpts := options
		fetchOpts.Host = subscriptionHost(source)
		infos, meta, result, err = fetchSubscriptionWithPlan(context.Background(), source, fetchOpts, "", 90*time.Second)
		if err != nil {
			return nil, fmt.Errorf("could not fetch subscription from %s: %w", subscriptionHost(source), err)
		}
		// Remember the working compatibility UA preset when the default UA hit 403
		// so subsequent updates succeed on the first request without another 403.
		if savedUA == "" && result.UAFallbackUsed && result.UserAgentUsed != "" && result.UserAgentUsed != configure.SubscriptionUADefault && result.UserAgentUsed != "custom" {
			savedUA = result.UserAgentUsed
		}
	}

	// info to serverRawV2
	servers := make([]configure.ServerRaw, len(infos))
	for i, v := range infos {
		servers[i] = configure.ServerRaw{ServerObj: v}
	}

	// Deduplicate identical share links while preserving distinct servers that
	// happen to use the same protocol and endpoint.
	seen := make(map[string]struct{})
	uniqueServers := make([]configure.ServerRaw, 0, len(servers))
	for _, s := range servers {
		key := s.ServerObj.ExportToURL()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		uniqueServers = append(uniqueServers, s)
	}
	result.NodeCount = len(uniqueServers)
	err = configure.AppendSubscriptions([]*configure.SubscriptionRaw{{
		Address:      source,
		Remarks:      strings.TrimSpace(options.Remarks),
		Status:       string(touch.NewUpdateStatus()),
		Servers:      uniqueServers,
		Info:         meta.info,
		ProfileTitle: meta.profileTitle,
		UserAgent:    savedUA,
		Temporary:    options.Temporary,
	}})
	if err != nil {
		return nil, err
	}
	return &result, nil
}
