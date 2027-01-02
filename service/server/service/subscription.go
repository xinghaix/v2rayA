package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	jsoniter "github.com/json-iterator/go"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/common/httpClient"
	"github.com/v2rayA/v2rayA/common/resolv"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/ipforward"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/serverObj/clash"
	"github.com/v2rayA/v2rayA/kernel/touch"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

type SIP008 struct {
	Version        int    `json:"version"`
	Username       string `json:"username"`
	UserUUID       string `json:"user_uuid"`
	BytesUsed      uint64 `json:"bytes_used"`
	BytesRemaining uint64 `json:"bytes_remaining"`
	Servers        []struct {
		Server     string `json:"server"`
		ServerPort int    `json:"server_port"`
		Password   string `json:"password"`
		Method     string `json:"method"`
		Plugin     string `json:"plugin"`
		PluginOpts string `json:"plugin_opts"`
		Remarks    string `json:"remarks"`
		ID         string `json:"id"`
	} `json:"servers"`
}

var directSubscriptionClient = func() *http.Client {
	return httpClient.DirectSubscriptionClient(v2ray.IsTransparentOn(configure.GetSettingNotNil()))
}

const maxSubscriptionDocumentSize int64 = 32 << 20

func readSubscriptionBody(resp *http.Response) ([]byte, error) {
	if resp.ContentLength > maxSubscriptionDocumentSize {
		return nil, fmt.Errorf("subscription document exceeds the 32 MiB limit")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionDocumentSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxSubscriptionDocumentSize {
		return nil, fmt.Errorf("subscription document exceeds the 32 MiB limit")
	}
	return b, nil
}

func resolveSIP008(raw string) (infos []serverObj.ServerObj, sip SIP008, skipped int, err error) {
	err = jsoniter.Unmarshal([]byte(raw), &sip)
	if err != nil {
		return nil, SIP008{}, 0, err
	}
	for i, server := range sip.Servers {
		if strings.TrimSpace(server.Server) == "" || server.ServerPort <= 0 || server.ServerPort > 65535 {
			log.Warn("resolveSIP008: skipping invalid server #%d (%q): missing host or invalid port %d", i+1, server.Remarks, server.ServerPort)
			skipped++
			continue
		}
		rawQuery := url.Values{}
		if server.Plugin != "" {
			// SIP008's "plugin" is the plugin name and "plugin_opts" its options;
			// combine them into the ss:// "plugin=name;opts" parameter.
			plugin := server.Plugin
			if server.PluginOpts != "" {
				plugin += ";" + server.PluginOpts
			}
			rawQuery.Set("plugin", plugin)
		}
		u := url.URL{
			Scheme:   "ss",
			User:     url.UserPassword(server.Method, server.Password),
			Host:     net.JoinHostPort(server.Server, strconv.Itoa(server.ServerPort)),
			RawQuery: rawQuery.Encode(),
			Fragment: server.Remarks,
		}
		obj, parseErr := serverObj.NewFromLink("shadowsocks", u.String())
		if parseErr != nil {
			log.Warn("resolveSIP008: skipping malformed server #%d (%q): %v", i+1, server.Remarks, parseErr)
			skipped++
			continue
		}
		infos = append(infos, obj)
	}
	if len(sip.Servers) > 0 && len(infos) == 0 {
		return nil, SIP008{}, skipped, fmt.Errorf("no valid shadowsocks server found in SIP008 document")
	}
	return infos, sip, skipped, nil
}

func resolveByLines(raw string) (infos []serverObj.ServerObj, status string, err error) {
	infos, status, _, err = resolveByLinesWithSkipped(raw)
	return infos, status, err
}

func resolveByLinesWithSkipped(raw string) (infos []serverObj.ServerObj, status string, skipped int, err error) {
	// Split raw
	rows := strings.Split(strings.TrimSpace(raw), "\n")
	// Parse
	infos = make([]serverObj.ServerObj, 0)
	for _, row := range rows {
		trimmed := strings.TrimSpace(row)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "STATUS=") {
			status = strings.TrimPrefix(trimmed, "STATUS=")
			continue
		}
		var data serverObj.ServerObj
		data, err = ResolveURL(trimmed)
		if err != nil {
			if !errors.Is(err, EmptyAddressErr) {
				log.Warn("resolveByLines: %v: %v", err, trimmed)
				skipped++
			}
			err = nil
			continue
		}
		infos = append(infos, data)
	}
	return infos, status, skipped, nil
}

type SubscriptionUserInfo struct {
	Upload   int64
	Download int64
	Total    int64
	Expire   time.Time
}

// Known reports whether the provider sent any usage field at all.
func (sui *SubscriptionUserInfo) Known() bool {
	return sui.Download != -1 || sui.Upload != -1 || sui.Total != -1 || !sui.Expire.IsZero()
}

// String renders the usage the way the node list shows it: what is used of
// what is available, and the day it expires. It used to list every raw
// field ("download: 0 GB; upload: 0 GB; total: 107 GB; expire: 2026-10-04
// 18:59 UTC") in integer GB next to the provider's own text in GiB.
func (sui *SubscriptionUserInfo) String() string {
	const gib = 1024 * 1024 * 1024
	var outputs []string
	if sui.Download != -1 || sui.Upload != -1 {
		used := float64(max(sui.Download, 0)+max(sui.Upload, 0)) / gib
		if sui.Total > 0 {
			outputs = append(outputs, fmt.Sprintf("Used %.2f GiB / %.2f GiB", used, float64(sui.Total)/gib))
		} else {
			outputs = append(outputs, fmt.Sprintf("Used %.2f GiB", used))
		}
	} else if sui.Total > 0 {
		outputs = append(outputs, fmt.Sprintf("Total %.2f GiB", float64(sui.Total)/gib))
	}
	if !sui.Expire.IsZero() {
		outputs = append(outputs, "Expires "+sui.Expire.Local().Format("2006-01-02"))
	}
	return strings.Join(outputs, " · ")
}

func parseSubscriptionUserInfo(str string) SubscriptionUserInfo {
	fields := strings.Split(str, ";")
	sui := SubscriptionUserInfo{
		Upload:   -1,
		Download: -1,
		Total:    -1,
		Expire:   time.Time{},
	}
	for _, field := range fields {
		field = strings.TrimSpace(field)
		kv := strings.SplitN(field, "=", 2)
		if len(kv) < 2 {
			continue
		}
		v, e := strconv.ParseInt(kv[1], 10, 64)
		if e != nil {
			continue
		}
		switch kv[0] {
		case "upload":
			sui.Upload = v
		case "download":
			sui.Download = v
		case "total":
			sui.Total = v
		case "expire":
			sui.Expire = time.Unix(v, 0).UTC()
		}
	}
	return sui
}
func trapBOM(fileBytes []byte) []byte {
	trimmedBytes := bytes.Trim(fileBytes, "\xef\xbb\xbf")
	return trimmedBytes
}

type subscriptionMetadata struct {
	info         string
	profileTitle string
	skippedNodes int
}

func parseProfileTitle(value string) string {
	value = strings.TrimSpace(value)
	if encoded, ok := strings.CutPrefix(value, "base64:"); ok {
		decoded, err := common.Base64StdDecode(encoded)
		if err != nil {
			return ""
		}
		value = strings.TrimSpace(decoded)
	}
	if !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return ""
	}
	return value
}

func ResolveSubscriptionWithClient(source string, client *http.Client) (infos []serverObj.ServerObj, status string, err error) {
	nodes, meta, err := resolveSubscriptionWithContext(context.Background(), source, client)
	return nodes, meta.info, err
}

func resolveSubscriptionWithContext(ctx context.Context, source string, client *http.Client) (infos []serverObj.ServerObj, meta subscriptionMetadata, err error) {
	return resolveSubscriptionWithUA(ctx, source, client, "", 0)
}

func ResolveByLines(raw string) (infos []serverObj.ServerObj, status string, err error) {
	infos, status, _, err = ResolveByLinesWithSkipped(raw)
	return infos, status, err
}

func ResolveByLinesWithSkipped(raw string) (infos []serverObj.ServerObj, status string, skipped int, err error) {
	var sip SIP008
	if infos, sip, skipped, err = resolveSIP008(raw); err == nil {
		status = getDataUsageStatus(sip.BytesUsed, sip.BytesRemaining)
	} else if clashInfos, clashSkipped, ok, clashErr := clash.ResolveWithSkipped(raw); ok {
		// a Clash config is never a link list; parsing it line by line
		// would only pick up stray URLs from its rules
		infos, skipped, err = clashInfos, clashSkipped, clashErr
	} else {
		infos, status, skipped, err = resolveByLinesWithSkipped(raw)
	}
	return infos, status, skipped, err
}

func getDataUsageStatus(bytesUsed, bytesRemaining uint64) (status string) {
	if bytesUsed != 0 {
		status = fmt.Sprintf("Used: %.2f GiB", float64(bytesUsed)/1024/1024/1024)
		if bytesRemaining != 0 {
			status += fmt.Sprintf(" | Remaining: %.2f GiB", float64(bytesRemaining)/1024/1024/1024)
		}
	}
	return
}

// SubscriptionFetchOptions controls routing, compatibility, and safety for one
// subscription import or update.
type SubscriptionFetchOptions struct {
	// BypassProxy uses a direct client without changing the saved download route.
	// It is a one-request user consent: callers must only set it after the user
	// confirmed a direct download (the GUI asks when the proxy route is
	// unavailable), and the server does not verify that itself. The flag only
	// selects the direct route the user could also choose in settings.
	BypassProxy bool
	// SubscriptionID is the 1-based subscription ID shown to the user, used for
	// logging consented bypasses. It is 0 for manual imports, which have no ID yet.
	SubscriptionID int
	// Host is the subscription host for logging; the full address is never logged.
	Host string
	// FetchMode overrides the global ProxyModeWhenSubscribe for this request
	// ("auto_proxy", "auto_direct", "proxy", "direct", "pac").
	FetchMode string
	// UserAgent overrides the resolved User-Agent preset or literal value.
	UserAgent string
	// UserAgentSet distinguishes an explicit empty UserAgent ("follow global")
	// from an omitted field so callers can clear a saved per-subscription UA.
	UserAgentSet bool
	// ForceOverwrite bypasses the suspicious placeholder/cliff-drop guard.
	ForceOverwrite bool
	// Content supplies offline Clash YAML / Base64 / SIP008 / link lines
	// directly instead of fetching over HTTP.
	Content string
	// Address optionally replaces the stored subscription URL atomically on
	// successful update.
	Address string
	// Remarks optionally names a newly imported subscription.
	Remarks string
	// Temporary marks a newly imported subscription as a short-lived link.
	Temporary bool
}

func UpdateSubscription(index int, disconnectIfNecessary bool) (err error) {
	return UpdateSubscriptionWithOptions(index, disconnectIfNecessary, SubscriptionFetchOptions{})
}

// UpdateSubscriptionWithOptions updates a subscription with one-shot download options.
func UpdateSubscriptionWithOptions(index int, disconnectIfNecessary bool, options SubscriptionFetchOptions) (err error) {
	_, err = UpdateSubscriptionDetailed(index, disconnectIfNecessary, options)
	return err
}

func subscriptionDisabledError(index int) error {
	return common.Coded("SUBSCRIPTION_DISABLED", fmt.Errorf("subscription #%d is disabled; enable it first", index+1), map[string]interface{}{"id": index + 1})
}

var (
	subUpdateInFlightMu sync.Mutex
	subUpdateInFlight   = map[int64]struct{}{}
)

func acquireSubscriptionUpdateSlot(databaseID int64) (func(), bool) {
	if databaseID <= 0 {
		return func() {}, true
	}
	subUpdateInFlightMu.Lock()
	defer subUpdateInFlightMu.Unlock()
	if _, busy := subUpdateInFlight[databaseID]; busy {
		return nil, false
	}
	subUpdateInFlight[databaseID] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			subUpdateInFlightMu.Lock()
			delete(subUpdateInFlight, databaseID)
			subUpdateInFlightMu.Unlock()
		})
	}, true
}

// PreparedSubscriptionUpdate captures immutable metadata for a single
// subscription fetch so HTTP I/O can execute outside the global mutation lock
// without blocking other subscriptions.
type PreparedSubscriptionUpdate struct {
	Index           int
	DatabaseID      int64
	OriginalAddress string
	Address         string
	ReplaceAddr     string
	UserAgent       string
	ProfileTitle    string
	Options         SubscriptionFetchOptions
	release         func()
}

// Release frees the per-subscription in-flight slot. Safe to call multiple times.
func (p *PreparedSubscriptionUpdate) Release() {
	if p != nil && p.release != nil {
		p.release()
	}
}

// PrepareSubscriptionUpdate validates the target subscription and reserves a
// per-subscription in-flight update slot without blocking other subscriptions.
func PrepareSubscriptionUpdate(index int, options SubscriptionFetchOptions) (*PreparedSubscriptionUpdate, error) {
	if err := configure.ValidateProxyMode(configure.ProxyMode(strings.TrimSpace(options.FetchMode)), true); err != nil {
		return nil, common.Coded("BAD_REQUEST", err, map[string]interface{}{"fetchMode": options.FetchMode})
	}
	subscription := configure.GetSubscription(index)
	if subscription == nil {
		return nil, common.Coded("SUBSCRIPTION_NOT_FOUND", fmt.Errorf("subscription #%d no longer exists; reload the page", index+1), map[string]interface{}{"id": index + 1})
	}
	if subscription.Disabled {
		return nil, subscriptionDisabledError(index)
	}
	if err := configure.ValidateSubscriptionUserAgent(options.UserAgent); err != nil {
		return nil, err
	}
	replaceAddr := strings.TrimSpace(options.Address)
	addr := subscription.Address
	if replaceAddr != "" {
		addr = normalizeSubscriptionURL(replaceAddr)
	}
	if strings.TrimSpace(options.Content) == "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(addr)), configure.LocalSubscriptionScheme+"://") {
		return nil, common.Coded("SUBSCRIPTION_LOCAL_ONLY", fmt.Errorf("local subscription has no remote URL; update it from a local file/text or set a subscription URL"), nil)
	}
	release, ok := acquireSubscriptionUpdateSlot(subscription.DatabaseID)
	if !ok {
		return nil, common.Coded("REQUEST_IN_PROGRESS", fmt.Errorf("subscription #%d is already being updated", index+1), map[string]interface{}{"id": index + 1})
	}
	effectiveSubUA := subscription.UserAgent
	if options.UserAgentSet {
		effectiveSubUA = ""
	}
	return &PreparedSubscriptionUpdate{
		Index:           index,
		DatabaseID:      subscription.DatabaseID,
		OriginalAddress: subscription.Address,
		Address:         addr,
		ReplaceAddr:     replaceAddr,
		UserAgent:       effectiveSubUA,
		ProfileTitle:    subscription.ProfileTitle,
		Options:         options,
		release:         release,
	}, nil
}

// FetchPreparedSubscription performs network or offline parsing for one
// prepared subscription update without holding the global mutation lock.
func FetchPreparedSubscription(ctx context.Context, plan *PreparedSubscriptionUpdate) ([]serverObj.ServerObj, subscriptionMetadata, SubscriptionFetchResult, error) {
	if strings.TrimSpace(plan.Options.Content) != "" {
		infos, status, skipped, err := parseSubscriptionRawBytesWithSkipped([]byte(plan.Options.Content))
		if err != nil {
			return nil, subscriptionMetadata{}, SubscriptionFetchResult{}, err
		}
		meta := subscriptionMetadata{
			info:         status,
			profileTitle: plan.ProfileTitle,
			skippedNodes: skipped,
		}
		result := SubscriptionFetchResult{
			Route:        "offline",
			NodeCount:    len(infos),
			SkippedNodes: skipped,
		}
		return infos, meta, result, nil
	}

	resolv.CheckResolvConf()
	fetchOpts := plan.Options
	fetchOpts.SubscriptionID = plan.Index + 1
	fetchOpts.Host = subscriptionHost(plan.Address)
	infos, meta, result, err := fetchSubscriptionWithPlan(ctx, plan.Address, fetchOpts, plan.UserAgent, 30*time.Second)
	if err != nil {
		log.Warn("Subscription fetch failed: %v", err)
		if shouldRecordPreparedFetchError(plan) {
			configure.SetSubscriptionRuntimeError(plan.DatabaseID, err.Error())
		}
		return nil, subscriptionMetadata{}, SubscriptionFetchResult{}, fmt.Errorf("could not fetch subscription from %s: %w", subscriptionHost(plan.Address), err)
	}
	return infos, meta, result, nil
}

func shouldRecordPreparedFetchError(plan *PreparedSubscriptionUpdate) bool {
	if plan == nil || plan.DatabaseID <= 0 {
		return false
	}
	_, cur := findSubscriptionByDatabaseID(plan.DatabaseID)
	if cur == nil || cur.Disabled {
		return false
	}
	if plan.OriginalAddress != "" && cur.Address != plan.OriginalAddress {
		return false
	}
	return true
}

// CommitSubscriptionUpdate applies a fetched subscription update under the
// caller's mutation lock, resolving the current subscription by DatabaseID so
// concurrent mutations to other subscriptions cannot misdirect the write.
func CommitSubscriptionUpdate(plan *PreparedSubscriptionUpdate, subscriptionInfos []serverObj.ServerObj, meta subscriptionMetadata, result SubscriptionFetchResult, disconnectIfNecessary bool) (*SubscriptionFetchResult, error) {
	index := plan.Index
	var subscription *configure.SubscriptionRaw
	if plan.DatabaseID > 0 {
		index, subscription = findSubscriptionByDatabaseID(plan.DatabaseID)
	} else {
		subscription = configure.GetSubscription(index)
	}
	if subscription == nil {
		return nil, common.Coded("SUBSCRIPTION_NOT_FOUND", fmt.Errorf("subscription #%d no longer exists; reload the page", plan.Index+1), map[string]interface{}{"id": plan.Index + 1})
	}
	if subscription.Disabled {
		return nil, subscriptionDisabledError(index)
	}
	if plan.OriginalAddress != "" && subscription.Address != plan.OriginalAddress {
		return nil, common.Coded("SUBSCRIPTION_CHANGED", fmt.Errorf("subscription #%d source changed while updating; retry the update", index+1), map[string]interface{}{"id": index + 1})
	}

	result.PrevNodeCount = len(subscription.Servers)
	if !plan.Options.ForceOverwrite {
		if suspicious, reason, samples := checkSuspiciousSubscriptionUpdate(subscription.Servers, subscriptionInfos); suspicious {
			guardErr := suspiciousUpdateError(len(subscription.Servers), len(subscriptionInfos), reason, samples)
			configure.SetSubscriptionRuntimeError(subscription.DatabaseID, guardErr.Error())
			return nil, guardErr
		}
	}

	// Keep subscription immutable as the pre-update state for rollback and snapshots;
	// apply replacement URL/UA changes only onto the candidate nextBase.
	nextBase := *subscription
	if plan.ReplaceAddr != "" {
		nextBase.Address = normalizeSubscriptionURL(plan.ReplaceAddr)
		if meta.profileTitle == "" && nextBase.Address != subscription.Address {
			nextBase.ProfileTitle = ""
		}
	}
	if plan.Options.UserAgentSet {
		nextBase.UserAgent = strings.TrimSpace(plan.Options.UserAgent)
	} else if strings.TrimSpace(plan.Options.UserAgent) != "" {
		nextBase.UserAgent = strings.TrimSpace(plan.Options.UserAgent)
	}
	if nextBase.UserAgent == "" && result.UAFallbackUsed && result.UserAgentUsed != "" && result.UserAgentUsed != configure.SubscriptionUADefault && result.UserAgentUsed != "custom" {
		nextBase.UserAgent = result.UserAgentUsed
	}
	if err := storeSubscriptionUpdateWithBase(index, subscription, &nextBase, subscriptionInfos, meta, disconnectIfNecessary); err != nil {
		return nil, err
	}
	pinCtx, pinCancel := context.WithTimeout(context.Background(), 6*time.Second)
	pinChanged := RefreshConnectedSubscriptionCertPins(pinCtx, index)
	pinCancel()
	if pinChanged && v2ray.ProcessManager.Running() {
		if err := v2ray.UpdateV2RayConfig(); err != nil {
			log.Warn("[Subscriptions] updated cert pins for subscription %d, but core reload failed: %v", index+1, err)
		}
	}
	if nextBase.AutoSelect {
		if updated := configure.GetSubscription(index); updated != nil {
			if err := autoSelectSubscriptionMembers(index, updated); err != nil {
				log.Warn("[Subscriptions] updated subscription %d, but autoSelect reconciliation failed: %v", index+1, err)
			}
		}
	}
	common.ReleaseIdleMemory()
	return &result, nil
}

// UpdateSubscriptionDetailed updates a subscription and reports how it was fetched.
func UpdateSubscriptionDetailed(index int, disconnectIfNecessary bool, options SubscriptionFetchOptions) (*SubscriptionFetchResult, error) {
	plan, err := PrepareSubscriptionUpdate(index, options)
	if err != nil {
		return nil, err
	}
	defer plan.Release()
	infos, meta, result, err := FetchPreparedSubscription(context.Background(), plan)
	if err != nil {
		return nil, err
	}
	return CommitSubscriptionUpdate(plan, infos, meta, result, disconnectIfNecessary)
}

func storeSubscriptionUpdate(index int, old *configure.SubscriptionRaw, nodes []serverObj.ServerObj, meta subscriptionMetadata, disconnect bool) error {
	return storeSubscriptionUpdateWithBase(index, old, old, nodes, meta, disconnect)
}

func storeSubscriptionUpdateWithBase(index int, old *configure.SubscriptionRaw, nextBase *configure.SubscriptionRaw, nodes []serverObj.ServerObj, meta subscriptionMetadata, disconnect bool) error {
	next := *nextBase
	next.Servers = make([]configure.ServerRaw, len(nodes))
	for i, node := range nodes {
		next.Servers[i].ServerObj = node
	}
	next.Status, next.Info = string(touch.NewUpdateStatus()), meta.info
	next.ProfileTitle = meta.profileTitle
	previous := configure.GetConnectedServers()
	affected := false
	updated := configure.NewNodeRefs(nil)
	previousRefs := previous.Get()
	mappedIDs := map[int]int{}
	exactMatches := map[int]bool{}
	exactClaimed := map[int]bool{}
	fallbackClaims := map[int]int{}
	seenRefIDs := map[int]bool{}
	var refIDs []int
	type endpointKey struct {
		protocol string
		hostname string
		port     int
	}
	oldServerURLs := make([]string, len(old.Servers))
	oldURLs := make(map[string]struct{}, len(old.Servers))
	oldEndpointCounts := make(map[endpointKey]int, len(old.Servers))
	for i, srv := range old.Servers {
		if srv.ServerObj == nil {
			continue
		}
		u := srv.ServerObj.ExportToURL()
		oldServerURLs[i] = u
		oldURLs[u] = struct{}{}
		oldEndpointCounts[endpointKey{
			protocol: srv.ServerObj.GetProtocol(),
			hostname: srv.ServerObj.GetHostname(),
			port:     srv.ServerObj.GetPort(),
		}]++
	}
	nodeURLs := make([]string, len(nodes))
	firstNodeIDByURL := make(map[string]int, len(nodes))
	for i, node := range nodes {
		if node == nil {
			continue
		}
		u := node.ExportToURL()
		nodeURLs[i] = u
		if _, exists := firstNodeIDByURL[u]; !exists {
			firstNodeIDByURL[u] = i + 1
		}
	}
	for _, ref := range previousRefs {
		if ref.TYPE != configure.SubscriptionServerType || ref.Sub != index || ref.ID <= 0 || ref.ID > len(old.Servers) {
			continue
		}
		if seenRefIDs[ref.ID] {
			continue
		}
		seenRefIDs[ref.ID] = true
		refIDs = append(refIDs, ref.ID)
		if old.Servers[ref.ID-1].ServerObj != nil {
			if id := firstNodeIDByURL[oldServerURLs[ref.ID-1]]; id != 0 {
				mappedIDs[ref.ID] = id
				exactMatches[ref.ID] = true
				exactClaimed[id] = true
			}
		}
	}
	for i, node := range nodes {
		if node == nil {
			continue
		}
		if _, unchanged := oldURLs[nodeURLs[i]]; unchanged {
			exactClaimed[i+1] = true
		}
	}
	for _, refID := range refIDs {
		if exactMatches[refID] {
			continue
		}
		oldObj := old.Servers[refID-1].ServerObj
		uniqueOldEndpoint := oldObj != nil && oldEndpointCounts[endpointKey{
			protocol: oldObj.GetProtocol(),
			hostname: oldObj.GetHostname(),
			port:     oldObj.GetPort(),
		}] == 1
		if id := fallbackMatchSubscriptionNode(oldObj, nodes, exactClaimed, uniqueOldEndpoint); id != 0 {
			mappedIDs[refID] = id
			fallbackClaims[id]++
		}
	}
	retainedIDs := map[int]int{}
	remappedLinksByOutbound := map[string]map[string]string{}
	for _, ref := range previousRefs {
		copy := *ref
		if ref.TYPE == configure.SubscriptionServerType && ref.Sub == index {
			if ref.ID <= 0 || ref.ID > len(old.Servers) {
				// Prune stale/out-of-range references instead of aborting the whole
				// subscription update or affecting other subscriptions.
				log.Warn("[Subscriptions] pruning stale connected server reference id=%d in subscription %d (len=%d)", ref.ID, index+1, len(old.Servers))
				affected = true
				continue
			}
			raw := old.Servers[ref.ID-1]
			copy.ID = mappedIDs[ref.ID]
			if !exactMatches[ref.ID] && fallbackClaims[copy.ID] > 1 {
				copy.ID = 0
			}
			if copy.ID == 0 {
				if disconnect {
					affected = true
					continue
				}
				copy.ID = retainedIDs[ref.ID]
				if copy.ID == 0 {
					next.Servers = append(next.Servers, raw)
					copy.ID = len(next.Servers)
					retainedIDs[ref.ID] = copy.ID
				}
			}
			oldURL := ""
			if raw.ServerObj != nil {
				oldURL = raw.ServerObj.ExportToURL()
			}
			newURL := ""
			if next.Servers[copy.ID-1].ServerObj != nil {
				newURL = next.Servers[copy.ID-1].ServerObj.ExportToURL()
			}
			if copy.ID != ref.ID || newURL != oldURL {
				affected = true
				if oldURL != "" && newURL != "" && oldURL != newURL {
					out := ref.Outbound
					if out == "" {
						out = configure.DefaultOutboundName
					}
					if remappedLinksByOutbound[out] == nil {
						remappedLinksByOutbound[out] = map[string]string{}
					}
					remappedLinksByOutbound[out][oldURL] = newURL
				}
			}
		}
		updated.Add(copy)
	}
	if !affected {
		if err := configure.SetSubscriptionAndConnects(index, &next, updated); err != nil {
			return err
		}
		ResetEgressCache()
		recordSuccessfulSubscriptionUpdate(old)
		return nil
	}
	previousSettings := map[string]configure.OutboundSetting{}
	previousSticky := map[string]string{}
	restoreOutboundRefs := func() {
		for outbound, st := range previousSettings {
			_ = configure.SetOutboundSetting(outbound, st)
		}
		for outbound, link := range previousSticky {
			_ = configure.SetOutboundStickyNode(outbound, link)
		}
	}
	for outbound, remapped := range remappedLinksByOutbound {
		st := configure.GetOutboundSetting(outbound)
		changed := false
		if nextURL, ok := remapped[st.Selected]; ok {
			if _, saved := previousSettings[outbound]; !saved {
				previousSettings[outbound] = st
			}
			st.Selected = nextURL
			changed = true
		}
		if st.StickyFailover != nil && st.StickyFailover.PreferredNode != "" {
			if nextURL, ok := remapped[st.StickyFailover.PreferredNode]; ok {
				if _, saved := previousSettings[outbound]; !saved {
					previousSettings[outbound] = st
				}
				sfCopy := *st.StickyFailover
				sfCopy.PreferredNode = nextURL
				st.StickyFailover = &sfCopy
				changed = true
			}
		}
		if changed {
			_ = configure.SetOutboundSetting(outbound, st)
		}
		if sticky := configure.GetOutboundStickyNode(outbound); sticky != "" {
			if nextURL, ok := remapped[sticky]; ok {
				previousSticky[outbound] = sticky
				_ = configure.SetOutboundStickyNode(outbound, nextURL)
			}
		}
	}
	if err := configure.SetSubscriptionAndConnects(index, &next, updated); err != nil {
		restoreOutboundRefs()
		return err
	}
	if v2ray.ProcessManager.Running() {
		if err := v2ray.UpdateV2RayConfig(); err != nil {
			if rbErr := configure.SetSubscriptionAndConnects(index, old, previous); rbErr != nil {
				log.Warn("[Subscriptions] failed to rollback subscription %d in DB: %v", index+1, rbErr)
			}
			restoreOutboundRefs()
			if rbCoreErr := v2ray.UpdateV2RayConfig(); rbCoreErr != nil {
				log.Warn("[Subscriptions] failed to restore running core after rollback of subscription %d: %v", index+1, rbCoreErr)
			}
			applyErr := subscriptionCoreApplyError(err)
			configure.SetSubscriptionRuntimeError(old.DatabaseID, applyErr.Error())
			return applyErr
		}
	}
	ResetEgressCache()
	recordSuccessfulSubscriptionUpdate(old)
	return nil
}

func recordSuccessfulSubscriptionUpdate(old *configure.SubscriptionRaw) {
	if old == nil {
		return
	}
	configure.ClearSubscriptionRuntimeError(old.DatabaseID)
	if len(old.Servers) > 0 && old.DatabaseID > 0 {
		if err := configure.SaveSubscriptionSnapshot(old, db.DefaultMaxSubscriptionSnapshots); err != nil {
			log.Warn("[Subscriptions] failed to save snapshot for subscription %d: %v", old.DatabaseID, err)
		}
	}
}

func ListSubscriptionSnapshots(index int) ([]configure.SubscriptionSnapshotMeta, error) {
	sub := configure.GetSubscription(index)
	if sub == nil {
		return nil, common.Coded("SUBSCRIPTION_NOT_FOUND", fmt.Errorf("subscription #%d does not exist; reload the page", index+1), map[string]interface{}{"id": index + 1})
	}
	return configure.ListSubscriptionSnapshots(sub.DatabaseID)
}

func RollbackSubscription(index int, snapshotID int64) (*SubscriptionFetchResult, error) {
	sub := configure.GetSubscription(index)
	if sub == nil {
		return nil, common.Coded("SUBSCRIPTION_NOT_FOUND", fmt.Errorf("subscription #%d no longer exists; reload the page", index+1), map[string]interface{}{"id": index + 1})
	}
	if sub.Disabled {
		return nil, subscriptionDisabledError(index)
	}
	snap, err := configure.GetSubscriptionSnapshot(sub.DatabaseID, snapshotID)
	if err != nil {
		return nil, err
	}
	if snap == nil || len(snap.Servers) == 0 {
		return nil, common.Coded("SUBSCRIPTION_SNAPSHOT_NOT_FOUND", fmt.Errorf("no snapshot available to restore"), nil)
	}
	nodes := make([]serverObj.ServerObj, 0, len(snap.Servers))
	for _, sr := range snap.Servers {
		if sr.ServerObj != nil {
			nodes = append(nodes, sr.ServerObj)
		}
	}
	if len(nodes) == 0 {
		return nil, common.Coded("SUBSCRIPTION_SNAPSHOT_NOT_FOUND", fmt.Errorf("snapshot contains no valid servers"), nil)
	}
	prevCount := len(sub.Servers)
	meta := subscriptionMetadata{info: snap.Info, profileTitle: snap.ProfileTitle}
	if err := storeSubscriptionUpdate(index, sub, nodes, meta, false); err != nil {
		return nil, err
	}
	pinCtx, pinCancel := context.WithTimeout(context.Background(), 6*time.Second)
	pinChanged := RefreshConnectedSubscriptionCertPins(pinCtx, index)
	pinCancel()
	if pinChanged && v2ray.ProcessManager.Running() {
		if err := v2ray.UpdateV2RayConfig(); err != nil {
			log.Warn("[Subscriptions] rolled back subscription %d cert pins, but core reload failed: %v", index+1, err)
		}
	}
	if sub.AutoSelect {
		if updated := configure.GetSubscription(index); updated != nil {
			if err := autoSelectSubscriptionMembers(index, updated); err != nil {
				log.Warn("[Subscriptions] rolled back subscription %d, but autoSelect reconciliation failed: %v", index+1, err)
			}
		}
	}
	return &SubscriptionFetchResult{
		Route:         "snapshot",
		NodeCount:     len(nodes),
		PrevNodeCount: prevCount,
	}, nil
}

func subscriptionCoreApplyError(err error) error {
	return fmt.Errorf("subscription stored, but the core could not apply it: %w", err)
}

func exactMatchSubscriptionNode(old serverObj.ServerObj, nodes []serverObj.ServerObj) int {
	if old == nil {
		return 0
	}
	oldURL := old.ExportToURL()
	for i, node := range nodes {
		if node.ExportToURL() == oldURL {
			return i + 1
		}
	}
	return 0
}

// Accept a renamed/rotated endpoint only when its match among unclaimed nodes
// is unambiguous. Two accounts on one relay endpoint are not interchangeable.
func fallbackMatchSubscriptionNode(old serverObj.ServerObj, nodes []serverObj.ServerObj, excluded map[int]bool, uniqueOldEndpoint bool) int {
	if old == nil {
		return 0
	}
	matchers := make([]func(serverObj.ServerObj) bool, 0, 3)
	if uniqueOldEndpoint {
		matchers = append(matchers, func(n serverObj.ServerObj) bool {
			return n.GetProtocol() == old.GetProtocol() && n.GetHostname() == old.GetHostname() && n.GetPort() == old.GetPort()
		})
	}
	matchers = append(matchers,
		func(n serverObj.ServerObj) bool {
			return old.GetName() != "" && n.GetName() == old.GetName() && n.GetProtocol() == old.GetProtocol()
		},
		func(n serverObj.ServerObj) bool {
			return old.GetName() != "" && n.GetName() == old.GetName()
		},
	)
	for _, match := range matchers {
		found := 0
		for i, node := range nodes {
			if excluded[i+1] {
				continue
			}
			if match(node) {
				if found != 0 {
					found = -1
					break
				}
				found = i + 1
			}
		}
		if found > 0 {
			return found
		}
	}
	return 0
}

func ModifySubscriptionRemark(subscription touch.Subscription) error {
	index := subscription.ID - 1
	raw := configure.GetSubscriptionMeta(index)
	if raw == nil {
		return common.Coded("SUBSCRIPTION_NOT_FOUND", fmt.Errorf("subscription #%d does not exist", subscription.ID), map[string]interface{}{"id": subscription.ID})
	}
	previous := *raw
	// Old clients omit the field, so empty means "keep the stored value".
	if subscription.NodeDns != "" && subscription.NodeDns != raw.NodeDns {
		nodeDns, err := v2ray.NormalizeNodeDNS(subscription.NodeDns, configure.GetSettingNotNil())
		if err != nil {
			return err
		}
		raw.NodeDns = nodeDns
	}
	mode := raw.UpdateMode
	if subscription.UpdateMode != nil {
		mode = *subscription.UpdateMode
	}
	regular, failure := raw.UpdateIntervalMinutes, raw.FailureIntervalMinutes
	if subscription.UpdateIntervalMinutes != nil {
		regular = *subscription.UpdateIntervalMinutes
	}
	if subscription.FailureIntervalMinutes != nil {
		failure = *subscription.FailureIntervalMinutes
	}
	if failure == 0 && mode != configure.SubscriptionUpdateIntervalFailsafe {
		failure = 1
	}
	switch mode {
	case configure.SubscriptionUpdateDisabled, configure.SubscriptionUpdateOnStart:
	case configure.SubscriptionUpdateAtInterval:
		if (subscription.UpdateMode != nil && subscription.UpdateIntervalMinutes == nil) || regular < 1 || regular > 525600 {
			return fmt.Errorf("update interval must be 1–525600 minutes")
		}
	case configure.SubscriptionUpdateIntervalFailsafe:
		if (subscription.UpdateMode != nil && (subscription.UpdateIntervalMinutes == nil || subscription.FailureIntervalMinutes == nil)) || regular < 1 || regular > 525600 || failure < 1 || failure > 525600 {
			return fmt.Errorf("regular and failure intervals must be 1–525600 minutes")
		}
	default:
		return fmt.Errorf("unknown subscription update mode %q", mode)
	}
	if raw.Address != subscription.Address {
		raw.ProfileTitle = ""
		configure.ClearSubscriptionRuntimeError(raw.DatabaseID)
	}
	if subscription.UserAgent != nil {
		ua := strings.TrimSpace(*subscription.UserAgent)
		if err := configure.ValidateSubscriptionUserAgent(ua); err != nil {
			return err
		}
		raw.UserAgent = ua
	}
	if subscription.Temporary != nil {
		raw.Temporary = *subscription.Temporary
	}
	if subscription.Disabled != nil {
		raw.Disabled = *subscription.Disabled
	}
	if subscription.AutoPinCert != nil {
		autoPin := strings.TrimSpace(*subscription.AutoPinCert)
		if err := configure.ValidateSubscriptionAutoPin(autoPin); err != nil {
			return err
		}
		raw.AutoPinCert = autoPin
	}
	raw.Remarks, raw.Address = subscription.Remarks, subscription.Address
	raw.AutoSelect = subscription.AutoSelect
	raw.UpdateMode, raw.UpdateIntervalMinutes, raw.FailureIntervalMinutes = mode, regular, failure
	if subscription.AllowDirectRecovery != nil {
		raw.AllowDirectRecovery = *subscription.AllowDirectRecovery
	}

	disabling := !previous.Disabled && raw.Disabled
	enabling := previous.Disabled && !raw.Disabled

	if disabling {
		configure.ClearSubscriptionRuntimeError(raw.DatabaseID)
		previousConnects := configure.GetConnectedServers()
		updatedConnects := configure.NewNodeRefs(nil)
		removedLinksByOutbound := map[string]map[string]struct{}{}
		removedAny := false
		var prevServers []configure.ServerRaw
		loadedServers := false
		for _, ref := range previousConnects.Get() {
			if ref.TYPE == configure.SubscriptionServerType && ref.Sub == index {
				removedAny = true
				if !loadedServers {
					loadedServers = true
					if full := configure.GetSubscription(index); full != nil {
						prevServers = full.Servers
					}
				}
				if ref.ID > 0 && ref.ID <= len(prevServers) && prevServers[ref.ID-1].ServerObj != nil {
					out := ref.Outbound
					if out == "" {
						out = configure.DefaultOutboundName
					}
					if removedLinksByOutbound[out] == nil {
						removedLinksByOutbound[out] = map[string]struct{}{}
					}
					removedLinksByOutbound[out][prevServers[ref.ID-1].ServerObj.ExportToURL()] = struct{}{}
				}
				continue
			}
			copyRef := *ref
			updatedConnects.Add(copyRef)
		}
		previousSettings := map[string]configure.OutboundSetting{}
		previousSticky := map[string]string{}
		restoreSettingsAndSticky := func() {
			for outbound, st := range previousSettings {
				_ = configure.SetOutboundSetting(outbound, st)
			}
			for outbound, link := range previousSticky {
				_ = configure.SetOutboundStickyNode(outbound, link)
			}
		}
		for outbound, links := range removedLinksByOutbound {
			st := configure.GetOutboundSetting(outbound)
			changed := false
			if st.Selected != "" {
				if _, matched := links[st.Selected]; matched {
					if _, saved := previousSettings[outbound]; !saved {
						previousSettings[outbound] = st
					}
					st.Selected = ""
					changed = true
				}
			}
			if st.StickyFailover != nil && st.StickyFailover.PreferredNode != "" {
				if _, matched := links[st.StickyFailover.PreferredNode]; matched {
					if _, saved := previousSettings[outbound]; !saved {
						previousSettings[outbound] = st
					}
					sfCopy := *st.StickyFailover
					sfCopy.PreferredNode = ""
					st.StickyFailover = &sfCopy
					changed = true
				}
			}
			if changed {
				_ = configure.SetOutboundSetting(outbound, st)
			}
			if sticky := configure.GetOutboundStickyNode(outbound); sticky != "" {
				if _, matched := links[sticky]; matched {
					previousSticky[outbound] = sticky
					_ = configure.ClearOutboundStickyNode(outbound)
				}
			}
		}
		if err := configure.SetSubscriptionMetaAndConnects(index, raw, updatedConnects); err != nil {
			restoreSettingsAndSticky()
			return err
		}
		if removedAny && v2ray.ProcessManager.Running() {
			if err := v2ray.UpdateV2RayConfig(); err != nil {
				_ = configure.SetSubscriptionMetaAndConnects(index, &previous, previousConnects)
				restoreSettingsAndSticky()
				_ = v2ray.UpdateV2RayConfig()
				return subscriptionCoreApplyError(err)
			}
		}
		return nil
	}

	if enabling {
		if err := configure.SetSubscriptionMeta(index, raw); err != nil {
			return err
		}
		if raw.AutoSelect {
			if full := configure.GetSubscription(index); full != nil {
				if err := autoSelectSubscriptionMembers(index, full); err != nil {
					log.Warn("[Subscriptions] enabled subscription %d, but autoSelect failed: %v", subscription.ID, err)
				}
			}
		}
		return nil
	}

	if raw.Disabled || (raw.NodeDns == previous.NodeDns && raw.AutoPinCert == previous.AutoPinCert) {
		return configure.SetSubscriptionMeta(index, raw)
	}
	return ApplyCoreConfig(func() func() error {
		return func() error { return configure.SetSubscriptionMeta(index, &previous) }
	}, func() error { return configure.SetSubscriptionMeta(index, raw) })
}

func autoSelectSubscriptionMembers(index int, sub *configure.SubscriptionRaw) error {
	if sub == nil || sub.Disabled {
		return nil
	}
	const outbound = configure.DefaultOutboundName
	backup := configure.GetConnectedServersByOutbound(outbound)
	var existing []*configure.NodeRef
	if backup != nil {
		existing = backup.Get()
	}
	members := autoSelectMembers(index, sub, existing)
	if len(members) == len(existing) {
		return nil
	}
	return ReplaceOutboundConnections(outbound, members)
}

func subscriptionHTTPClient() (*http.Client, error) {
	// Do not use the automatic client: it silently selects a direct route
	// when the main core is stopped or transparent proxying is enabled.
	switch configure.GetSettingNotNil().ProxyModeWhenSubscribe {
	case configure.ProxyModeProxy:
		return httpClient.GetHttpClientWithv2rayAProxy()
	case configure.ProxyModePac:
		return httpClient.GetHttpClientWithv2rayAPac()
	default:
		return directSubscriptionClient(), nil
	}
}

func SelectServersFromSubscription(index int, shouldDisconnect bool) error {
	const outbound = "proxy"
	if shouldDisconnect {
		connections := configure.GetConnectedServersByOutbound(outbound)
		if connections == nil {
			return nil
		}
		remaining := make([]configure.NodeRef, 0, connections.Len())
		found := false
		for _, connected := range connections.Get() {
			if connected.TYPE == configure.SubscriptionServerType && connected.Sub == index {
				found = true
				continue
			}
			remaining = append(remaining, *connected)
		}
		if !found {
			return nil
		}
		return ReplaceOutboundConnections(outbound, remaining)
	}

	sub := configure.GetSubscription(index)
	if sub == nil {
		return common.Coded("SUBSCRIPTION_NOT_FOUND", fmt.Errorf("subscription #%d no longer exists", index+1), map[string]interface{}{"id": index + 1})
	}
	if sub.Disabled {
		return subscriptionDisabledError(index)
	}
	backup := configure.GetConnectedServersByOutbound(outbound)
	var existing []*configure.NodeRef
	if backup != nil {
		existing = backup.Get()
	}
	members := autoSelectMembers(index, sub, existing)
	if len(members) == len(existing) {
		return nil
	}
	if err := checkSupport(nil); err != nil {
		return err
	}
	if setting := GetSetting(); setting.IpForward != ipforward.IsIpForwardOn() {
		if err := ipforward.WriteIpForward(setting.IpForward); err != nil {
			log.Warn("[AutoSelect] %v", err)
		}
	}
	if err := ReplaceOutboundConnections(outbound, members); err != nil {
		return err
	}
	if !v2ray.ProcessManager.Running() {
		if err := v2ray.UpdateV2RayConfig(); err != nil {
			if backup != nil && backup.Len() > 0 {
				_ = configure.OverwriteConnects(backup)
			} else {
				_ = configure.ClearConnects(outbound)
			}
			return err
		}
	}
	return nil
}

func autoSelectMembers(index int, sub *configure.SubscriptionRaw, existing []*configure.NodeRef) []configure.NodeRef {
	members := make([]configure.NodeRef, 0, len(existing)+len(sub.Servers))
	seen := make(map[configure.NodeRef]struct{}, len(existing))
	for _, connected := range existing {
		ref := *connected
		members = append(members, ref)
		if ref.Outbound == "" {
			ref.Outbound = configure.DefaultOutboundName
		}
		seen[ref] = struct{}{}
	}
	for i, server := range sub.Servers {
		if server.ServerObj == nil {
			continue
		}
		if supported, _ := isSupportedObj(server.ServerObj); !supported {
			continue
		}
		ref := configure.NodeRef{TYPE: configure.SubscriptionServerType, ID: i + 1, Sub: index, Outbound: configure.DefaultOutboundName}
		if _, dup := seen[ref]; dup {
			continue
		}
		seen[ref] = struct{}{}
		members = append(members, ref)
	}
	return members
}

func subscriptionHTTPClientWithOptions(options SubscriptionFetchOptions) (*http.Client, error) {
	if options.BypassProxy {
		if options.SubscriptionID > 0 {
			log.Info("[Subscriptions] Consented direct download for subscription %d from %s", options.SubscriptionID, options.Host)
		} else {
			log.Info("[Subscriptions] Consented direct download for manual import from %s", options.Host)
		}
		return directSubscriptionClient(), nil
	}
	return subscriptionHTTPClient()
}
