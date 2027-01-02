package configure

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/tidwall/gjson"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

var (
	settingCache    atomic.Pointer[Setting]
	settingCacheGen atomic.Uint64

	// -1 = unknown, 0 = false, 1 = true
	hasAnyAccountsCache atomic.Int32
	accountCacheGen     atomic.Uint64
)

func init() {
	hasAnyAccountsCache.Store(-1)
	db.RegisterInvalidationHook(func(bucket, key string) {
		if bucket == "" || (bucket == "system" && (key == "" || key == "setting")) {
			settingCacheGen.Add(1)
			settingCache.Store(nil)
		}
		if bucket == "" || bucket == "accounts" {
			accountCacheGen.Add(1)
			hasAnyAccountsCache.Store(-1)
		}
	})
}

type HostState struct {
	TransparentType   TransparentType `json:"transparentType"`
	APIPort           int             `json:"apiPort"`
	TunAutoRoute      bool            `json:"tunAutoRoute"`
	TunTeardownScript string          `json:"tunTeardownScript"`
}

func GetHostState() (*HostState, error) {
	var state HostState
	found, err := getRecoveryState("hostState", &state)
	if err != nil || !found {
		return nil, err
	}
	return &state, nil
}

func SetHostState(state *HostState) error {
	if state == nil {
		return db.Delete("system", "hostState")
	}
	return db.Set("system", "hostState", state)
}

func GetSystemProxySnapshot(snapshot interface{}) (bool, error) {
	return getRecoveryState("systemProxySnapshot", snapshot)
}

func SetSystemProxySnapshot(snapshot interface{}) error {
	if snapshot == nil {
		return db.Delete("system", "systemProxySnapshot")
	}
	return db.Set("system", "systemProxySnapshot", snapshot)
}

func getRecoveryState(key string, value interface{}) (bool, error) {
	var raw string
	err := db.GetDB().QueryRow("SELECT value FROM system_config WHERE key = ?", "system:"+key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, jsoniter.Unmarshal([]byte(raw), value)
}

// isJSONFieldExists 检查原始 JSON 中是否存在指定字段。
// 用于在迁移场景中判断字段是否由旧配置显式设置。
func isJSONFieldExists(raw []byte, field string) bool {
	return gjson.GetBytes(raw, field).Exists()
}

type Configure struct {
	Servers             []*ServerRaw        `json:"servers"`
	Subscriptions       []*SubscriptionRaw  `json:"subscriptions"`
	ConnectedServers    []*NodeRef          `json:"connectedServers"`
	Setting             *Setting            `json:"setting"`
	Accounts            map[string]string   `json:"accounts"`
	Ports               Ports               `json:"ports"`
	DnsRules            []DnsRule           `json:"dnsRules"`
	RoutingA            *string             `json:"routingA"`
	RoutingASource      RoutingASource      `json:"routingASource"`
	DomainsExcluded     *string             `json:"domainsExcluded"`
	TproxyWhiteIpGroups TproxyWhiteIpGroups `json:"tproxyWhiteIpGroups"`
	TproxyLanClients    TproxyLanClients    `json:"tproxyLanClients"`
}

func New() *Configure {
	return &Configure{
		Servers:          make([]*ServerRaw, 0),
		Subscriptions:    make([]*SubscriptionRaw, 0),
		ConnectedServers: make([]*NodeRef, 0),
		Setting:          NewSetting(),
		Accounts:         map[string]string{},
		Ports: Ports{
			Socks5:        20170,
			Socks5WithPac: 0,
			Http:          20171,
			HttpWithPac:   20172,
			Vmess:         0,
		},
		RoutingA:        nil,
		DomainsExcluded: nil,
	}
}
func decode(b []byte) (result []byte) {
	arr := bytes.Split(b, []byte(`\u00`))
	b2 := make([]byte, 0)
	result = arr[0]
	for i := 1; i <= len(arr); i++ {
		if i < len(arr) {
			b2 = append(b2, arr[i][0], arr[i][1])
		}
		if i == len(arr) || len(arr[i]) > 2 {
			dst := make([]byte, hex.DecodedLen(len(b2)))
			_, _ = hex.Decode(dst, b2)
			b2 = b2[:0]
			result = append(result, dst...)
			if i < len(arr) {
				result = append(result, arr[i][2:]...)
			}
		}
	}
	return
}

func SetConfigure(cfg *Configure) error {
	if err := db.BucketClear("system"); err != nil {
		return err
	}
	if err := db.BucketClear("touch"); err != nil {
		return err
	}
	if err := db.BucketClear("accounts"); err != nil {
		return err
	}
	for username, password := range cfg.Accounts {
		if err := SetAccount(username, password); err != nil {
			return err
		}
	}
	if err := AppendServers(cfg.Servers); err != nil {
		return err
	}
	if err := AppendSubscriptions(cfg.Subscriptions); err != nil {
		return err
	}
	if err := SetRoutingA(cfg.RoutingA); err != nil {
		return err
	}
	if err := SetRoutingASource(cfg.RoutingASource); err != nil {
		return err
	}
	if cfg.DnsRules != nil {
		if err := SetDnsRules(cfg.DnsRules); err != nil {
			return err
		}
	}
	if err := OverwriteConnects(NewNodeRefs(cfg.ConnectedServers)); err != nil {
		return err
	}
	if err := SetSetting(cfg.Setting); err != nil {
		return err
	}
	if err := SetPorts(&cfg.Ports); err != nil {
		return err
	}
	return nil
}

func RemoveSubscriptions(indexes []int) (err error) {
	return db.SubscriptionsRemove(indexes)
}

func RemoveServers(indexes []int) (err error) {
	return db.ServersRemove(indexes)
}
func SetServer(index int, server *ServerRaw) (err error) {
	return db.ServersSet(index, server)
}
func SetSubscription(index int, subscription *SubscriptionRaw) (err error) {
	return db.SubscriptionsSet(index, subscription, nil)
}

// SetSubscriptionMeta updates subscription metadata without rewriting its server rows.
func SetSubscriptionMeta(index int, subscription *SubscriptionRaw) error {
	return db.SubscriptionUpdateMeta(index, subscriptionRawToMetaRow(subscription), nil)
}

// SetSubscriptionMetaAndConnects atomically updates subscription metadata and
// connected server lists without rewriting the subscription's server rows.
func SetSubscriptionMetaAndConnects(index int, subscription *SubscriptionRaw, ws *NodeRefs) error {
	outbounds := GetOutbounds()
	return db.SubscriptionUpdateMeta(index, subscriptionRawToMetaRow(subscription), func(tx *sql.Tx) error {
		outboundRefs := make(map[string][]*NodeRef, len(outbounds))
		for _, outbound := range outbounds {
			outboundRefs[outbound] = nil
		}
		for _, ref := range ws.Get() {
			out := ref.Outbound
			if out == "" {
				out = DefaultOutboundName
			}
			outboundRefs[out] = append(outboundRefs[out], ref)
		}
		for outbound, touches := range outboundRefs {
			if err := db.SetTx(tx, fmt.Sprintf("outbound.%v", outbound), "connectedServers", &NodeRefs{Touches: touches}); err != nil {
				return err
			}
		}
		return nil
	})
}

// SetSubscriptionServer updates one server inside a subscription in place.
func SetSubscriptionServer(subIndex, serverIndex int, server *ServerRaw) error {
	return db.SubscriptionServerSet(subIndex, serverIndex, server)
}

func SetSubscriptionAndConnects(index int, subscription *SubscriptionRaw, ws *NodeRefs) error {
	// Read outbound names before opening the write transaction to avoid
	// re-entering SQLite while the single write connection holds the tx.
	outbounds := GetOutbounds()
	return db.SubscriptionsSet(index, subscription, func(tx *sql.Tx) error {
		outboundRefs := make(map[string][]*NodeRef, len(outbounds))
		for _, outbound := range outbounds {
			outboundRefs[outbound] = nil
		}
		for _, ref := range ws.Get() {
			out := ref.Outbound
			if out == "" {
				out = DefaultOutboundName
			}
			outboundRefs[out] = append(outboundRefs[out], ref)
		}
		for outbound, touches := range outboundRefs {
			if err := db.SetTx(tx, fmt.Sprintf("outbound.%v", outbound), "connectedServers", &NodeRefs{Touches: touches}); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetDisabledSubscriptionIndexes returns the 0-based indexes of disabled subscriptions.
func GetDisabledSubscriptionIndexes() map[int]struct{} {
	disabled, err := db.SubscriptionsDisabledSet()
	if err != nil {
		return nil
	}
	return disabled
}
func SetSetting(setting *Setting) (err error) {
	return db.Set("system", "setting", setting)
}
func SetPorts(ports *Ports) (err error) {
	return db.Set("system", "ports", ports)
}
func SetRoutingA(routingA *string) (err error) {
	return db.Set("system", "routingA", routingA)
}

func AppendServers(server []*ServerRaw) (err error) {
	return db.ServersAppend(server)
}
func AppendSubscriptions(subscription []*SubscriptionRaw) (err error) {
	return db.SubscriptionsAppend(subscription)
}

func IsConfigureNotExists() bool {
	l, err := db.GetBucketLen("system")
	return err != nil || l == 0
}

func GetServers() []ServerRaw {
	r := make([]ServerRaw, 0)
	raw, err := db.ServersGetAll()
	if err == nil {
		for _, b := range raw {
			t, e := Bytes2ServerRaw(b)
			if e != nil {
				log.Warn("GetServers: %v", e)
				continue
			}
			r = append(r, *t)
		}
	}
	return r
}

func GetSubscriptions() []SubscriptionRaw {
	rows, err := db.SubscriptionsLoadAll()
	if err != nil {
		return make([]SubscriptionRaw, 0)
	}
	r := make([]SubscriptionRaw, 0, len(rows))
	for i := range rows {
		r = append(r, *subscriptionRowToRaw(&rows[i]))
	}
	return r
}

// GetSubscriptionMetas loads subscription metadata only (Servers is left nil)
// for callers that do not need to decode every node payload.
func GetSubscriptionMetas() []SubscriptionRaw {
	rows, err := db.SubscriptionsLoadMeta()
	if err != nil {
		return make([]SubscriptionRaw, 0)
	}
	r := make([]SubscriptionRaw, 0, len(rows))
	for i := range rows {
		r = append(r, *subscriptionMetaRowToRaw(&rows[i]))
	}
	return r
}

// GetSubscriptionMeta loads one subscription's metadata without its server rows.
func GetSubscriptionMeta(index int) *SubscriptionRaw {
	row, err := db.SubscriptionLoadMeta(index)
	if err != nil {
		return nil
	}
	return subscriptionMetaRowToRaw(row)
}

// GetSubscriptionIndexByDatabaseID resolves a subscription's 0-based sort index
// by its SQLite database ID without loading any server rows. Returns -1 if absent.
func GetSubscriptionIndexByDatabaseID(id int64) int {
	idx, err := db.SubscriptionSortByDatabaseID(id)
	if err != nil {
		return -1
	}
	return idx
}

func GetSubscription(index int) *SubscriptionRaw {
	row, err := db.SubscriptionLoad(index)
	if err != nil {
		return nil
	}
	return subscriptionRowToRaw(row)
}

func GetSettingNotNil() *Setting {
	if cached := settingCache.Load(); cached != nil {
		cp := *cached
		return &cp
	}
	gen := settingCacheGen.Load()
	r := new(Setting)
	b, e := db.GetRaw("system", "setting")
	var unmarshalErr error
	var (
		rawExcludedInterfaces string
		rawDelay              int
		rawMaxRetries         int
		rawMaxDuration        int
		rawSubUA              string
		present               []gjson.Result
	)
	if e == nil && b != nil {
		unmarshalErr = jsoniter.Unmarshal(b, r)
		if unmarshalErr == nil {
			rawExcludedInterfaces = r.TproxyExcludedInterfaces
			rawDelay = r.AutoStartDelay
			rawMaxRetries = r.AutoStartMaxRetries
			rawMaxDuration = r.AutoStartMaxDuration
			rawSubUA = r.SubscriptionUserAgent
		}
		present = gjson.GetManyBytes(
			b,
			"autoStartDelay",
			"autoStartMaxRetries",
			"autoStartMaxDuration",
			"subscriptionUserAgent",
			"dnsListenAddr",
			"dnsCacheEnabled",
			"dnsPrefetch",
			"dnsNegativeCache",
			"autoStartRetryBackoff",
			"subscriptionAutoRetryUA",
			"autoPinSkipCertVerify",
		)
	}
	_ = common.FillEmpty(r, newSettingDefaults(false))
	// Restore fields whose explicit zero/empty values must not be replaced by
	// FillEmpty defaults.
	if e == nil && b != nil && unmarshalErr == nil {
		// If user explicitly saved an empty string, keep it empty
		r.TproxyExcludedInterfaces = rawExcludedInterfaces
		if present[0].Exists() {
			r.AutoStartDelay = rawDelay
		}
		if present[1].Exists() {
			r.AutoStartMaxRetries = rawMaxRetries
		}
		if present[2].Exists() {
			r.AutoStartMaxDuration = rawMaxDuration
		}
		if present[3].Exists() {
			r.SubscriptionUserAgent = rawSubUA
		}
	}
	if r.TransparentType == "" {
		r.TransparentType = TransparentRedirect
	}
	// 执行新 DNS 模块配置迁移（处理旧配置升级场景）
	MigrateSetting(r)
	// 处理布尔字段默认值：common.FillEmpty 跳过布尔字段，
	// 因此如果旧配置中缺少这些字段，它们会保持 false。
	if e == nil && b != nil {
		if !present[4].Exists() && !present[5].Exists() && !present[6].Exists() && !present[7].Exists() {
			r.DnsCacheEnabled = true
			r.DnsPrefetch = true
			r.DnsNegativeCache = true
		}
		if !present[8].Exists() {
			r.AutoStartRetryBackoff = true
		}
		if !present[9].Exists() {
			r.SubscriptionAutoRetryUA = true
		}
		if !present[10].Exists() {
			r.AutoPinSkipCertVerify = true
		}
	} else if e != nil || b == nil {
		r.DnsCacheEnabled = true
		r.DnsPrefetch = true
		r.DnsNegativeCache = true
		r.AutoStartRetryBackoff = true
		r.SubscriptionAutoRetryUA = true
		r.AutoPinSkipCertVerify = true
	}
	if settingCacheGen.Load() == gen {
		cached := *r
		settingCache.Store(&cached)
	}
	return r
}
func GetPortsNotNil() *Ports {
	p := new(Ports)
	if err := db.Get("system", "ports", p); err != nil {
		p.Socks5 = 20170
		p.Http = 20171
		p.Socks5WithPac = 0
		p.HttpWithPac = 20172
		p.Vmess = 0
		p.Api = ApiPort{Port: 0}
	}
	return p
}
func GetCustomPacNotNil() *CustomPac {
	r := new(CustomPac)
	_ = db.Get("system", "customPac", r)
	if r.DefaultProxyMode == "" {
		r = &CustomPac{
			DefaultProxyMode: DefaultProxyMode,
			RoutingRules:     []RoutingRule{},
		}
	}
	return r
}
func GetRoutingA() (r string) {
	_ = db.Get("system", "routingA", &r)
	if r == "" {
		return RoutingATemplate
	}
	return
}
func SetDomainsExcluded(domains string) (err error) {
	return db.Set("system", "domainsExcluded", domains)
}
func SetTproxyWhiteIpGroups(countryCodes []string, customIps []string) (err error) {
	normalized, err := NormalizeTproxyWhiteIpGroups(TproxyWhiteIpGroups{
		CountryCodes: countryCodes,
		CustomIps:    customIps,
	})
	if err != nil {
		return err
	}
	return db.Set("system", "tproxyWhiteIpGroups", normalized)
}
func RestoreTproxyWhiteIpGroups(prev TproxyWhiteIpGroups) error {
	return db.Set("system", "tproxyWhiteIpGroups", prev)
}
func GetDomainsExcluded() (r string) {
	db.Get("system", "domainsExcluded", &r)
	return r
}
func GetTproxyWhiteIpGroups() (r TproxyWhiteIpGroups) {
	db.Get("system", "tproxyWhiteIpGroups", &r)
	return r
}
func SetTproxyLanClients(cfg TproxyLanClients) error {
	normalized, err := NormalizeTproxyLanClients(cfg)
	if err != nil {
		return err
	}
	return db.Set("system", "tproxyLanClients", normalized)
}
func GetTproxyLanClients() TproxyLanClients {
	var raw TproxyLanClients
	if err := db.Get("system", "tproxyLanClients", &raw); err != nil {
		return DefaultTproxyLanClients()
	}
	mode := raw.Mode
	switch mode {
	case LanClientFilterAll, LanClientFilterAllow, LanClientFilterDeny:
	default:
		mode = LanClientFilterAll
	}
	entries := make([]LanClientEntry, 0, len(raw.Entries))
	seen := make(map[string]struct{}, len(raw.Entries))
	for _, e := range raw.Entries {
		val, typ, err := ParseLanClientValue(e.Value)
		if err != nil {
			continue
		}
		if _, dup := seen[val]; dup {
			continue
		}
		seen[val] = struct{}{}
		note, err := sanitizeLanClientNote(e.Note)
		if err != nil {
			note = ""
		}
		entries = append(entries, LanClientEntry{
			Value:   val,
			Type:    typ,
			Note:    note,
			Enabled: e.Enabled,
		})
	}
	var proxyLocal *bool
	if mode == LanClientFilterAllow || mode == LanClientFilterDeny {
		v := (TproxyLanClients{Mode: mode, ProxyLocal: raw.ProxyLocal}).ShouldProxyLocal()
		proxyLocal = &v
	}
	return TproxyLanClients{
		Mode:       mode,
		ProxyLocal: proxyLocal,
		Entries:    entries,
	}
}
func GetConnectedServers() (wts *NodeRefs) {
	outbounds := GetOutbounds()
	for _, outbound := range outbounds {
		w := GetConnectedServersByOutbound(outbound)
		if w != nil {
			if wts == nil {
				wts = new(NodeRefs)
			}
			wts.Extend(*w)
		}
	}
	if wts != nil && wts.Len() == 0 {
		wts = nil
	}
	return wts
}
func GetConnectedServersByOutbound(outbound string) *NodeRefs {
	r := new(NodeRefs)
	if outbound == "" {
		outbound = "proxy"
	}
	bucket := fmt.Sprintf("outbound.%v", outbound)
	if err := db.Get(bucket, "connectedServers", r); err != nil {
		return nil
	}
	return r
}

func GetLenSubscriptions() int {
	l, err := db.SubscriptionsLen()
	if err != nil {
		panic(err)
	}
	return l
}
func GetLenSubscriptionServers(index int) int {
	l, err := db.SubscriptionServersLen(index)
	if err != nil {
		panic(err)
	}
	return l
}
func GetLenServers() int {
	l, err := db.ServersLen()
	if err != nil {
		panic(err)
	}
	return l
}
func ClearConnects(outbound string) error {
	if outbound == "" {
		outbound = "proxy"
	}
	return db.Set(fmt.Sprintf("outbound.%v", outbound), "connectedServers", nil)
}
func AddConnect(wt NodeRef) (err error) {
	if wt.Outbound == "" {
		wt.Outbound = "proxy"
	}
	bucket := fmt.Sprintf("outbound.%v", wt.Outbound)
	var wcs NodeRefs
	_ = db.Get(bucket, "connectedServers", &wcs)
	// Normalize Outbound field of existing entries for consistent comparison
	for _, v := range wcs.Get() {
		if v.Outbound == "" {
			v.Outbound = "proxy"
		}
		if v.EqualTo(wt) {
			return nil
		}
	}
	wcs.Add(wt)
	return db.Set(bucket, "connectedServers", wcs)
}

// OverwriteConnects will replace each outbounds contained in given ws with whiches in the ws
func OverwriteConnects(ws *NodeRefs) (err error) {
	for out, refs := range ws.byOutbound() {
		if err := db.Set(fmt.Sprintf("outbound.%v", out), "connectedServers", refs); err != nil {
			return err
		}
	}
	return nil
}

func (ws *NodeRefs) byOutbound() map[string]*NodeRefs {
	out := make(map[string]*NodeRefs)
	for _, w := range ws.Get() {
		if out[w.Outbound] == nil {
			out[w.Outbound] = new(NodeRefs)
		}
		out[w.Outbound].Touches = append(out[w.Outbound].Touches, w)
	}
	return out
}

// RemoveNodes deletes subscriptions and servers by ordinal together with
// the connected lists already renumbered for the deletion, atomically.
func RemoveNodes(subscriptions, servers []int, connected *NodeRefs) error {
	// Read outbound names before the write transaction so any outbound whose
	// last member was deleted is also cleared atomically inside the same tx.
	outbounds := GetOutbounds()
	return db.RemoveTx(subscriptions, servers, func(tx *sql.Tx) error {
		byOut := connected.byOutbound()
		for _, out := range outbounds {
			if _, ok := byOut[out]; !ok {
				byOut[out] = new(NodeRefs)
			}
		}
		for out, refs := range byOut {
			if err := db.SetTx(tx, fmt.Sprintf("outbound.%v", out), "connectedServers", refs); err != nil {
				return err
			}
		}
		return nil
	})
}

func RemoveConnect(wt NodeRef) (err error) {
	if wt.Outbound == "" {
		wt.Outbound = "proxy"
	}
	bucket := fmt.Sprintf("outbound.%v", wt.Outbound)
	var wcs NodeRefs
	_ = db.Get(bucket, "connectedServers", &wcs)
	// Normalize Outbound field of existing entries for consistent comparison
	for _, v := range wcs.Touches {
		if v.Outbound == "" {
			v.Outbound = "proxy"
		}
	}
	for i, v := range wcs.Touches {
		if v.EqualTo(wt) {
			wcs.Touches = append(wcs.Touches[:i], wcs.Touches[i+1:]...)
			return db.Set(bucket, "connectedServers", wcs)
		}
	}
	return fmt.Errorf("server #%d (%s) is not in the connected list of outbound %q; reload the page", wt.ID, wt.TYPE, wt.Outbound)
}

func GetOutbounds() (outbounds []string) {
	// keep order
	members, _ := db.StringSetGetAll("outbounds", "names")
	for _, m := range members {
		if m != "proxy" {
			outbounds = append(outbounds, m)
		}
	}
	sort.Strings(outbounds)
	// "proxy" is always the first outbound.
	outbounds = append([]string{"proxy"}, outbounds...)
	return
}

// InitDefaultOutbound ensures the default "proxy" outbound group exists in the database.
// It should be called during system initialization.
func InitDefaultOutbound() error {
	members, err := db.StringSetGetAll("outbounds", "names")
	if err != nil {
		// bucket doesn't exist yet, create it with the default
		return db.SetAdd("outbounds", "names", DefaultOutboundName)
	}
	for _, m := range members {
		if m == DefaultOutboundName {
			return nil // already exists
		}
	}
	return db.SetAdd("outbounds", "names", DefaultOutboundName)
}

func AddOutbound(outbound string) (err error) {
	outbound = strings.TrimSpace(outbound)
	if outbound == "" {
		return fmt.Errorf("outbound name cannot be empty")
	}
	if strings.EqualFold(outbound, "proxy") ||
		strings.EqualFold(outbound, "direct") ||
		strings.EqualFold(outbound, "block") {
		return fmt.Errorf("%q is a reserved outbound name (proxy, direct, block); choose another", outbound)
	}
	if err = db.SetAdd("outbounds", "names", outbound); err != nil {
		return err
	}
	// Apply default OutboundSetting for the new outbound group
	return SetOutboundSetting(outbound, DefaultOutboundSetting())
}

func SetOutboundSetting(outbound string, setting OutboundSetting) (err error) {
	if _, err := time.ParseDuration(setting.ProbeInterval); err != nil {
		return err
	}
	return db.Set(fmt.Sprintf("outbound.%v", outbound), "setting", setting)
}

func GetOutboundSetting(outbound string) (setting OutboundSetting) {
	err := db.Get(fmt.Sprintf("outbound.%v", outbound), "setting", &setting)
	if err != nil {
		return DefaultOutboundSetting()
	}
	return setting
}

func GetOutboundStickyNode(outbound string) string {
	if outbound == "" {
		outbound = DefaultOutboundName
	}
	var link string
	_ = db.Get(fmt.Sprintf("outbound.%v", outbound), "stickyNode", &link)
	return strings.TrimSpace(link)
}

func SetOutboundStickyNode(outbound, link string) error {
	if outbound == "" {
		outbound = DefaultOutboundName
	}
	link = strings.TrimSpace(link)
	if link == "" {
		return ClearOutboundStickyNode(outbound)
	}
	return db.Set(fmt.Sprintf("outbound.%v", outbound), "stickyNode", link)
}

func ClearOutboundStickyNode(outbound string) error {
	if outbound == "" {
		outbound = DefaultOutboundName
	}
	return db.Delete(fmt.Sprintf("outbound.%v", outbound), "stickyNode")
}

func RemoveOutbound(outbound string) (err error) {
	if err = db.BucketClear(fmt.Sprintf("outbound.%v", outbound)); err != nil {
		return err
	}
	if err = db.SetRemove("outbounds", "names", outbound); err != nil {
		return err
	}
	if GetActiveOutboundRaw() == outbound {
		return SetActiveOutbound(DefaultOutboundName)
	}
	return nil
}

func SetAccount(username, password string) (err error) {
	return db.Set("accounts", username, password)
}
func SetAccountTx(tx *sql.Tx, username, password string) error {
	if err := db.SetTx(tx, "accounts", username, password); err != nil {
		return err
	}
	return db.DeleteLegacyAccountTx(tx, username)
}
func ResetAccounts() (err error) {
	accounts, err := GetAccounts()
	if err != nil {
		return err
	}
	for _, account := range accounts {
		if err = db.Delete("accounts", account[0]); err != nil {
			return err
		}
	}
	return nil
}
func ExistsAccount(username string) bool {
	pwd, err := GetPasswordOfAccount(username)
	return err == nil && isAccountPasswordHash(pwd)
}

func GetPasswordOfAccount(username string) (pwd string, err error) {
	err = db.Get("accounts", username, &pwd)
	if err == nil && !isAccountPasswordHash(pwd) {
		return "", fmt.Errorf("account not found")
	}
	return
}

func GetAccounts() (accounts [][2]string, err error) {
	unames, err := db.GetBucketKeys("accounts")
	if err != nil {
		return nil, err
	}
	for _, uname := range unames {
		var passwd string
		err = db.Get("accounts", uname, &passwd)
		if err != nil || !isAccountPasswordHash(passwd) {
			continue
		}
		accounts = append(accounts, [2]string{uname, passwd})
	}
	return accounts, nil
}

func HasAnyAccounts() bool {
	if v := hasAnyAccountsCache.Load(); v >= 0 {
		return v == 1
	}
	gen := accountCacheGen.Load()
	ok, err := db.HasAccountMatch(isAccountPasswordHash)
	if err != nil {
		return false
	}
	if accountCacheGen.Load() == gen {
		if ok {
			hasAnyAccountsCache.Store(1)
		} else {
			hasAnyAccountsCache.Store(0)
		}
	}
	return ok
}

func isAccountPasswordHash(passwordHash string) bool {
	if len(passwordHash) == 32 {
		for i := 0; i < 32; i++ {
			c := passwordHash[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	return strings.HasPrefix(passwordHash, "$2a$") ||
		strings.HasPrefix(passwordHash, "$2b$") ||
		strings.HasPrefix(passwordHash, "$2y$")
}

func SetRunning(running bool) (err error) {
	return db.Set("system", "running", running)
}
func GetRunning() (running bool) {
	_ = db.Get("system", "running", &running)
	return running
}

const (
	// LastKernelExit status values.
	LastKernelExitStopped = "stopped"
	LastKernelExitRunning = "running"
	LastKernelExitCrashed = "crashed"
)

// SetLastKernelExitStatus records how the kernel last exited.
// Values: "stopped" (clean stop), "running" (currently running), "crashed" (unexpected exit).
func SetLastKernelExitStatus(status string) error {
	return db.Set("system", "lastKernelExit", status)
}

// GetLastKernelExitStatus returns the recorded last kernel exit status.
func GetLastKernelExitStatus() string {
	var s string
	_ = db.Get("system", "lastKernelExit", &s)
	return s
}
