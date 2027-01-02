package v2ray

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	jsoniter "github.com/json-iterator/go"
	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"github.com/v2rayA/v2rayA/kernel/v2ray/where"
)

var templateGenCounter atomic.Uint64

type Template struct {
	Log       *coreObj.Log             `json:"log,omitempty"`
	Inbounds  []coreObj.Inbound        `json:"inbounds"`
	Outbounds []coreObj.OutboundObject `json:"outbounds"`
	Routing   struct {
		DomainStrategy string                `json:"domainStrategy"`
		DomainMatcher  string                `json:"domainMatcher,omitempty"`
		Rules          []coreObj.RoutingRule `json:"rules"`
		Balancers      []coreObj.Balancer    `json:"balancers,omitempty"`
	} `json:"routing"`
	DNS              *coreObj.DNS              `json:"dns,omitempty"`
	MultiObservatory *coreObj.MultiObservatory `json:"multiObservatory,omitempty"`
	Observatory      *coreObj.ObservatoryItem  `json:"observatory,omitempty"`
	API              *coreObj.APIObject        `json:"api,omitempty"`
	Stats            *struct{}                 `json:"stats,omitempty"`
	Policy           *coreObj.Policy           `json:"policy,omitempty"`
	// DnsModuleConfig 是新 DNS 模块的配置，由 v2raya-core 启动时解析并启动 DNS 监听器。
	DnsModuleConfig json.RawMessage `json:"dns_module,omitempty"`

	Generation        uint64                 `json:"-"`
	Variant           where.Variant          `json:"-"`
	CoreVersion       string                 `json:"-"`
	OutboundTags      []string               `json:"-"`
	OutboundRefs      []configure.NodeRef    `json:"-"`
	EffectiveOutbound string                             `json:"-"`
	GroupStrategies   map[string]string                  `json:"-"`
	IsolatedByLink    map[string]string                  `json:"-"`
	Tag2Link          map[string]string                  `json:"-"`
	ApiCloses         []func()                           `json:"-"`
	ApiPort           int                                `json:"-"`
	Setting           *configure.Setting                 `json:"-"`
	ReqMeta           *ReqMeta                           `json:"-"`
	serverInfoMap         map[string]*serverInfo             `json:"-"` // outbound tag -> server info
	certPinsLoaded        bool                               `json:"-"`
	certPins              map[string]configure.CertPinRecord `json:"-"`
	hasAutoPinCandidates  bool                               `json:"-"`
	autoPinOutbounds      map[string]struct{}                `json:"-"`
	transparentModeMerged bool                               `json:"-"`
	hasDnsModule          bool                               `json:"-"`
}

func (t *Template) Close() error {
	closes := t.ApiCloses
	t.ApiCloses = nil
	for _, f := range closes {
		f()
	}
	if t.ApiPort > 0 {
		defaultCoreAPIPool.closePort(t.ApiPort)
	}
	return nil
}

// TrimAfterSerialize releases large config AST structures that are only needed
// while building and writing config.json, keeping the runtime metadata fields
// queried while the core is running (Inbounds, EffectiveOutbound, Generation,
// GroupStrategies, OutboundTags/Refs, Tag2Link, ReqMeta, MultiObservatory, Setting, certPins).
func (t *Template) TrimAfterSerialize() {
	if t == nil {
		return
	}
	if t.DnsModuleConfig != nil {
		t.hasDnsModule = true
	}
	t.Outbounds = nil
	t.Routing.Rules = nil
	t.Routing.Balancers = nil
	t.DNS = nil
	t.DnsModuleConfig = nil
	t.serverInfoMap = nil
}

func NewTemplate(serverInfos []serverInfo, setting *configure.Setting) (t *Template, err error) {
	if setting != nil {
		setting.FillEmpty()
	} else {
		setting = configure.GetSettingNotNil()
	}

	var tmplJson Template
	// read template json
	raw := []byte(TemplateJson)
	err = jsoniter.Unmarshal(raw, &tmplJson)
	if err != nil {
		return nil, fmt.Errorf("error occurs while reading template json, please check whether templateJson variable is correct json format")
	}
	tmplJson.Generation = templateGenCounter.Add(1)
	tmplJson.Variant, tmplJson.CoreVersion, _ = where.GetV2rayServiceVersion()
	t = &tmplJson
	// Validation after SetAPI can still fail; stop producers started with this template.
	tmpl := t
	defer func() {
		if err != nil {
			_ = tmpl.Close()
		}
	}()
	t.Setting = setting
	// log
	logLevel := setting.LogLevel
	if logLevel == "" {
		logLevel = conf.GetEnvironmentConfig().LogLevel
	}
	logLevel = strings.ToLower(logLevel)
	t.Log = new(coreObj.Log)
	switch logLevel {
	case "trace", "debug":
		t.Log.Loglevel = "debug"
		t.Log.Access = ""
		t.Log.Error = ""
	case "info":
		t.Log.Loglevel = "info"
		t.Log.Access = ""
		t.Log.Error = "none"
	case "warn", "warning":
		t.Log.Loglevel = "warning"
		t.Log.Access = "none"
		t.Log.Error = ""
	case "error":
		t.Log.Loglevel = "error"
		t.Log.Access = "none"
		t.Log.Error = ""
	default:
		t.Log = nil
	}
	// Validate and isolate unsupported/invalid nodes without breaking healthy groups/subscriptions.
	validInfos, origIndices, deadGroups, isolatedByLink, cachedConfigs, err := t.filterValidServerInfos(serverInfos, setting)
	if err != nil {
		return nil, err
	}
	t.IsolatedByLink = isolatedByLink
	rawLinks := make([]string, len(validInfos))
	for i, info := range validInfos {
		if info.Info != nil {
			rawLinks[i] = info.Info.ExportToURL()
		}
	}
	serverData := NewServerData(validInfos)
	// resolve Outbounds
	_, validTags, err := t.resolveOutboundsWithCache(serverData, cachedConfigs)
	if err != nil {
		return nil, err
	}
	t.Tag2Link = make(map[string]string, len(validTags))
	for i, tag := range validTags {
		if tag != "" && rawLinks[i] != "" {
			t.Tag2Link[tag] = rawLinks[i]
		}
	}
	for _, group := range deadGroups {
		if group == "" || group == "direct" || group == "block" || group == "dns-out" || group == "api-out" {
			continue
		}
		// Keep explicit RoutingA / custom-inbound targets fail-closed instead of
		// crashing healthy groups or leaking traffic to direct.
		t.Outbounds = append(t.Outbounds, coreObj.OutboundObject{
			Tag:      group,
			Protocol: "blackhole",
		})
	}
	if len(origIndices) > 0 {
		outboundTags := make([]string, len(serverInfos))
		for i, tag := range validTags {
			outboundTags[origIndices[i]] = tag
		}
		t.OutboundTags = outboundTags
	} else {
		t.OutboundTags = validTags
	}
	outboundRefs := make([]configure.NodeRef, len(serverInfos))
	for i, info := range serverInfos {
		ref := info.Ref
		if ref.Outbound == "" {
			ref.Outbound = info.OutboundName
		}
		outboundRefs[i] = ref
	}
	t.OutboundRefs = outboundRefs
	t.resolveEffectiveOutbound()

	//set inbound ports according to the setting
	if err = t.setInbound(setting); err != nil {
		return nil, err
	}
	//生成新 DNS 模块配置
	if err = t.setDNS(validInfos); err != nil {
		return nil, err
	}
	// 路由域名匹配器
	t.Routing.DomainMatcher = "mph"
	//rule port routing
	if err = t.setRulePortRouting(); err != nil {
		return nil, err
	}
	//transparent routing
	if IsTransparentOn(setting) {
		if err = t.setTransparentRouting(); err != nil {
			return nil, err
		}
	}
	//set vmess inbound routing
	t.setVmessInboundRouting()
	// set api
	if t.API == nil {
		if _, err = t.SetAPI(serverData); err != nil {
			return nil, err
		}
	}
	// set routing whitelist
	var whitelist []Addr
	for _, info := range validInfos {
		port := ""
		if info.Info.GetPort() != 0 {
			port = strconv.Itoa(info.Info.GetPort())
		}
		whitelist = append(whitelist, Addr{
			host: info.Info.GetHostname(),
			port: port,
		})
	}
	t.setWhitelistRouting(whitelist)

	t.updatePrivateRouting()

	// add spare tire outbound routing. Fix: https://github.com/v2rayA/v2rayA/issues/447
	if defaultOutbound := t.defaultProxyOutboundName(); defaultOutbound != "" {
		t.Routing.Rules = append(t.Routing.Rules, coreObj.RoutingRule{
			Type:        "field",
			RuleTag:     "default:catch-all",
			Port:        "0-65535",
			OutboundTag: defaultOutbound,
		})
	}

	// Set group routing. This should be put in the end of routing setters.
	t.setGroupRouting()

	t.optimizeGeoipMemoryOccupation()

	//set outboundSockopt
	t.SetOutboundSockopt()

	//set inbound listening address and routing
	t.setDualStack()

	// Finalize unique RuleTags and immutable chain-enrichment metadata for request inspection.
	t.buildReqMeta()

	//check if there are any duplicated tags
	if err = t.checkDuplicatedTags(); err != nil {
		return nil, err
	}
	//check if there are any duplicated inbound ports
	if err = t.checkDuplicatedInboundSockets(); err != nil {
		return nil, err
	}

	return t, nil
}

func (t *Template) ToConfigBytes() []byte {
	b, _ := jsoniter.Marshal(t)
	return b
}

func WriteV2rayConfig(content []byte) (err error) {
	err = os.WriteFile(asset.GetV2rayConfigPath(), content, os.FileMode(0600))
	if err != nil {
		return fmt.Errorf("could not write the core config to %s: %w", asset.GetV2rayConfigPath(), err)
	}
	return
}

func NewEmptyTemplate(setting *configure.Setting) (t *Template) {
	t = new(Template)
	t.Variant, t.CoreVersion, _ = where.GetV2rayServiceVersion()
	if setting != nil {
		setting.FillEmpty()
	} else {
		setting = configure.GetSettingNotNil()
	}
	t.Setting = setting
	return t
}
