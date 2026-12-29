// Package conf provides a v2raya-core JSON configuration loader.
// It extends xray-core's JSON loader with support for multiObservatory,
// and automatically injects the v2ray-compatible observatory gRPC service.
// It also pre-processes custom protocols (anytls, juicity, tuic) from the JSON
// config, strips them before xray parses, then appends the built handlers.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
package conf

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"

	obscmd "github.com/v2rayA/v2raya-core/hint/app/observatory/command"
	multiobs "github.com/v2rayA/v2raya-core/hint/app/observatory/multiobservatory"
	"github.com/v2rayA/v2raya-core/hint/app/reqlog"
	hint_anytls "github.com/v2rayA/v2raya-core/hint/proxy/anytls"
	hint_juicity "github.com/v2rayA/v2raya-core/hint/proxy/juicity"
	hint_tuic "github.com/v2rayA/v2raya-core/hint/proxy/tuic"
	hint_tunmips "github.com/v2rayA/v2raya-core/hint/proxy/tunmips"
	xray_commander "github.com/xtls/xray-core/app/commander"
	xray_dispatcher "github.com/xtls/xray-core/app/dispatcher"
	xray_proxyman "github.com/xtls/xray-core/app/proxyman"
	xray_router "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/cmdarg"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	xray_core "github.com/xtls/xray-core/core"
	xray_conf "github.com/xtls/xray-core/infra/conf"
	xray_cfgdur "github.com/xtls/xray-core/infra/conf/cfgcommon/duration"
	conf_serial "github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/main/confloader"
	xray_blackhole "github.com/xtls/xray-core/proxy/blackhole"
)

// multiObsEntryJSON represents one observer group in the JSON config.
type multiObsEntryJSON struct {
	Tag             string               `json:"tag"`
	ProbeURL        string               `json:"probeURL"`
	ProbeInterval   xray_cfgdur.Duration `json:"probeInterval"`
	SubjectSelector []string             `json:"subjectSelector"`
	Settings        *obsSettingsJSON     `json:"settings"`
	Burst           *burstObsJSON        `json:"burstObservatory"`
	StickyPolicy    json.RawMessage      `json:"stickyPolicy,omitempty"`
}

// pingConfigJSON is the v5 PingConfigObject used by burstObservatory.
type pingConfigJSON struct {
	Destination   string               `json:"destination"`
	Connectivity  string               `json:"connectivity"`
	Interval      xray_cfgdur.Duration `json:"interval"`
	SamplingCount int                  `json:"samplingCount"`
	Timeout       xray_cfgdur.Duration `json:"timeout"`
	HTTPMethod    string               `json:"httpMethod"`
}

// obsSettingsJSON supports legacy observatory fields and v5 pingConfig.
type obsSettingsJSON struct {
	SubjectSelector []string             `json:"subjectSelector"`
	ProbeURL        string               `json:"probeURL"`
	ProbeInterval   xray_cfgdur.Duration `json:"probeInterval"`
	PingConfig      *pingConfigJSON      `json:"pingConfig"`
}

// burstObsJSON matches v5 burstObservatory object shape.
type burstObsJSON struct {
	SubjectSelector []string        `json:"subjectSelector"`
	PingConfig      *pingConfigJSON `json:"pingConfig"`
}

// multiObsJSON is the top-level JSON structure for the multiObservatory field.
type multiObsJSON struct {
	Observers []multiObsEntryJSON `json:"observers"`
}

// extendedJSON captures v2raya-core extension fields alongside standard xray JSON.
type extendedJSON struct {
	MultiObservatory *multiObsJSON `json:"multiObservatory"`
	BurstObservatory *burstObsJSON `json:"burstObservatory"`
}

// customOutboundJSON is the raw JSON form of an anytls or juicity outbound.
type customOutboundJSON struct {
	Protocol       string          `json:"protocol"`
	Tag            string          `json:"tag"`
	Settings       json.RawMessage `json:"settings"`
	StreamSettings json.RawMessage `json:"streamSettings"`
}

// customInboundJSON is the raw JSON form of a tun-mips inbound.
type customInboundJSON struct {
	Protocol string                    `json:"protocol"`
	Tag      string                    `json:"tag"`
	Settings json.RawMessage           `json:"settings"`
	Sniffing *xray_conf.SniffingConfig `json:"sniffing"`
}

// customProtocols is the set of outbound protocols handled by hint/proxy.
var customProtocols = map[string]bool{
	"anytls":  true,
	"juicity": true,
	"tuic":    true,
}

// customInboundProtocols is the set of inbound protocols handled by
// hint/proxy. It is kept apart from customProtocols so that a protocol used
// in the wrong direction is rejected instead of being stripped and then
// silently dropped.
var customInboundProtocols = map[string]bool{
	"tun-mips": true,
}

// customConfig is everything stripped from one JSON document before xray
// parses it.
type customConfig struct {
	outbounds []customOutboundJSON
	inbounds  []customInboundJSON
}

func (c *customConfig) empty() bool {
	return c == nil || (len(c.outbounds) == 0 && len(c.inbounds) == 0)
}

func (c *customConfig) merge(other *customConfig) {
	if other == nil {
		return
	}
	c.outbounds = append(c.outbounds, other.outbounds...)
	c.inbounds = append(c.inbounds, other.inbounds...)
}

// stripCustom removes hint/proxy outbounds and inbounds from raw JSON and
// returns the modified document with the stripped descriptors. Invalid JSON
// or a document without those arrays is returned unchanged, nothing
// stripped, for xray to report on.
func stripCustom(raw []byte) ([]byte, *customConfig, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw, nil, nil
	}
	custom := &customConfig{}
	changed := false

	if outboundsRaw, ok := doc["outbounds"]; ok {
		var outbounds []json.RawMessage
		if err := json.Unmarshal(outboundsRaw, &outbounds); err == nil {
			var remaining []json.RawMessage
			for _, ob := range outbounds {
				var probe struct {
					Protocol string `json:"protocol"`
					Tag      string `json:"tag"`
				}
				if err := json.Unmarshal(ob, &probe); err != nil {
					remaining = append(remaining, ob)
					continue
				}
				if customInboundProtocols[probe.Protocol] {
					return raw, nil, errors.New("protocol ", probe.Protocol, " is an inbound, not valid as outbound (tag ", probe.Tag, ")")
				}
				if !customProtocols[probe.Protocol] {
					remaining = append(remaining, ob)
					continue
				}
				var c customOutboundJSON
				if err := json.Unmarshal(ob, &c); err != nil {
					return raw, nil, errors.New("invalid ", probe.Protocol, " outbound (tag ", probe.Tag, ")").Base(err)
				}
				custom.outbounds = append(custom.outbounds, c)
			}
			if len(custom.outbounds) > 0 {
				newOutbounds, err := json.Marshal(remaining)
				if err != nil {
					return raw, nil, err
				}
				doc["outbounds"] = newOutbounds
				changed = true
			}
		}
	}

	if inboundsRaw, ok := doc["inbounds"]; ok {
		var inbounds []json.RawMessage
		if err := json.Unmarshal(inboundsRaw, &inbounds); err == nil {
			var remaining []json.RawMessage
			for _, ib := range inbounds {
				var probe struct {
					Protocol string `json:"protocol"`
					Tag      string `json:"tag"`
				}
				if err := json.Unmarshal(ib, &probe); err != nil {
					remaining = append(remaining, ib)
					continue
				}
				if customProtocols[probe.Protocol] {
					return raw, nil, errors.New("protocol ", probe.Protocol, " is an outbound, not valid as inbound (tag ", probe.Tag, ")")
				}
				if !customInboundProtocols[probe.Protocol] {
					remaining = append(remaining, ib)
					continue
				}
				var c customInboundJSON
				if err := json.Unmarshal(ib, &c); err != nil {
					return raw, nil, errors.New("invalid ", probe.Protocol, " inbound (tag ", probe.Tag, ")").Base(err)
				}
				custom.inbounds = append(custom.inbounds, c)
			}
			if len(custom.inbounds) > 0 {
				newInbounds, err := json.Marshal(remaining)
				if err != nil {
					return raw, nil, err
				}
				doc["inbounds"] = newInbounds
				changed = true
			}
		}
	}

	if !changed {
		return raw, nil, nil
	}
	modified, err := json.Marshal(doc)
	if err != nil {
		return raw, nil, err
	}
	return modified, custom, nil
}

// buildCustomInbounds converts stripped inbound descriptors into
// InboundHandlerConfig entries. The receiver settings carry the sniffing
// block so the proxyman builds the same sniffing context it would for a
// native inbound; there is no port because the device is the input.
func buildCustomInbounds(customs []customInboundJSON) ([]*xray_core.InboundHandlerConfig, error) {
	result := make([]*xray_core.InboundHandlerConfig, 0, len(customs))
	for _, c := range customs {
		receiver := &xray_proxyman.ReceiverConfig{}
		if c.Sniffing != nil {
			sniffing, err := c.Sniffing.Build()
			if err != nil {
				return nil, errors.New("invalid sniffing settings for tag ", c.Tag).Base(err)
			}
			receiver.SniffingSettings = sniffing
		}
		var proxySettings *serial.TypedMessage
		switch c.Protocol {
		case "tun-mips":
			var raw hint_tunmips.ConfigJSON
			if len(c.Settings) == 0 {
				return nil, errors.New("tun-mips inbound (tag ", c.Tag, ") has no settings")
			}
			if err := json.Unmarshal(c.Settings, &raw); err != nil {
				return nil, errors.New("invalid tun-mips settings for tag ", c.Tag).Base(err)
			}
			cfg, err := raw.Build()
			if err != nil {
				return nil, errors.New("invalid tun-mips settings for tag ", c.Tag).Base(err)
			}
			proxySettings = serial.ToTypedMessage(cfg)
		default:
			return nil, errors.New("unknown custom inbound protocol ", c.Protocol)
		}
		result = append(result, &xray_core.InboundHandlerConfig{
			Tag:              c.Tag,
			ReceiverSettings: serial.ToTypedMessage(receiver),
			ProxySettings:    proxySettings,
		})
	}
	return result, nil
}

// buildCustomOutbound converts one stripped custom outbound JSON descriptor
// into an xray OutboundHandlerConfig proto message.
func buildCustomOutbound(c customOutboundJSON) (*xray_core.OutboundHandlerConfig, error) {
	senderSettings, err := buildCustomSenderSettings(c.StreamSettings)
	if err != nil {
		return nil, errors.New("invalid stream settings for tag ", c.Tag).Base(err)
	}

	var proxySettings *serial.TypedMessage
	switch c.Protocol {
	case "anytls":
		var cfg hint_anytls.ClientConfig
		if c.Settings != nil {
			if err := json.Unmarshal(c.Settings, &cfg); err != nil {
				return nil, errors.New("invalid anytls settings for tag ", c.Tag).Base(err)
			}
		}
		proxySettings = serial.ToTypedMessage(&cfg)
	case "juicity":
		var cfg hint_juicity.ClientConfig
		if c.Settings != nil {
			if err := json.Unmarshal(c.Settings, &cfg); err != nil {
				return nil, errors.New("invalid juicity settings for tag ", c.Tag).Base(err)
			}
		}
		proxySettings = serial.ToTypedMessage(&cfg)
	case "tuic":
		var cfg hint_tuic.ClientConfig
		if c.Settings != nil {
			if err := json.Unmarshal(c.Settings, &cfg); err != nil {
				return nil, errors.New("invalid tuic settings for tag ", c.Tag).Base(err)
			}
		}
		proxySettings = serial.ToTypedMessage(&cfg)
	default:
		return nil, errors.New("unknown custom outbound protocol ", c.Protocol)
	}
	return &xray_core.OutboundHandlerConfig{
		Tag:            c.Tag,
		SenderSettings: senderSettings,
		ProxySettings:  proxySettings,
	}, nil
}

func buildCustomSenderSettings(streamSettings json.RawMessage) (*serial.TypedMessage, error) {
	if len(streamSettings) == 0 {
		return serial.ToTypedMessage(&xray_proxyman.SenderConfig{}), nil
	}

	var sc xray_conf.StreamConfig
	if err := json.Unmarshal(streamSettings, &sc); err != nil {
		return nil, err
	}
	detour := xray_conf.OutboundDetourConfig{
		Protocol:      "freedom",
		Tag:           "v2raya-native-sender",
		StreamSetting: &sc,
	}
	built, err := detour.Build()
	if err != nil {
		return nil, err
	}
	if built == nil || built.SenderSettings == nil {
		return nil, errors.New("failed to build sender settings")
	}
	return built.SenderSettings, nil
}

// injectMultiObservatory appends the multiobservatory.Config TypedMessage to coreConfig.App.
func injectMultiObservatory(coreConfig *xray_core.Config, mo *multiObsJSON, skipped map[string]bool) {
	cfg := &multiobs.Config{}
	for _, e := range mo.Observers {
		observer := normalizeObserverConfig(e, skipped)
		if observer == nil {
			continue
		}
		cfg.Observers = append(cfg.Observers, observer)
	}
	if len(cfg.Observers) == 0 {
		return
	}
	coreConfig.App = append(coreConfig.App, serial.ToTypedMessage(cfg))
}

// injectBurstObservatoryAsMulti adapts v5 burstObservatory to a single-group MultiObservatory.
// This keeps v2rayA's per-tag API path working: unknown tag requests fall back to aggregated result.
func injectBurstObservatoryAsMulti(coreConfig *xray_core.Config, burst *burstObsJSON, skipped map[string]bool) {
	if burst == nil {
		return
	}
	selectors := filterExactTags(burst.SubjectSelector, skipped)
	if len(selectors) == 0 {
		return
	}
	observer := &multiobs.ObserverConfig{
		Tag:             "_burst_global",
		SubjectSelector: selectors,
	}
	if burst.PingConfig != nil {
		observer.ProbeUrl = burst.PingConfig.Destination
		observer.ProbeInterval = int64(burst.PingConfig.Interval)
	}
	cfg := &multiobs.Config{Observers: []*multiobs.ObserverConfig{observer}}
	coreConfig.App = append(coreConfig.App, serial.ToTypedMessage(cfg))
}

// normalizeObserverConfig converts legacy + v5 observatory JSON into one runtime observer config.
func normalizeObserverConfig(e multiObsEntryJSON, skipped map[string]bool) *multiobs.ObserverConfig {
	subjectSelector := e.SubjectSelector
	probeURL := e.ProbeURL
	probeInterval := e.ProbeInterval

	if e.Settings != nil {
		if len(subjectSelector) == 0 {
			subjectSelector = e.Settings.SubjectSelector
		}
		if probeURL == "" {
			probeURL = e.Settings.ProbeURL
		}
		if probeInterval == 0 {
			probeInterval = e.Settings.ProbeInterval
		}
		if e.Settings.PingConfig != nil {
			if probeURL == "" {
				probeURL = e.Settings.PingConfig.Destination
			}
			if probeInterval == 0 {
				probeInterval = e.Settings.PingConfig.Interval
			}
		}
	}

	if e.Burst != nil {
		if len(subjectSelector) == 0 {
			subjectSelector = e.Burst.SubjectSelector
		}
		if e.Burst.PingConfig != nil {
			if probeURL == "" {
				probeURL = e.Burst.PingConfig.Destination
			}
			if probeInterval == 0 {
				probeInterval = e.Burst.PingConfig.Interval
			}
		}
	}

	subjectSelector = filterExactTags(subjectSelector, skipped)
	if len(subjectSelector) == 0 {
		return nil
	}

	var policyJSON []byte
	if len(e.StickyPolicy) > 0 {
		var policy multiobs.StickyPolicy
		if err := json.Unmarshal(e.StickyPolicy, &policy); err == nil && strings.TrimSpace(policy.Type) != "" {
			if policy.PreferredTag != "" && skipped[policy.PreferredTag] {
				policy.PreferredTag = ""
			}
			if policy.InitialStickyTag != "" && skipped[policy.InitialStickyTag] {
				policy.InitialStickyTag = ""
			}
			if b, err := json.Marshal(policy); err == nil {
				policyJSON = b
			}
		}
	}

	return &multiobs.ObserverConfig{
		Tag:             e.Tag,
		ProbeUrl:        probeURL,
		ProbeInterval:   int64(probeInterval),
		SubjectSelector: subjectSelector,
		PolicyJson:      policyJSON,
	}
}

// reorderAppsForAPIReadiness ensures the commander (API/gRPC) app starts before
// the proxyman inbound manager. By default, xray puts InboundConfig first in
// config.App, which means the API port becomes connectable before the gRPC server
// is running — causing "did not connect: context deadline exceeded" from v2rayA's
// ObservatoryProducer. Moving the commander before InboundConfig fixes this race.
func reorderAppsForAPIReadiness(coreConfig *xray_core.Config) {
	const commanderType = "xray.app.commander.Config"
	const inboundMgrType = "xray.app.proxyman.InboundConfig"

	commanderIdx := -1
	inboundIdx := -1
	for i, app := range coreConfig.App {
		switch app.Type {
		case commanderType:
			commanderIdx = i
		case inboundMgrType:
			inboundIdx = i
		}
	}
	// Only reorder if commander exists and is after the inbound manager.
	if commanderIdx <= inboundIdx || commanderIdx < 0 || inboundIdx < 0 {
		return
	}
	commander := coreConfig.App[commanderIdx]
	newApp := make([]*serial.TypedMessage, 0, len(coreConfig.App))
	for i, app := range coreConfig.App {
		if i == inboundIdx {
			newApp = append(newApp, commander)
		}
		if i != commanderIdx {
			newApp = append(newApp, app)
		}
	}
	coreConfig.App = newApp
}

// injectObsCommandService adds the v2ray-compatible ObservatoryService to the commander's

// service list. If no commander is found (no api section), this is a no-op.
func injectCompatService(coreConfig *xray_core.Config) {
	const commanderType = "xray.app.commander.Config"
	for i, app := range coreConfig.App {
		if app.Type != commanderType {
			continue
		}
		msg, err := app.GetInstance()
		if err != nil {
			continue
		}
		cmdCfg, ok := msg.(*xray_commander.Config)
		if !ok {
			continue
		}
		cmdCfg.Service = append(cmdCfg.Service, serial.ToTypedMessage(&obscmd.Config{}))
		coreConfig.App[i] = serial.ToTypedMessage(cmdCfg)
		return
	}
}

// injectRequestLogger wires the default-off bounded request tracker, its
// Dispatcher/Router/OutboundManager wrappers, and its gRPC management service
// into configs that expose an API commander. Ephemeral probe configs without an
// API section are left completely untouched.
func injectRequestLogger(coreConfig *xray_core.Config) {
	commanderType := serial.GetMessageType(&xray_commander.Config{})
	dispatcherType := serial.GetMessageType(&xray_dispatcher.Config{})
	outboundMgrType := serial.GetMessageType(&xray_proxyman.OutboundConfig{})
	routerType := serial.GetMessageType(&xray_router.Config{})
	trackerType := serial.GetMessageType(&reqlog.TrackerConfig{})

	commanderIdx := -1
	for i, app := range coreConfig.App {
		if app.Type == trackerType {
			return
		}
		if app.Type == commanderType {
			commanderIdx = i
		}
	}
	if commanderIdx < 0 {
		return
	}

	msg, err := coreConfig.App[commanderIdx].GetInstance()
	if err != nil {
		return
	}
	cmdCfg, ok := msg.(*xray_commander.Config)
	if !ok {
		return
	}
	cmdCfg.Service = append(cmdCfg.Service, serial.ToTypedMessage(&reqlog.CommandConfig{}))
	coreConfig.App[commanderIdx] = serial.ToTypedMessage(cmdCfg)

	for i, app := range coreConfig.App {
		switch app.Type {
		case dispatcherType:
			coreConfig.App[i] = serial.ToTypedMessage(&reqlog.DispatcherConfig{})
		case outboundMgrType:
			coreConfig.App[i] = serial.ToTypedMessage(&reqlog.OutboundManagerConfig{})
		case routerType:
			coreConfig.App[i] = serial.ToTypedMessage(&reqlog.RouterConfig{Inner: app.Value})
		}
	}

	coreConfig.App = append([]*serial.TypedMessage{serial.ToTypedMessage(&reqlog.TrackerConfig{})}, coreConfig.App...)
}

// loadAndExtend reads a config file, decodes it as xray conf.Config, and
// also extracts the extendedJSON fields (e.g. multiObservatory).
// Custom-protocol outbounds (anytls, juicity) are stripped from the JSON
// before xray processes it, and returned separately.
func loadAndExtend(arg string) (*xray_conf.Config, *extendedJSON, *customConfig, error) {
	r, err := confloader.LoadConfig(arg)
	if err != nil {
		return nil, nil, nil, errors.New("failed to read config: ", arg).Base(err)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, nil, errors.New("failed to read config bytes: ", arg).Base(err)
	}
	modified, customs, err := stripCustom(raw)
	if err != nil {
		return nil, nil, nil, errors.New("failed to strip custom protocols: ", arg).Base(err)
	}
	c, err := conf_serial.DecodeJSONConfig(bytes.NewReader(modified))
	if err != nil {
		return nil, nil, nil, errors.New("failed to decode config: ", arg).Base(err)
	}
	ext := &extendedJSON{}
	// Ignore JSON errors here — unknown fields in extendedJSON are fine.
	_ = json.Unmarshal(raw, ext)
	return c, ext, customs, nil
}

type outboundBuildEntry struct {
	tag      string
	protocol string
	isCustom bool
	built    *xray_core.OutboundHandlerConfig
	err      error
	deps     []string
}

func isSystemOutboundTag(tag string) bool {
	switch tag {
	case "", "direct", "block", "dns-out", "api-out":
		return true
	default:
		return false
	}
}

func isNonProxyProtocol(proto string) bool {
	switch strings.ToLower(proto) {
	case "freedom", "blackhole", "dns":
		return true
	default:
		return false
	}
}

func newBlackholeOutbound(tag string) *xray_core.OutboundHandlerConfig {
	return &xray_core.OutboundHandlerConfig{
		Tag:           tag,
		ProxySettings: serial.ToTypedMessage(&xray_blackhole.Config{}),
	}
}

func matchesAnySelector(tag string, selectors []string) bool {
	for _, sel := range selectors {
		if sel != "" && strings.HasPrefix(tag, sel) {
			return true
		}
	}
	return false
}

func filterExactTags(selectors []string, skipped map[string]bool) []string {
	if len(skipped) == 0 || len(selectors) == 0 {
		return selectors
	}
	out := make([]string, 0, len(selectors))
	for _, sel := range selectors {
		if !skipped[sel] {
			out = append(out, sel)
		}
	}
	return out
}

func nativeOutboundDeps(raw xray_conf.OutboundDetourConfig) []string {
	var deps []string
	if raw.ProxySettings != nil && len(*raw.ProxySettings) > 0 {
		var ps struct {
			Tag string `json:"tag"`
		}
		if json.Unmarshal(*raw.ProxySettings, &ps) == nil && ps.Tag != "" {
			deps = append(deps, ps.Tag)
		}
	}
	if raw.StreamSetting != nil && raw.StreamSetting.SocketSettings != nil && raw.StreamSetting.SocketSettings.DialerProxy != "" {
		deps = append(deps, raw.StreamSetting.SocketSettings.DialerProxy)
	}
	return deps
}

func customOutboundDeps(c customOutboundJSON) []string {
	if len(c.StreamSettings) == 0 {
		return nil
	}
	var ss struct {
		Sockopt struct {
			DialerProxy string `json:"dialerProxy"`
		} `json:"sockopt"`
	}
	if json.Unmarshal(c.StreamSettings, &ss) == nil && ss.Sockopt.DialerProxy != "" {
		return []string{ss.Sockopt.DialerProxy}
	}
	return nil
}

// buildResilientCoreConfig builds an xray-core Config while isolating broken
// proxy outbounds so a single invalid node or secondary group never takes down
// healthy nodes in the same subscription, other subscriptions, or batch probes:
//   - Built-in/system outbounds (direct/block/dns-out/api-out) are always fatal.
//   - If zero valid proxy outbounds survive across the entire config, fail fast
//     with the first error so a completely broken standalone/single-group start
//     never succeeds silently.
//   - When at least one valid proxy outbound survives:
//     * Failed members of balancers that still have >=1 surviving valid member
//       (and are not directly targeted by a routing rule) are dropped and pruned
//       from selectors, fallbackTag, and observatory.
//     * Any other failed proxy outbound (e.g., a directly-routed node in a batch
//       latency probe or an all-invalid secondary group while another group is
//       healthy) is isolated fail-closed via a blackhole handler with the same
//       tag and pruned from observatory, never leaking traffic to direct.
func buildResilientCoreConfig(cf *xray_conf.Config, ext *extendedJSON, custom *customConfig) (*xray_core.Config, error) {
	for key, value := range cf.Env {
		if err := os.Setenv(key, value); err != nil {
			return nil, errors.New("failed to apply environment configuration").Base(err)
		}
	}

	var customOutbounds []customOutboundJSON
	if custom != nil {
		customOutbounds = custom.outbounds
	}
	entries := make([]outboundBuildEntry, 0, len(cf.OutboundConfigs)+len(customOutbounds))
	for _, raw := range cf.OutboundConfigs {
		oc, err := raw.Build()
		entries = append(entries, outboundBuildEntry{
			tag:      raw.Tag,
			protocol: raw.Protocol,
			isCustom: false,
			built:    oc,
			err:      err,
			deps:     nativeOutboundDeps(raw),
		})
	}
	for _, c := range customOutbounds {
		if !customProtocols[c.Protocol] {
			continue
		}
		oc, err := buildCustomOutbound(c)
		entries = append(entries, outboundBuildEntry{
			tag:      c.Tag,
			protocol: c.Protocol,
			isCustom: true,
			built:    oc,
			err:      err,
			deps:     customOutboundDeps(c),
		})
	}

	failedErr := make(map[string]error)
	for _, entry := range entries {
		if entry.err != nil {
			if entry.tag == "" {
				return nil, errors.New("failed to build outbound config with tag ", entry.tag).Base(entry.err)
			}
			failedErr[entry.tag] = entry.err
		}
	}

	// Cascade failures to any outbound depending on a failed dialer/proxy tag.
	for changed := true; changed; {
		changed = false
		for i := range entries {
			if entries[i].err != nil {
				continue
			}
			for _, dep := range entries[i].deps {
				if depErr, bad := failedErr[dep]; bad {
					entries[i].err = errors.New("depends on invalid outbound ", dep).Base(depErr)
					entries[i].built = nil
					if entries[i].tag == "" {
						return nil, errors.New("failed to build outbound config with tag ", entries[i].tag).Base(entries[i].err)
					}
					failedErr[entries[i].tag] = entries[i].err
					changed = true
					break
				}
			}
		}
	}

	dropped := make(map[string]bool)
	obsPrune := make(map[string]bool)
	if len(failedErr) > 0 {
		directRuleTags := make(map[string]bool)
		if cf.RouterConfig != nil {
			for _, rawRule := range cf.RouterConfig.RuleList {
				var probe struct {
					OutboundTag string `json:"outboundTag"`
				}
				if json.Unmarshal(rawRule, &probe) == nil && probe.OutboundTag != "" {
					directRuleTags[probe.OutboundTag] = true
				}
			}
		}

		survivingTags := make([]string, 0, len(entries))
		survivingDeps := make(map[string]bool)
		failedDependents := make(map[string][]string)
		survivingProxyCount := 0
		var firstFailed *outboundBuildEntry
		for i := range entries {
			entry := &entries[i]
			if entry.err == nil {
				survivingTags = append(survivingTags, entry.tag)
				if !isSystemOutboundTag(entry.tag) && !isNonProxyProtocol(entry.protocol) {
					survivingProxyCount++
				}
				for _, dep := range entry.deps {
					survivingDeps[dep] = true
				}
			} else {
				if firstFailed == nil {
					firstFailed = entry
				}
				if isSystemOutboundTag(entry.tag) {
					return nil, errors.New("failed to build outbound config with tag ", entry.tag).Base(entry.err)
				}
				for _, dep := range entry.deps {
					failedDependents[dep] = append(failedDependents[dep], entry.tag)
				}
			}
		}
		if survivingProxyCount == 0 {
			return nil, errors.New("failed to build outbound config with tag ", firstFailed.tag).Base(firstFailed.err)
		}

		var balancers []*xray_conf.BalancingRule
		if cf.RouterConfig != nil {
			balancers = cf.RouterConfig.Balancers
		}
		balancerHasSurvivor := make([]bool, len(balancers))
		for bi, b := range balancers {
			for _, st := range survivingTags {
				if matchesAnySelector(st, b.Selectors) {
					balancerHasSurvivor[bi] = true
					break
				}
			}
		}

		balancerSafe := func(tag string) bool {
			matchedAny := false
			for bi, b := range balancers {
				if !matchesAnySelector(tag, b.Selectors) {
					continue
				}
				matchedAny = true
				if !balancerHasSurvivor[bi] {
					return false
				}
			}
			return matchedAny
		}

		for i := range entries {
			entry := &entries[i]
			if entry.err == nil {
				continue
			}
			tag := entry.tag
			canDrop := !directRuleTags[tag] && !survivingDeps[tag] && balancerSafe(tag)
			if !canDrop && !directRuleTags[tag] && !survivingDeps[tag] {
				// Allow dropping a failed companion dialer (e.g. "『node』-dialer")
				// when every outbound depending on it is itself cleanly droppable.
				dependents := failedDependents[tag]
				if len(dependents) > 0 {
					canDrop = true
					for _, parent := range dependents {
						if isSystemOutboundTag(parent) || directRuleTags[parent] || !balancerSafe(parent) {
							canDrop = false
							break
						}
					}
				}
			}
			obsPrune[tag] = true
			if canDrop {
				dropped[tag] = true
				errors.LogWarning(context.Background(), "v2raya-core: skipped invalid outbound with tag ", tag, ": ", entry.err)
			} else {
				entry.built = newBlackholeOutbound(tag)
				errors.LogWarning(context.Background(), "v2raya-core: isolated invalid outbound with tag ", tag, " via blackhole: ", entry.err)
			}
		}

		// Prune dropped tags from balancers and update fallbackTag when needed.
		// If a secondary balancer lost every real member (all isolated to
		// blackhole), switch its strategy to random so it does not require an
		// observatory feature when no live observers remain.
		for _, b := range balancers {
			b.Selectors = filterExactTags(b.Selectors, dropped)
			if b.FallbackTag != "" && dropped[b.FallbackTag] {
				b.FallbackTag = ""
				for _, st := range survivingTags {
					if matchesAnySelector(st, b.Selectors) {
						b.FallbackTag = st
						break
					}
				}
			}
			hasLiveSurvivor := false
			for _, st := range survivingTags {
				if matchesAnySelector(st, b.Selectors) {
					hasLiveSurvivor = true
					break
				}
			}
			if !hasLiveSurvivor {
				b.Strategy.Type = "random"
			}
		}
		if cf.Observatory != nil {
			cf.Observatory.SubjectSelector = filterExactTags(cf.Observatory.SubjectSelector, obsPrune)
		}
		if cf.BurstObservatory != nil {
			cf.BurstObservatory.SubjectSelector = filterExactTags(cf.BurstObservatory.SubjectSelector, obsPrune)
		}
	}

	// Outbounds are already built above; clear cf.OutboundConfigs so cf.Build
	// does not rebuild them or emit duplicate deprecation warnings.
	cf.OutboundConfigs = nil
	coreConfig, err := cf.Build()
	if err != nil {
		return nil, err
	}

	builtOutbounds := make([]*xray_core.OutboundHandlerConfig, 0, len(entries))
	for _, entry := range entries {
		if entry.built != nil && !dropped[entry.tag] {
			builtOutbounds = append(builtOutbounds, entry.built)
		}
	}
	coreConfig.Outbound = builtOutbounds

	if ext != nil && ext.MultiObservatory != nil {
		injectMultiObservatory(coreConfig, ext.MultiObservatory, obsPrune)
	} else if ext != nil && ext.BurstObservatory != nil {
		injectBurstObservatoryAsMulti(coreConfig, ext.BurstObservatory, obsPrune)
	}
	injectCompatService(coreConfig)
	injectRequestLogger(coreConfig)
	reorderAppsForAPIReadiness(coreConfig)
	if custom != nil && len(custom.inbounds) > 0 {
		customInbounds, err := buildCustomInbounds(custom.inbounds)
		if err != nil {
			return nil, err
		}
		coreConfig.Inbound = append(coreConfig.Inbound, customInbounds...)
	}
	return coreConfig, nil
}

// buildConfigFromFiles is our replacement for xray's serial.BuildConfig.
// It strips anytls/juicity/tuic outbounds before xray's infra/conf processes them,
// then appends them as manually-built OutboundHandlerConfig entries.
func buildConfigFromFiles(files []*xray_core.ConfigSource) (*xray_core.Config, error) {
	cf := &xray_conf.Config{}
	var ext *extendedJSON
	allCustoms := &customConfig{}

	for i, file := range files {
		errors.LogInfo(context.Background(), "v2raya-core: reading config: ", file)
		r, err := confloader.LoadConfig(file.Name)
		if err != nil {
			return nil, errors.New("failed to read config: ", file).Base(err)
		}
		raw, err := io.ReadAll(r)
		if err != nil {
			return nil, errors.New("failed to read config bytes: ", file).Base(err)
		}

		// Strip custom protocols before passing to xray.
		modified, customs, err := stripCustom(raw)
		if err != nil {
			return nil, errors.New("failed to strip custom protocols: ", file).Base(err)
		}
		allCustoms.merge(customs)

		c, err := conf_serial.DecodeJSONConfig(bytes.NewReader(modified))
		if err != nil {
			return nil, errors.New("failed to decode config: ", file).Base(err)
		}
		if i == 0 {
			*cf = *c
		} else {
			cf.Override(c, file.Name)
		}

		e := &extendedJSON{}
		_ = json.Unmarshal(raw, e)
		if e.MultiObservatory != nil || e.BurstObservatory != nil {
			ext = e
		}
	}

	return buildResilientCoreConfig(cf, ext, allCustoms)
}

func init() {
	// Override ConfigBuilderForFiles so that when core.LoadConfig is called with cmdarg.Arg,
	// custom protocols (anytls, juicity, tuic) are stripped before xray's infra/conf processes them,
	// then appended as fully built OutboundHandlerConfig entries.
	xray_core.ConfigBuilderForFiles = buildConfigFromFiles

	common.Must(xray_core.RegisterConfigLoader(&xray_core.ConfigFormat{
		Name:      "JSON",
		Extension: []string{"json"},
		Loader: func(input interface{}) (*xray_core.Config, error) {
			var ext *extendedJSON
			allCustoms := &customConfig{}

			switch v := input.(type) {
			case cmdarg.Arg:
				cf := &xray_conf.Config{}
				for i, arg := range v {
					errors.LogInfo(context.Background(), "v2raya-core: reading config: ", arg)
					c, e, customs, err := loadAndExtend(arg)
					if err != nil {
						return nil, err
					}
					if i == 0 {
						*cf = *c
					} else {
						cf.Override(c, arg)
					}
					// Use extensions from the last file that defines them.
					if e != nil && (e.MultiObservatory != nil || e.BurstObservatory != nil) {
						ext = e
					}
					allCustoms.merge(customs)
				}
				return buildResilientCoreConfig(cf, ext, allCustoms)

			case io.Reader:
				raw, err := io.ReadAll(v)
				if err != nil {
					return nil, errors.New("failed to read config reader").Base(err)
				}
				modified, customs, err := stripCustom(raw)
				if err != nil {
					return nil, errors.New("failed to strip custom protocols").Base(err)
				}
				c, err := conf_serial.DecodeJSONConfig(bytes.NewReader(modified))
				if err != nil {
					return nil, errors.New("failed to decode JSON config").Base(err)
				}
				e := &extendedJSON{}
				_ = json.Unmarshal(raw, e)
				return buildResilientCoreConfig(c, e, customs)

			default:
				return nil, errors.New("unknown config input type")
			}
		},
	}))
}
