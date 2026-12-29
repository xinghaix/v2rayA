package v2ray

import (
	"net"
	"net/url"
	"time"

	"github.com/go-leo/slicex"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray/where"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

func (t *Template) SetAPI(serverData *ServerData) (port int, err error) {
	// find a valid port
	config := configure.GetPortsNotNil()
	if config.Api.Port != 0 {
		port = config.Api.Port
	} else {
		for {
			if l, err := net.Listen("tcp4", "127.0.0.1:0"); err == nil {
				port = l.Addr().(*net.TCPAddr).Port
				_ = l.Close()
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
	services := []string{
		"LoggerService",
		"StatsService",
	}
	services = slicex.Uniq(append(services, config.Api.Services...))
	// observatory
	if serverData != nil {
		var minProbeInterval time.Duration
		outbounds := t.outNames()
		if t.GroupStrategies == nil {
			t.GroupStrategies = make(map[string]string)
		}
		for outbound, isGroup := range outbounds {
			if !isGroup {
				continue
			}

			setting := serverData.OutboundName2Setting[outbound]
			strategy := setting.Type
			t.GroupStrategies[outbound] = strategy.String()
			interval, err := time.ParseDuration(setting.ProbeInterval)
			if err != nil {
				log.Warn("observatory: %v", err)
				interval = 10 * time.Second
			}
			if interval > 0 && (minProbeInterval == 0 || interval < minProbeInterval) {
				minProbeInterval = interval
			}
			var selector []string
			selectorSet := make(map[string]struct{}, len(serverData.OutboundName2ServerObjs[outbound]))
			for _, vi := range serverData.OutboundName2ServerObjs[outbound] {
				tag := GroupWrapper(vi.GetName())
				selector = append(selector, tag)
				selectorSet[tag] = struct{}{}
			}

			resolveMemberTag := func(link string) string {
				if link == "" {
					return ""
				}
				obj, ok := serverData.Link2ServerObj[link]
				if !ok || obj == nil {
					return ""
				}
				tag := GroupWrapper(obj.GetName())
				if _, inGroup := selectorSet[tag]; inGroup {
					return tag
				}
				return ""
			}

			// Keep fallback inside this group, never the global default or direct.
			fallback := "block"
			if len(selector) > 0 {
				fallback = selector[0]
			}

			var stickyPolicy *coreObj.StickyPolicy
			if strategy.IsSticky() {
				initialStickyTag := resolveMemberTag(configure.GetOutboundStickyNode(outbound))
				if strategy == configure.StickyFailover {
					sf := setting.StickyFailover.Normalized()
					preferredTag := resolveMemberTag(sf.PreferredNode)
					rec := sf.ActiveRecovery(preferredTag != "")
					stickyPolicy = &coreObj.StickyPolicy{
						Type:                    strategy.String(),
						InitialStickyTag:        initialStickyTag,
						PreferredTag:            preferredTag,
						ConsecutiveFailures:     *sf.ConsecutiveFailures,
						RecoveryMode:            rec.Mode,
						RecoverySuccesses:       *rec.ConsecutiveSuccesses,
						RecoveryMinDwellMinutes: rec.MinDwellMinutes,
						RecoveryAdvantageMs:     *rec.LatencyAdvantageMs,
					}
					if preferredTag != "" && !(rec.Mode == configure.FailoverRecoveryKeep && initialStickyTag != "") {
						fallback = preferredTag
					} else if initialStickyTag != "" {
						fallback = initialStickyTag
					}
				} else {
					slp := setting.StickyLeastPing.Normalized()
					stickyPolicy = &coreObj.StickyPolicy{
						Type:             strategy.String(),
						InitialStickyTag: initialStickyTag,
						ToleranceMs:      slp.ToleranceMs,
						ConsecutiveWins:  *slp.ConsecutiveWins,
						MinDwellMinutes:  slp.MinDwellMinutes,
					}
					if initialStickyTag != "" {
						fallback = initialStickyTag
					}
				}
			}

			t.Routing.Balancers = append(t.Routing.Balancers, coreObj.Balancer{
				Tag:         outbound,
				Selector:    selector,
				FallbackTag: fallback,
				Strategy: coreObj.BalancerStrategy{
					Type: strategy.NativeBalancerStrategy(),
				},
			})

			probeUrl := setting.ProbeURL
			if _, err := url.Parse(probeUrl); err != nil {
				log.Warn("observatory: %v", err)
				probeUrl = "https://gstatic.com/generate_204"
			}

			// An explicit fallback enables health filtering for random and round-robin.
			if t.MultiObservatory == nil {
				t.MultiObservatory = &coreObj.MultiObservatory{}
			}
			t.MultiObservatory.Observers = append(t.MultiObservatory.Observers, coreObj.ObservatoryItem{
				Tag: outbound,
				Settings: coreObj.Observatory{
					SubjectSelector: selector,
					ProbeURL:        probeUrl,
					ProbeInterval:   interval.String(),
				},
				StickyPolicy: stickyPolicy,
			})
		}
		if t.MultiObservatory != nil || t.Observatory != nil {
			// v2raya_core supports ObservatoryService via the v2ray-compat gRPC path.
			if t.Variant == where.V2rayaCore {

				var observatoryTags []string
				for name, isGroup := range t.outNames() {
					if isGroup {
						observatoryTags = append(observatoryTags, name)
					}
				}
				bgInterval := observatoryBackgroundInterval(minProbeInterval)
				t.ApiCloses = append(t.ApiCloses, observatoryProducer(port, observatoryTags, bgInterval, t.HasAutoPinCandidates()))
			}
		}
	}
	t.API = &coreObj.APIObject{
		Tag:      "api-out",
		Services: services,
	}
	t.Stats = &struct{}{}
	if t.Policy == nil {
		t.Policy = &coreObj.Policy{}
	}
	t.Policy.System.StatsOutboundUplink = true
	t.Policy.System.StatsOutboundDownlink = true
	t.ApiCloses = append(t.ApiCloses, TrafficProducer(port))

	t.Inbounds = append(t.Inbounds, coreObj.Inbound{
		Port:     port,
		Protocol: "dokodemo-door",
		Listen:   "127.0.0.1",
		Settings: &coreObj.InboundSettings{
			Address: "127.0.0.1",
		},
		Tag: "api-in",
	})
	t.Routing.Rules = append(t.Routing.Rules, coreObj.RoutingRule{
		Type:        "field",
		InboundTag:  []string{"api-in"},
		OutboundTag: "api-out",
	})
	t.ApiPort = port
	return port, nil
}
