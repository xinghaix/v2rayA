package service

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

func init() {
	v2ray.OnBalancerStateUpdateHook = handleBalancerStateUpdate
}

func handleBalancerStateUpdate(outboundName string, state v2ray.BalancerGroupState, selectedLink string) {
	if outboundName == "" {
		return
	}
	strategy := configure.ObservatoryType(state.Strategy)
	if strategy.IsSticky() && selectedLink != "" {
		if err := configure.SetOutboundStickyNode(outboundName, selectedLink); err != nil {
			log.Warn("[outbound] failed to persist sticky node for group %q: %v", outboundName, err)
		}
	}
	// Invalidate cached egress probe results when the active/effective group switches node.
	if outboundName == configure.GetActiveOutbound() || outboundName == configure.ResolveEffectiveOutbound() {
		ResetEgressCache()
	}
}

func validateIntRange(name string, v, minVal, maxVal int) error {
	if v < minVal || v > maxVal {
		return fmt.Errorf("%s must be between %d and %d", name, minVal, maxVal)
	}
	return nil
}

func validateAndNormalizeRecovery(label string, raw *configure.FailoverRecoverySetting, defaultMode string) (*configure.FailoverRecoverySetting, error) {
	norm := raw.Normalized(defaultMode)
	norm.Mode = strings.ToLower(strings.TrimSpace(norm.Mode))
	switch norm.Mode {
	case configure.FailoverRecoveryKeep, configure.FailoverRecoveryReturn, configure.FailoverRecoveryFaster:
	default:
		return nil, fmt.Errorf("%s recovery mode must be keep, return, or faster", label)
	}
	if err := validateIntRange(label+" consecutive successes", *norm.ConsecutiveSuccesses, configure.MinRecoverySuccesses, configure.MaxRecoverySuccesses); err != nil {
		return nil, err
	}
	if err := validateIntRange(label+" minimum dwell minutes", *norm.MinDwellMinutes, configure.MinStickyMinDwellMinutes, configure.MaxStickyMinDwellMinutes); err != nil {
		return nil, err
	}
	if err := validateIntRange(label+" latency advantage", *norm.LatencyAdvantageMs, configure.MinRecoveryAdvantageMs, configure.MaxRecoveryAdvantageMs); err != nil {
		return nil, err
	}
	return norm, nil
}

// NormalizeOutboundSetting validates and normalizes an OutboundSetting, filling
// recommended defaults for omitted sticky strategy fields while preserving
// explicit zeroes and leaving native strategies free of sticky payloads.
func NormalizeOutboundSetting(setting configure.OutboundSetting) (configure.OutboundSetting, error) {
	probeURL, err := url.Parse(setting.ProbeURL)
	if err != nil || probeURL.Host == "" || (probeURL.Scheme != "http" && probeURL.Scheme != "https") {
		return configure.OutboundSetting{}, fmt.Errorf("probe URL must be HTTP or HTTPS")
	}
	interval, err := time.ParseDuration(setting.ProbeInterval)
	if err != nil || interval < time.Second || interval > 365*24*time.Hour {
		return configure.OutboundSetting{}, fmt.Errorf("probe interval must be between 1 second and 365 days")
	}

	out := configure.OutboundSetting{
		ProbeURL:      setting.ProbeURL,
		ProbeInterval: setting.ProbeInterval,
		Type:          setting.Type,
		Selected:      setting.Selected,
	}

	switch setting.Type {
	case configure.LeastPing, configure.LeastLoad, configure.RoundRobin, configure.Random:
		return out, nil
	case configure.StickyLeastPing:
		slp := setting.StickyLeastPing.Normalized()
		if err := validateIntRange("tolerance", *slp.ToleranceMs, configure.MinStickyToleranceMs, configure.MaxStickyToleranceMs); err != nil {
			return configure.OutboundSetting{}, err
		}
		if err := validateIntRange("consecutive wins", *slp.ConsecutiveWins, configure.MinStickyConsecutiveWins, configure.MaxStickyConsecutiveWins); err != nil {
			return configure.OutboundSetting{}, err
		}
		if err := validateIntRange("minimum dwell minutes", *slp.MinDwellMinutes, configure.MinStickyMinDwellMinutes, configure.MaxStickyMinDwellMinutes); err != nil {
			return configure.OutboundSetting{}, err
		}
		out.StickyLeastPing = slp
		return out, nil
	case configure.StickyFailover:
		sf := setting.StickyFailover.Normalized()
		sf.PreferredNode = strings.TrimSpace(sf.PreferredNode)
		if err := validateIntRange("consecutive failures", *sf.ConsecutiveFailures, configure.MinFailoverFailures, configure.MaxFailoverFailures); err != nil {
			return configure.OutboundSetting{}, err
		}
		autoRec, err := validateAndNormalizeRecovery("auto", sf.AutoRecovery, configure.FailoverRecoveryKeep)
		if err != nil {
			return configure.OutboundSetting{}, err
		}
		manualRec, err := validateAndNormalizeRecovery("manual", sf.ManualRecovery, configure.FailoverRecoveryReturn)
		if err != nil {
			return configure.OutboundSetting{}, err
		}
		sf.AutoRecovery = autoRec
		sf.ManualRecovery = manualRec
		out.StickyFailover = sf
		return out, nil
	default:
		return configure.OutboundSetting{}, fmt.Errorf("unsupported group type")
	}
}

func ValidateOutboundSetting(setting configure.OutboundSetting) error {
	_, err := NormalizeOutboundSetting(setting)
	return err
}
