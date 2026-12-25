package configure

import (
	"fmt"
	"strings"

	"github.com/v2rayA/v2rayA/db"
)

const (
	outboundsBucket  = "outbounds"
	activeOutboundKey = "active"
)

// GetActiveOutboundRaw returns the raw stored active outbound preference without
// validating membership or applying the default fallback.
func GetActiveOutboundRaw() string {
	var raw string
	_ = db.Get(outboundsBucket, activeOutboundKey, &raw)
	return strings.TrimSpace(raw)
}

// GetActiveOutbound returns the persisted active outbound group if it still
// exists in the configured outbound groups, otherwise DefaultOutboundName.
func GetActiveOutbound() string {
	raw := GetActiveOutboundRaw()
	if raw == "" {
		return DefaultOutboundName
	}
	for _, name := range GetOutbounds() {
		if name == raw {
			return raw
		}
	}
	return DefaultOutboundName
}

// SetActiveOutbound persists outbound as the active default proxy group after
// verifying that it exists in GetOutbounds().
func SetActiveOutbound(outbound string) error {
	trimmed := strings.TrimSpace(outbound)
	if trimmed == "" || trimmed != outbound {
		return fmt.Errorf("outbound %q is not a valid proxy group", outbound)
	}
	for _, name := range GetOutbounds() {
		if name == outbound {
			return db.Set(outboundsBucket, activeOutboundKey, outbound)
		}
	}
	return fmt.Errorf("outbound group %q does not exist", outbound)
}

// ResetActiveOutbound deletes the persisted active outbound preference key so
// GetActiveOutbound falls back to DefaultOutboundName.
func ResetActiveOutbound() error {
	return db.Delete(outboundsBucket, activeOutboundKey)
}

// RestoreOutbound restores a previously removed outbound group along with its
// setting, connected servers, and raw active outbound preference.
func RestoreOutbound(outbound string, setting OutboundSetting, members *NodeRefs, activeRaw string) error {
	if outbound != DefaultOutboundName {
		if err := db.SetAdd(outboundsBucket, "names", outbound); err != nil {
			return err
		}
	}
	if err := SetOutboundSetting(outbound, setting); err != nil {
		return err
	}
	if members != nil && members.Len() > 0 {
		if err := OverwriteConnects(members); err != nil {
			return err
		}
	}
	if activeRaw == "" {
		return ResetActiveOutbound()
	}
	return SetActiveOutbound(activeRaw)
}

// IsBlankOutboundState reports whether this installation has never explicitly
// selected an active outbound, has no connected servers, and only has the
// built-in default "proxy" group.
func IsBlankOutboundState() bool {
	if GetActiveOutboundRaw() != "" {
		return false
	}
	if css := GetConnectedServers(); css != nil && css.Len() > 0 {
		return false
	}
	outbounds := GetOutbounds()
	return len(outbounds) == 1 && outbounds[0] == DefaultOutboundName
}

// ResolveEffectiveOutboundForAvailable selects the runtime effective default
// proxy group from available (key presence indicates a routable group):
// preferred -> DefaultOutboundName ("proxy") -> first available in order -> "".
func ResolveEffectiveOutboundForAvailable(preferred string, available map[string]struct{}, order []string) string {
	if preferred != "" {
		if _, ok := available[preferred]; ok {
			return preferred
		}
	}
	if _, ok := available[DefaultOutboundName]; ok {
		return DefaultOutboundName
	}
	for _, name := range order {
		if _, ok := available[name]; ok {
			return name
		}
	}
	return ""
}

// ResolveEffectiveOutboundFor resolves the effective default proxy group for a
// candidate preferred group against the currently connected servers in DB,
// ignoring any references that belong to disabled subscriptions.
func ResolveEffectiveOutboundFor(preferred string) string {
	order := GetOutbounds()
	disabledSubs := GetDisabledSubscriptionIndexes()
	available := make(map[string]struct{}, len(order))
	for _, name := range order {
		w := GetConnectedServersByOutbound(name)
		if w == nil || w.Len() == 0 {
			continue
		}
		for _, ref := range w.Get() {
			if ref.TYPE == SubscriptionServerType {
				if _, isDisabled := disabledSubs[ref.Sub]; isDisabled {
					continue
				}
			}
			available[name] = struct{}{}
			break
		}
	}
	return ResolveEffectiveOutboundForAvailable(preferred, available, order)
}

// ResolveEffectiveOutbound resolves the effective default proxy group for the
// currently persisted active outbound.
func ResolveEffectiveOutbound() string {
	return ResolveEffectiveOutboundFor(GetActiveOutbound())
}
