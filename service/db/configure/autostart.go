package configure

import (
	"fmt"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
)

const (
	DefaultAutoStartRetryInterval = 5
	DefaultAutoStartMaxDuration   = 120
)

// ResolveAutoStartPolicy maps a stored policy onto a supported value. An empty
// policy falls back to default (upstream behavior); an unrecognized value fails
// safe to off rather than unexpectedly starting the proxy.
func ResolveAutoStartPolicy(setting *Setting) AutoStartPolicy {
	if setting == nil {
		return AutoStartPolicyDefault
	}
	switch setting.AutoStartPolicy {
	case "", AutoStartPolicyDefault:
		return AutoStartPolicyDefault
	case AutoStartPolicyRecover:
		return AutoStartPolicyRecover
	case AutoStartPolicyAlways:
		return AutoStartPolicyAlways
	case AutoStartPolicyOff:
		return AutoStartPolicyOff
	default:
		return AutoStartPolicyOff
	}
}

// ValidateAutoStartPolicy rejects a policy this build does not support.
func ValidateAutoStartPolicy(policy AutoStartPolicy) error {
	switch policy {
	case "", AutoStartPolicyDefault, AutoStartPolicyRecover, AutoStartPolicyAlways, AutoStartPolicyOff:
		return nil
	}
	return fmt.Errorf("unknown autoStartPolicy %q; use default, recover, always or off", string(policy))
}

// ValidateAutoStartSetting checks that all startup auto-start parameters stay
// within safe bounds.
func ValidateAutoStartSetting(setting *Setting) error {
	if setting == nil {
		return nil
	}
	if err := ValidateAutoStartPolicy(setting.AutoStartPolicy); err != nil {
		return err
	}
	if setting.AutoStartDelay < conf.AutoStartDelayMin || setting.AutoStartDelay > conf.AutoStartDelayMax {
		return fmt.Errorf("autoStartDelay %d is out of range; use %d-%d", setting.AutoStartDelay, conf.AutoStartDelayMin, conf.AutoStartDelayMax)
	}
	if setting.AutoStartMaxRetries < conf.AutoStartMaxRetriesMin || setting.AutoStartMaxRetries > conf.AutoStartMaxRetriesMax {
		return fmt.Errorf("autoStartMaxRetries %d is out of range; use %d-%d", setting.AutoStartMaxRetries, conf.AutoStartMaxRetriesMin, conf.AutoStartMaxRetriesMax)
	}
	if setting.AutoStartRetryInterval < conf.AutoStartRetryIntervalMin || setting.AutoStartRetryInterval > conf.AutoStartRetryIntervalMax {
		return fmt.Errorf("autoStartRetryInterval %d is out of range; use %d-%d", setting.AutoStartRetryInterval, conf.AutoStartRetryIntervalMin, conf.AutoStartRetryIntervalMax)
	}
	if setting.AutoStartMaxDuration < conf.AutoStartMaxDurationMin || setting.AutoStartMaxDuration > conf.AutoStartMaxDurationMax {
		return fmt.Errorf("autoStartMaxDuration %d is out of range; use %d-%d", setting.AutoStartMaxDuration, conf.AutoStartMaxDurationMin, conf.AutoStartMaxDurationMax)
	}
	return nil
}

// AutoStartChanged reports whether any startup auto-start field differs
// between two settings snapshots.
func AutoStartChanged(a, b *Setting) bool {
	if a == nil || b == nil {
		return a != b
	}
	return a.AutoStartPolicy != b.AutoStartPolicy ||
		a.AutoStartDelay != b.AutoStartDelay ||
		a.AutoStartMaxRetries != b.AutoStartMaxRetries ||
		a.AutoStartRetryInterval != b.AutoStartRetryInterval ||
		a.AutoStartRetryBackoff != b.AutoStartRetryBackoff ||
		a.AutoStartMaxDuration != b.AutoStartMaxDuration
}

// SetAutoStartUserModified records that the user explicitly saved startup
// auto-start settings via the UI/API so persisted DB values take precedence
// over environment variables on subsequent restarts.
func SetAutoStartUserModified(modified bool) error {
	return db.Set("system", "autoStartUserModified", modified)
}

// GetAutoStartUserModified reports whether startup auto-start settings have
// been explicitly modified and persisted by the user.
func GetAutoStartUserModified() bool {
	var modified bool
	_ = db.Get("system", "autoStartUserModified", &modified)
	return modified
}

// SeedAutoStartFromEnv seeds startup auto-start fields from parsed CLI/env
// values and persists them into the settings store, unless the user has
// already explicitly modified startup auto-start settings in the UI/API.
func SeedAutoStartFromEnv(env conf.AutoStartEnv) (bool, error) {
	if !env.HasAny() {
		return false, nil
	}
	if GetAutoStartUserModified() {
		return false, nil
	}
	s := GetSettingNotNil()
	before := *s
	if env.Policy != nil {
		s.AutoStartPolicy = AutoStartPolicy(*env.Policy)
	}
	if env.Delay != nil {
		s.AutoStartDelay = *env.Delay
	}
	if env.MaxRetries != nil {
		s.AutoStartMaxRetries = *env.MaxRetries
	}
	if env.RetryInterval != nil {
		s.AutoStartRetryInterval = *env.RetryInterval
	}
	if env.RetryBackoff != nil {
		s.AutoStartRetryBackoff = *env.RetryBackoff
	}
	if env.MaxDuration != nil {
		s.AutoStartMaxDuration = *env.MaxDuration
	}
	if err := ValidateAutoStartSetting(s); err != nil {
		return false, err
	}
	// Persist whenever the DB did not yet store the seeded values (including
	// when an env var explicitly pins a value that matches the in-memory default).
	b, rawErr := db.GetRaw("system", "setting")
	missingInDB := rawErr != nil || b == nil ||
		(env.Policy != nil && !isJSONFieldExists(b, "autoStartPolicy")) ||
		(env.Delay != nil && !isJSONFieldExists(b, "autoStartDelay")) ||
		(env.MaxRetries != nil && !isJSONFieldExists(b, "autoStartMaxRetries")) ||
		(env.RetryInterval != nil && !isJSONFieldExists(b, "autoStartRetryInterval")) ||
		(env.RetryBackoff != nil && !isJSONFieldExists(b, "autoStartRetryBackoff")) ||
		(env.MaxDuration != nil && !isJSONFieldExists(b, "autoStartMaxDuration"))
	if !AutoStartChanged(&before, s) && !missingInDB {
		return false, nil
	}
	if err := SetSetting(s); err != nil {
		return false, err
	}
	return true, nil
}
