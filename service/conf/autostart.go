package conf

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	AutoStartDelayMin         = 0
	AutoStartDelayMax         = 600
	AutoStartMaxRetriesMin    = 0
	AutoStartMaxRetriesMax    = 20
	AutoStartRetryIntervalMin = 1
	AutoStartRetryIntervalMax = 300
	AutoStartMaxDurationMin   = 0
	AutoStartMaxDurationMax   = 3600
)

// AutoStartEnv holds the optional auto-start values supplied via flags or
// V2RAYA_AUTO_START_* environment variables. Nil fields were not provided.
type AutoStartEnv struct {
	Policy        *string
	Delay         *int
	MaxRetries    *int
	RetryInterval *int
	RetryBackoff  *bool
	MaxDuration   *int
}

func (e AutoStartEnv) HasAny() bool {
	return e.Policy != nil ||
		e.Delay != nil ||
		e.MaxRetries != nil ||
		e.RetryInterval != nil ||
		e.RetryBackoff != nil ||
		e.MaxDuration != nil
}

func parseIntRange(name, raw string, min, max int) (*int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return nil, fmt.Errorf("%s=%q must be an integer", name, raw)
	}
	if v < min || v > max {
		return nil, fmt.Errorf("%s=%d is out of range (%d-%d)", name, v, min, max)
	}
	return &v, nil
}

func parseOptionalBool(name, raw string) (*bool, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return nil, nil
	}
	switch s {
	case "on", "true", "1", "yes":
		v := true
		return &v, nil
	case "off", "false", "0", "no":
		v := false
		return &v, nil
	default:
		return nil, fmt.Errorf("%s=%q must be on/off or true/false", name, raw)
	}
}

// ParseAutoStartEnv parses and validates the auto-start fields of Params.
func ParseAutoStartEnv(p *Params) (AutoStartEnv, error) {
	var out AutoStartEnv
	if p == nil {
		return out, nil
	}
	if s := strings.ToLower(strings.TrimSpace(p.AutoStartPolicy)); s != "" {
		switch s {
		case "default", "recover", "always", "off":
			out.Policy = &s
		default:
			return AutoStartEnv{}, fmt.Errorf("auto-start-policy=%q must be one of default, recover, always, off", p.AutoStartPolicy)
		}
	}
	var err error
	if out.Delay, err = parseIntRange("auto-start-delay", p.AutoStartDelay, AutoStartDelayMin, AutoStartDelayMax); err != nil {
		return AutoStartEnv{}, err
	}
	if out.MaxRetries, err = parseIntRange("auto-start-max-retries", p.AutoStartMaxRetries, AutoStartMaxRetriesMin, AutoStartMaxRetriesMax); err != nil {
		return AutoStartEnv{}, err
	}
	if out.RetryInterval, err = parseIntRange("auto-start-retry-interval", p.AutoStartRetryInterval, AutoStartRetryIntervalMin, AutoStartRetryIntervalMax); err != nil {
		return AutoStartEnv{}, err
	}
	if out.RetryBackoff, err = parseOptionalBool("auto-start-retry-backoff", p.AutoStartRetryBackoff); err != nil {
		return AutoStartEnv{}, err
	}
	if out.MaxDuration, err = parseIntRange("auto-start-max-duration", p.AutoStartMaxDuration, AutoStartMaxDurationMin, AutoStartMaxDurationMax); err != nil {
		return AutoStartEnv{}, err
	}
	return out, nil
}
