package configure

type ObservatoryType string

func (t ObservatoryType) String() string {
	return string(t)
}

const (
	LeastPing       ObservatoryType = "leastping"
	StickyLeastPing ObservatoryType = "stickyleastping"
	StickyFailover  ObservatoryType = "stickyfailover"
	LeastLoad       ObservatoryType = "leastload"
	RoundRobin      ObservatoryType = "roundrobin"
	Random          ObservatoryType = "random"
)

const (
	FailoverRecoveryKeep   = "keep"
	FailoverRecoveryReturn = "return"
	FailoverRecoveryFaster = "faster"

	DefaultStickyToleranceMs     = 30
	MinStickyToleranceMs         = 0
	MaxStickyToleranceMs         = 2000
	DefaultStickyConsecutiveWins = 3
	MinStickyConsecutiveWins     = 1
	MaxStickyConsecutiveWins     = 10
	DefaultStickyMinDwellMinutes = 10
	MinStickyMinDwellMinutes     = 0
	MaxStickyMinDwellMinutes     = 1440

	DefaultFailoverFailures    = 3
	MinFailoverFailures        = 1
	MaxFailoverFailures        = 10
	DefaultRecoverySuccesses   = 5
	MinRecoverySuccesses       = 1
	MaxRecoverySuccesses       = 30
	DefaultRecoveryMinDwellMin = 10
	DefaultRecoveryAdvantageMs = 30
	MinRecoveryAdvantageMs     = 1
	MaxRecoveryAdvantageMs     = 2000
)

func (t ObservatoryType) IsSticky() bool {
	return t == StickyLeastPing || t == StickyFailover
}

// NativeBalancerStrategy maps custom sticky group types to xray-core's native
// balancer strategy ("leastping"); native strategies are returned unchanged.
func (t ObservatoryType) NativeBalancerStrategy() string {
	if t.IsSticky() {
		return LeastPing.String()
	}
	return t.String()
}

func intPtr(v int) *int {
	return &v
}

type StickyLeastPingSetting struct {
	ToleranceMs     *int `json:"toleranceMs,omitempty"`
	ConsecutiveWins *int `json:"consecutiveWins,omitempty"`
	MinDwellMinutes *int `json:"minDwellMinutes,omitempty"`
}

func DefaultStickyLeastPingSetting() *StickyLeastPingSetting {
	return &StickyLeastPingSetting{
		ToleranceMs:     intPtr(DefaultStickyToleranceMs),
		ConsecutiveWins: intPtr(DefaultStickyConsecutiveWins),
		MinDwellMinutes: intPtr(DefaultStickyMinDwellMinutes),
	}
}

func (s *StickyLeastPingSetting) Normalized() *StickyLeastPingSetting {
	out := DefaultStickyLeastPingSetting()
	if s == nil {
		return out
	}
	if s.ToleranceMs != nil {
		out.ToleranceMs = intPtr(*s.ToleranceMs)
	}
	if s.ConsecutiveWins != nil {
		out.ConsecutiveWins = intPtr(*s.ConsecutiveWins)
	}
	if s.MinDwellMinutes != nil {
		out.MinDwellMinutes = intPtr(*s.MinDwellMinutes)
	}
	return out
}

func (s *StickyLeastPingSetting) Equal(other *StickyLeastPingSetting) bool {
	if s == nil || other == nil {
		return s == other
	}
	return equalIntPtr(s.ToleranceMs, other.ToleranceMs) &&
		equalIntPtr(s.ConsecutiveWins, other.ConsecutiveWins) &&
		equalIntPtr(s.MinDwellMinutes, other.MinDwellMinutes)
}

type FailoverRecoverySetting struct {
	Mode                 string `json:"mode,omitempty"`
	ConsecutiveSuccesses *int   `json:"consecutiveSuccesses,omitempty"`
	MinDwellMinutes      *int   `json:"minDwellMinutes,omitempty"`
	LatencyAdvantageMs   *int   `json:"latencyAdvantageMs,omitempty"`
}

func DefaultFailoverRecoverySetting(mode string) *FailoverRecoverySetting {
	if mode == "" {
		mode = FailoverRecoveryKeep
	}
	return &FailoverRecoverySetting{
		Mode:                 mode,
		ConsecutiveSuccesses: intPtr(DefaultRecoverySuccesses),
		MinDwellMinutes:      intPtr(DefaultRecoveryMinDwellMin),
		LatencyAdvantageMs:   intPtr(DefaultRecoveryAdvantageMs),
	}
}

func (s *FailoverRecoverySetting) Normalized(defaultMode string) *FailoverRecoverySetting {
	out := DefaultFailoverRecoverySetting(defaultMode)
	if s == nil {
		return out
	}
	if s.Mode != "" {
		out.Mode = s.Mode
	}
	if s.ConsecutiveSuccesses != nil {
		out.ConsecutiveSuccesses = intPtr(*s.ConsecutiveSuccesses)
	}
	if s.MinDwellMinutes != nil {
		out.MinDwellMinutes = intPtr(*s.MinDwellMinutes)
	}
	if s.LatencyAdvantageMs != nil {
		out.LatencyAdvantageMs = intPtr(*s.LatencyAdvantageMs)
	}
	return out
}

func (s *FailoverRecoverySetting) Equal(other *FailoverRecoverySetting) bool {
	if s == nil || other == nil {
		return s == other
	}
	return s.Mode == other.Mode &&
		equalIntPtr(s.ConsecutiveSuccesses, other.ConsecutiveSuccesses) &&
		equalIntPtr(s.MinDwellMinutes, other.MinDwellMinutes) &&
		equalIntPtr(s.LatencyAdvantageMs, other.LatencyAdvantageMs)
}

type StickyFailoverSetting struct {
	// PreferredNode is the share link of the user-selected primary member;
	// empty means auto-select the lowest-latency healthy member on startup.
	PreferredNode       string                   `json:"preferredNode,omitempty"`
	ConsecutiveFailures *int                     `json:"consecutiveFailures,omitempty"`
	AutoRecovery        *FailoverRecoverySetting `json:"autoRecovery,omitempty"`
	ManualRecovery      *FailoverRecoverySetting `json:"manualRecovery,omitempty"`
}

func DefaultStickyFailoverSetting() *StickyFailoverSetting {
	return &StickyFailoverSetting{
		PreferredNode:       "",
		ConsecutiveFailures: intPtr(DefaultFailoverFailures),
		AutoRecovery:        DefaultFailoverRecoverySetting(FailoverRecoveryKeep),
		ManualRecovery:      DefaultFailoverRecoverySetting(FailoverRecoveryReturn),
	}
}

func (s *StickyFailoverSetting) Normalized() *StickyFailoverSetting {
	out := DefaultStickyFailoverSetting()
	if s == nil {
		return out
	}
	out.PreferredNode = s.PreferredNode
	if s.ConsecutiveFailures != nil {
		out.ConsecutiveFailures = intPtr(*s.ConsecutiveFailures)
	}
	out.AutoRecovery = s.AutoRecovery.Normalized(FailoverRecoveryKeep)
	out.ManualRecovery = s.ManualRecovery.Normalized(FailoverRecoveryReturn)
	return out
}

// ActiveRecovery returns the recovery configuration governing the current
// preferred-node mode (manual when PreferredNode is non-empty, else auto).
func (s *StickyFailoverSetting) ActiveRecovery(hasManualPreferred bool) *FailoverRecoverySetting {
	norm := s.Normalized()
	if hasManualPreferred {
		return norm.ManualRecovery
	}
	return norm.AutoRecovery
}

func (s *StickyFailoverSetting) Equal(other *StickyFailoverSetting) bool {
	if s == nil || other == nil {
		return s == other
	}
	return s.PreferredNode == other.PreferredNode &&
		equalIntPtr(s.ConsecutiveFailures, other.ConsecutiveFailures) &&
		s.AutoRecovery.Equal(other.AutoRecovery) &&
		s.ManualRecovery.Equal(other.ManualRecovery)
}

func equalIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

type OutboundSetting struct {
	ProbeURL      string          `json:"probeURL"`
	ProbeInterval string          `json:"probeInterval"`
	Type          ObservatoryType `json:"type"`
	// Selected is the share link of the member the group routes through
	// alone; empty means every member, balanced by the observatory. A link
	// that matches no member is ignored, so a removed or renamed node
	// falls back to balancing instead of breaking the group.
	Selected        string                  `json:"selected,omitempty"`
	StickyLeastPing *StickyLeastPingSetting `json:"stickyLeastPing,omitempty"`
	StickyFailover  *StickyFailoverSetting  `json:"stickyFailover,omitempty"`
}

func (s OutboundSetting) Equal(other OutboundSetting) bool {
	return s.ProbeURL == other.ProbeURL &&
		s.ProbeInterval == other.ProbeInterval &&
		s.Type == other.Type &&
		s.Selected == other.Selected &&
		s.StickyLeastPing.Equal(other.StickyLeastPing) &&
		s.StickyFailover.Equal(other.StickyFailover)
}

// DefaultOutboundSetting returns an OutboundSetting with default values.
func DefaultOutboundSetting() OutboundSetting {
	return OutboundSetting{
		ProbeURL:      DefaultProbeURL,
		ProbeInterval: DefaultProbeInterval,
		Type:          ObservatoryType(DefaultOutboundType),
	}
}
