package configure

import (
	"testing"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db"
)

func setupAutoStartTestDB(t *testing.T) {
	t.Helper()
	env := conf.GetEnvironmentConfig()
	old := env.Config
	env.Config = t.TempDir()
	_ = db.Close()
	if err := db.Open(); err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		env.Config = old
	})
}

func TestGetSettingNotNilAutoStartDefaultsAndZeroPreservation(t *testing.T) {
	setupAutoStartTestDB(t)

	// Legacy setting without any autoStart* fields gets safe defaults.
	if err := db.Set("system", "setting", map[string]interface{}{"logLevel": "info", "transparent": "close"}); err != nil {
		t.Fatal(err)
	}
	s := GetSettingNotNil()
	if s.AutoStartPolicy != AutoStartPolicyDefault {
		t.Errorf("AutoStartPolicy = %q, want %q", s.AutoStartPolicy, AutoStartPolicyDefault)
	}
	if s.AutoStartDelay != 0 || s.AutoStartMaxRetries != 0 {
		t.Errorf("delay=%d retries=%d, want 0, 0", s.AutoStartDelay, s.AutoStartMaxRetries)
	}
	if s.AutoStartRetryInterval != DefaultAutoStartRetryInterval {
		t.Errorf("RetryInterval = %d, want %d", s.AutoStartRetryInterval, DefaultAutoStartRetryInterval)
	}
	if !s.AutoStartRetryBackoff {
		t.Error("AutoStartRetryBackoff = false, want true by default")
	}
	if s.AutoStartMaxDuration != DefaultAutoStartMaxDuration {
		t.Errorf("MaxDuration = %d, want %d", s.AutoStartMaxDuration, DefaultAutoStartMaxDuration)
	}

	// Explicit zeros and false must survive round-tripping through SetSetting/GetSettingNotNil.
	s.AutoStartPolicy = AutoStartPolicyRecover
	s.AutoStartDelay = 0
	s.AutoStartMaxRetries = 0
	s.AutoStartRetryInterval = 12
	s.AutoStartRetryBackoff = false
	s.AutoStartMaxDuration = 0
	if err := SetSetting(s); err != nil {
		t.Fatal(err)
	}
	got := GetSettingNotNil()
	if got.AutoStartPolicy != AutoStartPolicyRecover ||
		got.AutoStartDelay != 0 ||
		got.AutoStartMaxRetries != 0 ||
		got.AutoStartRetryInterval != 12 ||
		got.AutoStartRetryBackoff != false ||
		got.AutoStartMaxDuration != 0 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestSeedAutoStartFromEnvPrecedence(t *testing.T) {
	setupAutoStartTestDB(t)

	// 1. Seed from env persists into DB.
	env, err := conf.ParseAutoStartEnv(&conf.Params{
		AutoStartPolicy:        "recover",
		AutoStartDelay:         "10",
		AutoStartMaxRetries:    "4",
		AutoStartRetryInterval: "8",
		AutoStartRetryBackoff:  "off",
		AutoStartMaxDuration:   "90",
	})
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := SeedAutoStartFromEnv(env)
	if err != nil || !seeded {
		t.Fatalf("SeedAutoStartFromEnv = (%v, %v), want (true, nil)", seeded, err)
	}
	s := GetSettingNotNil()
	if s.AutoStartPolicy != AutoStartPolicyRecover ||
		s.AutoStartDelay != 10 ||
		s.AutoStartMaxRetries != 4 ||
		s.AutoStartRetryInterval != 8 ||
		s.AutoStartRetryBackoff != false ||
		s.AutoStartMaxDuration != 90 {
		t.Fatalf("seeded setting mismatch: %+v", s)
	}

	// 2. Restarting without env keeps the persisted values.
	seeded, err = SeedAutoStartFromEnv(conf.AutoStartEnv{})
	if err != nil || seeded {
		t.Fatalf("empty env seed = (%v, %v), want (false, nil)", seeded, err)
	}
	if GetSettingNotNil().AutoStartPolicy != AutoStartPolicyRecover {
		t.Fatal("persisted policy was lost when env was empty")
	}

	// 3. Before any UI modification, updated compose env vars update the DB.
	envAlways, err := conf.ParseAutoStartEnv(&conf.Params{AutoStartPolicy: "always"})
	if err != nil {
		t.Fatal(err)
	}
	seeded, err = SeedAutoStartFromEnv(envAlways)
	if err != nil || !seeded {
		t.Fatalf("updated env seed = (%v, %v), want (true, nil)", seeded, err)
	}
	if GetSettingNotNil().AutoStartPolicy != AutoStartPolicyAlways {
		t.Fatalf("policy = %q, want always", GetSettingNotNil().AutoStartPolicy)
	}

	// 4. Once modified via UI/API, subsequent restarts keep persisted DB values over env.
	s = GetSettingNotNil()
	s.AutoStartPolicy = AutoStartPolicyOff
	s.AutoStartMaxRetries = 2
	if err := SetSetting(s); err != nil {
		t.Fatal(err)
	}
	if err := SetAutoStartUserModified(true); err != nil {
		t.Fatal(err)
	}
	seeded, err = SeedAutoStartFromEnv(env)
	if err != nil || seeded {
		t.Fatalf("seed after user modification = (%v, %v), want (false, nil)", seeded, err)
	}
	got := GetSettingNotNil()
	if got.AutoStartPolicy != AutoStartPolicyOff || got.AutoStartMaxRetries != 2 {
		t.Fatalf("user modification was overwritten by env: %+v", got)
	}
}

func TestValidateAutoStartSetting(t *testing.T) {
	valid := NewSetting()
	if err := ValidateAutoStartSetting(valid); err != nil {
		t.Fatalf("default setting rejected: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Setting)
	}{
		{"unknown policy", func(s *Setting) { s.AutoStartPolicy = "unknown" }},
		{"negative delay", func(s *Setting) { s.AutoStartDelay = -1 }},
		{"delay above max", func(s *Setting) { s.AutoStartDelay = 601 }},
		{"negative retries", func(s *Setting) { s.AutoStartMaxRetries = -1 }},
		{"retries above max", func(s *Setting) { s.AutoStartMaxRetries = 21 }},
		{"interval zero", func(s *Setting) { s.AutoStartRetryInterval = 0 }},
		{"interval above max", func(s *Setting) { s.AutoStartRetryInterval = 301 }},
		{"negative max duration", func(s *Setting) { s.AutoStartMaxDuration = -1 }},
		{"max duration above max", func(s *Setting) { s.AutoStartMaxDuration = 3601 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSetting()
			tc.mutate(s)
			if err := ValidateAutoStartSetting(s); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
