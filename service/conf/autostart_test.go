package conf

import "testing"

func TestParseAutoStartEnv(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		got, err := ParseAutoStartEnv(&Params{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.HasAny() {
			t.Fatalf("expected empty env, got %+v", got)
		}
	})

	t.Run("valid values", func(t *testing.T) {
		got, err := ParseAutoStartEnv(&Params{
			AutoStartPolicy:        " Recover ",
			AutoStartDelay:         "15",
			AutoStartMaxRetries:    "4",
			AutoStartRetryInterval: "10",
			AutoStartRetryBackoff:  "off",
			AutoStartMaxDuration:   "0",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !got.HasAny() {
			t.Fatal("expected HasAny to be true")
		}
		if got.Policy == nil || *got.Policy != "recover" {
			t.Errorf("policy = %v, want recover", got.Policy)
		}
		if got.Delay == nil || *got.Delay != 15 {
			t.Errorf("delay = %v, want 15", got.Delay)
		}
		if got.MaxRetries == nil || *got.MaxRetries != 4 {
			t.Errorf("maxRetries = %v, want 4", got.MaxRetries)
		}
		if got.RetryInterval == nil || *got.RetryInterval != 10 {
			t.Errorf("retryInterval = %v, want 10", got.RetryInterval)
		}
		if got.RetryBackoff == nil || *got.RetryBackoff != false {
			t.Errorf("retryBackoff = %v, want false", got.RetryBackoff)
		}
		if got.MaxDuration == nil || *got.MaxDuration != 0 {
			t.Errorf("maxDuration = %v, want 0", got.MaxDuration)
		}
	})

	for _, tc := range []struct {
		name string
		p    Params
	}{
		{"invalid policy", Params{AutoStartPolicy: "force"}},
		{"negative delay", Params{AutoStartDelay: "-1"}},
		{"huge delay", Params{AutoStartDelay: "601"}},
		{"non-int retries", Params{AutoStartMaxRetries: "abc"}},
		{"retries too high", Params{AutoStartMaxRetries: "21"}},
		{"interval zero", Params{AutoStartRetryInterval: "0"}},
		{"interval too high", Params{AutoStartRetryInterval: "301"}},
		{"invalid backoff", Params{AutoStartRetryBackoff: "maybe"}},
		{"negative duration", Params{AutoStartMaxDuration: "-5"}},
		{"duration too high", Params{AutoStartMaxDuration: "3601"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAutoStartEnv(&tc.p); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
