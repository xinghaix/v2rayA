package controller

import (
	"testing"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
)

func TestPutSettingPersistsAndValidatesAutoStart(t *testing.T) {
	resetSetting(t)
	t.Cleanup(func() { _ = configure.SetAutoStartUserModified(false) })
	_ = configure.SetAutoStartUserModified(false)

	// Saving an unrelated field does not mark auto-start as user modified.
	rec := putSettingBody(t, `{"logLevel":"debug"}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("unrelated setting save failed: %s", rec.Body.String())
	}
	if configure.GetAutoStartUserModified() {
		t.Fatal("autoStartUserModified set after changing only logLevel")
	}

	// Saving auto-start settings persists all fields (including explicit zeros/false)
	// and marks auto-start as user modified.
	rec = putSettingBody(t, `{"autoStartPolicy":"recover","autoStartDelay":15,"autoStartMaxRetries":4,"autoStartRetryInterval":10,"autoStartRetryBackoff":false,"autoStartMaxDuration":0}`)
	if code, _ := codeOf(t, rec); code != common.SUCCESS {
		t.Fatalf("valid autoStart save failed: %s", rec.Body.String())
	}
	s := configure.GetSettingNotNil()
	if s.AutoStartPolicy != configure.AutoStartPolicyRecover ||
		s.AutoStartDelay != 15 ||
		s.AutoStartMaxRetries != 4 ||
		s.AutoStartRetryInterval != 10 ||
		s.AutoStartRetryBackoff != false ||
		s.AutoStartMaxDuration != 0 {
		t.Fatalf("persisted auto-start mismatch: %+v", s)
	}
	if !configure.GetAutoStartUserModified() {
		t.Fatal("autoStartUserModified was not set after changing auto-start settings")
	}

	// Invalid policy or out-of-range numbers are rejected without altering stored values.
	for _, body := range []string{
		`{"autoStartPolicy":"bogus"}`,
		`{"autoStartDelay":-1}`,
		`{"autoStartDelay":601}`,
		`{"autoStartMaxRetries":21}`,
		`{"autoStartRetryInterval":0}`,
		`{"autoStartMaxDuration":3601}`,
	} {
		rec = putSettingBody(t, body)
		if code, _ := codeOf(t, rec); code == common.SUCCESS {
			t.Fatalf("expected %s to be rejected, got %s", body, rec.Body.String())
		}
	}
	after := configure.GetSettingNotNil()
	if after.AutoStartPolicy != configure.AutoStartPolicyRecover || after.AutoStartDelay != 15 {
		t.Fatalf("rejected requests mutated stored setting: %+v", after)
	}
}
