package configure

import (
	"fmt"
	"strings"
	"time"

	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
)

const (
	SubscriptionAutoPinFollow = ""
	SubscriptionAutoPinOn     = "on"
	SubscriptionAutoPinOff    = "off"

	CertPinStatusPinned      = "pinned"
	CertPinStatusSystemValid = "system_valid"
)

type CertPinRecord struct {
	PinKey    string `json:"pinKey"`
	SHA256    string `json:"sha256"`
	Status    string `json:"status"`
	Subject   string `json:"subject,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	NotAfter  string `json:"notAfter,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

func ValidateSubscriptionAutoPin(mode string) error {
	switch strings.TrimSpace(mode) {
	case SubscriptionAutoPinFollow, SubscriptionAutoPinOn, SubscriptionAutoPinOff:
		return nil
	default:
		return fmt.Errorf("invalid autoPinCert mode %q: expected \"\", \"on\", or \"off\"", mode)
	}
}

// EffectiveAutoPinCert resolves whether TOFU auto-pinning for skip-cert-verify
// nodes is enabled for the given subscription (or standalone node when sub is nil).
func EffectiveAutoPinCert(setting *Setting, sub *SubscriptionRaw) bool {
	if sub != nil {
		switch strings.TrimSpace(sub.AutoPinCert) {
		case SubscriptionAutoPinOn:
			return true
		case SubscriptionAutoPinOff:
			return false
		}
	}
	if setting == nil {
		setting = GetSettingNotNil()
	}
	return setting.AutoPinSkipCertVerify
}

func GetCertPin(pinKey string) (*CertPinRecord, bool) {
	row, err := db.CertPinGet(pinKey)
	if err != nil || row == nil {
		return nil, false
	}
	return &CertPinRecord{
		PinKey:    row.PinKey,
		SHA256:    row.SHA256,
		Status:    row.Status,
		Subject:   row.Subject,
		Issuer:    row.Issuer,
		NotAfter:  row.NotAfter,
		UpdatedAt: row.UpdatedAt,
	}, true
}

func ListCertPins() map[string]CertPinRecord {
	rows, err := db.CertPinList()
	if err != nil {
		return nil
	}
	out := make(map[string]CertPinRecord, len(rows))
	for k, row := range rows {
		out[k] = CertPinRecord{
			PinKey:    row.PinKey,
			SHA256:    row.SHA256,
			Status:    row.Status,
			Subject:   row.Subject,
			Issuer:    row.Issuer,
			NotAfter:  row.NotAfter,
			UpdatedAt: row.UpdatedAt,
		}
	}
	return out
}

func UpsertCertPin(rec CertPinRecord) error {
	if strings.TrimSpace(rec.UpdatedAt) == "" {
		rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if strings.TrimSpace(rec.Status) == "" {
		rec.Status = CertPinStatusPinned
	}
	return db.CertPinUpsert(db.CertPinRow{
		PinKey:    rec.PinKey,
		SHA256:    strings.ToLower(strings.TrimSpace(rec.SHA256)),
		Status:    rec.Status,
		Subject:   rec.Subject,
		Issuer:    rec.Issuer,
		NotAfter:  rec.NotAfter,
		UpdatedAt: rec.UpdatedAt,
	})
}

func DeleteCertPin(pinKey string) error {
	return db.CertPinDelete(pinKey)
}

// LookupAutoCertPin returns the stored TOFU leaf SHA-256 fingerprint for obj
// when auto-pinning is enabled for its source and obj opts into skip-cert-verify
// without an explicit manual pin or verifyPeerCertByName override.
func LookupAutoCertPin(obj serverObj.ServerObj, setting *Setting, sub *SubscriptionRaw) string {
	if !EffectiveAutoPinCert(setting, sub) {
		return ""
	}
	target, ok := serverObj.ShouldAutoPin(obj)
	if !ok {
		return ""
	}
	rec, found := GetCertPin(target.Key())
	if !found || rec.Status != CertPinStatusPinned {
		return ""
	}
	return strings.TrimSpace(rec.SHA256)
}

// LookupAutoCertPinFromMap avoids repeated DB queries when resolving pins for
// many nodes at once (e.g. GenerateTouch).
func LookupAutoCertPinFromMap(obj serverObj.ServerObj, setting *Setting, sub *SubscriptionRaw, pins map[string]CertPinRecord) string {
	if !EffectiveAutoPinCert(setting, sub) || len(pins) == 0 {
		return ""
	}
	target, ok := serverObj.ShouldAutoPin(obj)
	if !ok {
		return ""
	}
	return LookupAutoCertPinWithTarget(target, true, pins)
}

// LookupAutoCertPinWithTarget resolves a cached pin from pins when the caller
// already evaluated EffectiveAutoPinCert and serverObj.ShouldAutoPin.
func LookupAutoCertPinWithTarget(target serverObj.CertPinTarget, autoPinEnabled bool, pins map[string]CertPinRecord) string {
	if !autoPinEnabled || len(pins) == 0 {
		return ""
	}
	rec, found := pins[target.Key()]
	if !found || rec.Status != CertPinStatusPinned {
		return ""
	}
	return strings.TrimSpace(rec.SHA256)
}
