package configure

import (
	"fmt"
	"net/url"
	"strings"

	jsoniter "github.com/json-iterator/go"
	"github.com/tidwall/gjson"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

func subscriptionLogLabel(id int64, address string) string {
	host := ""
	if u, err := url.Parse(strings.TrimSpace(address)); err == nil && u.Hostname() != "" && strings.ToLower(u.Scheme) != LocalSubscriptionScheme {
		host = u.Hostname()
	}
	switch {
	case id > 0 && host != "":
		return fmt.Sprintf("id=%d host=%s", id, host)
	case id > 0:
		return fmt.Sprintf("id=%d", id)
	case host != "":
		return fmt.Sprintf("host=%s", host)
	default:
		return "unknown"
	}
}

type ServerRaw struct {
	ServerObj serverObj.ServerObj `json:"serverObj"`
	Latency   string              `json:"latency"`
}

type SubscriptionRaw struct {
	NodeDns                string                 `json:"nodeDns"`
	DatabaseID             int64                  `json:"databaseId"`
	UpdateMode             SubscriptionUpdateMode `json:"updateMode"`
	UpdateIntervalMinutes  int                    `json:"updateIntervalMinutes"`
	FailureIntervalMinutes int                    `json:"failureIntervalMinutes"`
	AllowDirectRecovery    bool                   `json:"allowDirectRecovery"`
	UserAgent              string                 `json:"userAgent,omitempty"`
	Temporary              bool                   `json:"temporary"`
	Disabled               bool                   `json:"disabled"`
	AutoPinCert            string                 `json:"autoPinCert,omitempty"`
	Remarks                string                 `json:"remarks,omitempty"`
	ProfileTitle           string                 `json:"profileTitle,omitempty"`
	Address                string                 `json:"address"`
	Status                 string                 `json:"status"` //update time, error info, etc.
	Servers                []ServerRaw            `json:"servers"`
	Info                   string                 `json:"info"` // maybe include some info from provider
	AutoSelect             bool                   `json:"autoSelect"`
}

// IsLocal reports whether the subscription was created from an offline file or
// pasted content without a remote HTTP(S) address.
func (s *SubscriptionRaw) IsLocal() bool {
	if s == nil {
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.Address)), LocalSubscriptionScheme+"://")
}

func subscriptionMetaRowToRaw(row *db.SubscriptionRow) *SubscriptionRaw {
	return &SubscriptionRaw{
		NodeDns:                row.NodeDns,
		DatabaseID:             row.DatabaseID,
		UpdateMode:             SubscriptionUpdateMode(row.UpdateMode),
		UpdateIntervalMinutes:  row.UpdateIntervalMinutes,
		FailureIntervalMinutes: row.FailureIntervalMinutes,
		AllowDirectRecovery:    row.AllowDirectRecovery,
		UserAgent:              row.UserAgent,
		Temporary:              row.Temporary,
		Disabled:               row.Disabled,
		AutoPinCert:            row.AutoPinCert,
		Remarks:                row.Remarks,
		ProfileTitle:           row.ProfileTitle,
		Address:                row.Address,
		Status:                 row.Status,
		Info:                   row.Info,
		AutoSelect:             row.AutoSelect,
	}
}

func subscriptionRawToMetaRow(sub *SubscriptionRaw) db.SubscriptionRow {
	return db.SubscriptionRow{
		DatabaseID:             sub.DatabaseID,
		Address:                sub.Address,
		Remarks:                sub.Remarks,
		ProfileTitle:           sub.ProfileTitle,
		Status:                 sub.Status,
		Info:                   sub.Info,
		AutoSelect:             sub.AutoSelect,
		NodeDns:                sub.NodeDns,
		UpdateMode:             string(sub.UpdateMode),
		UpdateIntervalMinutes:  sub.UpdateIntervalMinutes,
		FailureIntervalMinutes: sub.FailureIntervalMinutes,
		AllowDirectRecovery:    sub.AllowDirectRecovery,
		UserAgent:              sub.UserAgent,
		Temporary:              sub.Temporary,
		Disabled:               sub.Disabled,
		AutoPinCert:            sub.AutoPinCert,
	}
}

func subscriptionRowToRaw(row *db.SubscriptionRow) *SubscriptionRaw {
	s := subscriptionMetaRowToRaw(row)
	s.Servers = make([]ServerRaw, 0, len(row.Servers))
	for i, raw := range row.Servers {
		sr, err := String2ServerRaw(raw)
		if err != nil {
			log.Warn("Bytes2SubscriptionRaw: skipping corrupt server #%d in subscription (%s): %v", i+1, subscriptionLogLabel(s.DatabaseID, s.Address), err)
			continue
		}
		s.Servers = append(s.Servers, *sr)
	}
	return s
}

func Bytes2SubscriptionRaw(b []byte) (*SubscriptionRaw, error) {
	// Decode scalar metadata first so one malformed server entry cannot discard
	// the entire subscription or shift later subscription indexes.
	type subscriptionMeta struct {
		NodeDns                string                 `json:"nodeDns"`
		DatabaseID             int64                  `json:"databaseId"`
		UpdateMode             SubscriptionUpdateMode `json:"updateMode"`
		UpdateIntervalMinutes  int                    `json:"updateIntervalMinutes"`
		FailureIntervalMinutes int                    `json:"failureIntervalMinutes"`
		AllowDirectRecovery    bool                   `json:"allowDirectRecovery"`
		UserAgent              string                 `json:"userAgent,omitempty"`
		Temporary              bool                   `json:"temporary"`
		Disabled               bool                   `json:"disabled"`
		AutoPinCert            string                 `json:"autoPinCert,omitempty"`
		Remarks                string                 `json:"remarks,omitempty"`
		ProfileTitle           string                 `json:"profileTitle,omitempty"`
		Address                string                 `json:"address"`
		Status                 string                 `json:"status"`
		Info                   string                 `json:"info"`
		AutoSelect             bool                   `json:"autoSelect"`
	}
	meta := subscriptionMeta{UpdateMode: SubscriptionUpdateDisabled, FailureIntervalMinutes: 1}
	if err := jsoniter.Unmarshal(b, &meta); err != nil {
		return nil, err
	}
	s := SubscriptionRaw{
		NodeDns:                meta.NodeDns,
		DatabaseID:             meta.DatabaseID,
		UpdateMode:             meta.UpdateMode,
		UpdateIntervalMinutes:  meta.UpdateIntervalMinutes,
		FailureIntervalMinutes: meta.FailureIntervalMinutes,
		AllowDirectRecovery:    meta.AllowDirectRecovery,
		UserAgent:              meta.UserAgent,
		Temporary:              meta.Temporary,
		Disabled:               meta.Disabled,
		AutoPinCert:            meta.AutoPinCert,
		Remarks:                meta.Remarks,
		ProfileTitle:           meta.ProfileTitle,
		Address:                meta.Address,
		Status:                 meta.Status,
		Info:                   meta.Info,
		AutoSelect:             meta.AutoSelect,
		Servers:                []ServerRaw{},
	}
	rawList := gjson.GetBytes(b, "servers").Array()
	if len(rawList) > 0 {
		s.Servers = make([]ServerRaw, 0, len(rawList))
		for i, raw := range rawList {
			sr, err := String2ServerRaw(raw.Raw)
			if err != nil {
				log.Warn("Bytes2SubscriptionRaw: skipping corrupt server #%d in subscription (%s): %v", i+1, subscriptionLogLabel(s.DatabaseID, s.Address), err)
				continue
			}
			s.Servers = append(s.Servers, *sr)
		}
	}
	return &s, nil
}

func String2ServerRaw(raw string) (*ServerRaw, error) {
	var s ServerRaw
	protocol := gjson.Get(raw, "serverObj.protocol").String()
	if protocol == "" {
		log.Warn("empty protocol, fallback to vmess: %v", gjson.Get(raw, "serverObj.ps").String())
		protocol = "vmess"
	}
	obj, err := serverObj.New(protocol)
	if err != nil {
		return nil, err
	}
	s.ServerObj = obj
	if err := jsoniter.UnmarshalFromString(raw, &s); err != nil {
		return nil, err
	}
	if s.ServerObj == nil {
		return nil, fmt.Errorf("missing serverObj")
	}
	return &s, nil
}

func Bytes2ServerRaw(b []byte) (*ServerRaw, error) {
	var s ServerRaw
	var obj serverObj.ServerObj
	protocol := gjson.GetBytes(b, "serverObj.protocol").String()
	if protocol == "" {
		log.Warn("empty protocol, fallback to vmess: %v", gjson.GetBytes(b, "serverObj.ps").String())
		protocol = "vmess"
	}
	obj, err := serverObj.New(protocol)
	if err != nil {
		return nil, err
	}
	s.ServerObj = obj
	if err := jsoniter.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.ServerObj == nil {
		return nil, fmt.Errorf("missing serverObj")
	}
	return &s, nil
}
