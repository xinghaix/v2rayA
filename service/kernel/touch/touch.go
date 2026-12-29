package touch

import (
	jsoniter "github.com/json-iterator/go"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/pkg/util/log"
	"net"
	"net/url"
	"strconv"
	"time"
)

// RuntimeIsolatedReasons returns the active core's map of node URL -> isolation reason.
// Wired by kernel/v2ray so touch stays free of core process imports.
var RuntimeIsolatedReasons = func() map[string]string { return nil }

/*
Touch是树型结构的前后端通信形式，其结构设计和前端统一。
*/
type SubscriptionStatus string
type Touch struct {
	Servers          []Server           `json:"servers"`
	Subscriptions    []Subscription     `json:"subscriptions"`
	ConnectedServers []*configure.Which `json:"connectedServer"` //冗余一个信息，方便查找
}
type Server struct {
	ID             int                 `json:"id"`
	TYPE           configure.TouchType `json:"_type"`
	Name           string              `json:"name"`
	Address        string              `json:"address"`
	Net            string              `json:"net"`
	PingLatency    string              `json:"pingLatency"`
	IsolatedReason string              `json:"isolatedReason,omitempty"`
	SkipCertVerify bool                `json:"skipCertVerify,omitempty"`
	AutoPinnedCert string              `json:"autoPinnedCert,omitempty"`
}
type Subscription struct {
	NodeDns                string                            `json:"nodeDns,omitempty"`
	UpdateMode             *configure.SubscriptionUpdateMode `json:"updateMode,omitempty"`
	UpdateIntervalMinutes  *int                              `json:"updateIntervalMinutes"`
	FailureIntervalMinutes *int                              `json:"failureIntervalMinutes"`
	AllowDirectRecovery    *bool                             `json:"allowDirectRecovery,omitempty"`
	UserAgent              *string                           `json:"userAgent,omitempty"`
	Temporary              *bool                             `json:"temporary,omitempty"`
	Disabled               *bool                             `json:"disabled,omitempty"`
	AutoPinCert            *string                           `json:"autoPinCert,omitempty"`
	IsLocal                bool                              `json:"isLocal,omitempty"`
	SnapshotCount          int                               `json:"snapshotCount,omitempty"`
	LastError              string                            `json:"lastError,omitempty"`
	LastErrorAt            string                            `json:"lastErrorAt,omitempty"`
	AutoSelect             bool                              `json:"autoSelect"`
	Remarks                string                            `json:"remarks,omitempty"`
	ProfileTitle           string                            `json:"profileTitle,omitempty"`
	ID                     int                               `json:"id"`
	TYPE                   configure.TouchType               `json:"_type"`
	Host                   string                            `json:"host"`
	Address                string                            `json:"address"`
	Status                 SubscriptionStatus                `json:"status"`
	Info                   string                            `json:"info"`
	Servers                []Server                          `json:"servers"`
}

// NewUpdateStatus stamps a subscription update. RFC 3339 carries the zone, so
// a browser in another zone than the service (a container in UTC, a router)
// shows the moment, not one shifted by the difference.
func NewUpdateStatus() SubscriptionStatus {
	return SubscriptionStatus(time.Now().Format(time.RFC3339))
}

/* Mapping []TouchServerRaw to []Server */
func serverRawsToServers(rss []configure.ServerRaw, runtimeIsolated map[string]string) (ts []Server) {
	return serverRawsToServersWithPins(rss, runtimeIsolated, nil, nil, nil)
}

func serverRawsToServersWithPins(rss []configure.ServerRaw, runtimeIsolated map[string]string, setting *configure.Setting, sub *configure.SubscriptionRaw, certPins map[string]configure.CertPinRecord) (ts []Server) {
	ts = make([]Server, 0, len(rss))
	for i, v := range rss {
		if v.ServerObj == nil {
			continue
		}
		var address string
		if v.ServerObj.GetPort() == 0 {
			address = v.ServerObj.GetHostname()
		} else {
			address = net.JoinHostPort(v.ServerObj.GetHostname(), strconv.Itoa(v.ServerObj.GetPort()))
		}
		var isolatedReason string
		if len(runtimeIsolated) > 0 {
			isolatedReason = runtimeIsolated[v.ServerObj.ExportToURL()]
		}
		if isolatedReason == "" {
			if err := serverObj.ValidateCompatibility(v.ServerObj); err != nil {
				isolatedReason = err.Error()
			}
		}
		_, skipCertVerify := serverObj.ShouldAutoPin(v.ServerObj)
		autoPinnedCert := configure.LookupAutoCertPinFromMap(v.ServerObj, setting, sub, certPins)
		ts = append(ts, Server{
			ID:             i + 1,
			Name:           v.ServerObj.GetName(),
			Address:        address,
			Net:            v.ServerObj.ProtoToShow(),
			PingLatency:    v.Latency,
			IsolatedReason: isolatedReason,
			SkipCertVerify: skipCertVerify,
			AutoPinnedCert: autoPinnedCert,
		})
	}
	return
}

// GenerateTouch generates a touch from database
func GenerateTouch() (t Touch) {
	var runtimeIsolated map[string]string
	if RuntimeIsolatedReasons != nil {
		runtimeIsolated = RuntimeIsolatedReasons()
	}
	setting := configure.GetSettingNotNil()
	certPins := configure.ListCertPins()
	servers := configure.GetServers()
	t.Servers = serverRawsToServersWithPins(servers, runtimeIsolated, setting, nil, certPins)
	subscriptions := configure.GetSubscriptions()
	snapshotCounts := configure.CountSubscriptionSnapshotsBySubID()
	runtimeErrors := configure.ListSubscriptionRuntimeErrors()
	t.Subscriptions = make([]Subscription, len(subscriptions))
	for i, v := range subscriptions {
		updateMode := v.UpdateMode
		isLocal := v.IsLocal()
		host := ""
		if !isLocal {
			u, err := url.Parse(v.Address)
			if err != nil {
				// it may is OOCv1
				tmp := make(map[string]string)
				_ = jsoniter.Unmarshal([]byte(v.Address), &tmp)
				if addr, ok := tmp["baseUrl"]; !ok {
					log.Warn("%v", err)
					continue
				} else {
					u, err = url.Parse(addr)
					if err != nil {
						log.Warn("%v", err)
						continue
					}
				}
			}
			host = u.Host
		}
		userAgent := v.UserAgent
		temporary := v.Temporary
		disabled := v.Disabled
		autoPinCert := v.AutoPinCert
		rtErr := runtimeErrors[v.DatabaseID]
		subCopy := v
		t.Subscriptions[i] = Subscription{
			NodeDns:                v.NodeDns,
			Remarks:                v.Remarks,
			ProfileTitle:           v.ProfileTitle,
			UpdateMode:             &updateMode,
			UpdateIntervalMinutes:  &v.UpdateIntervalMinutes,
			FailureIntervalMinutes: &v.FailureIntervalMinutes,
			AllowDirectRecovery:    &v.AllowDirectRecovery,
			UserAgent:              &userAgent,
			Temporary:              &temporary,
			Disabled:               &disabled,
			AutoPinCert:            &autoPinCert,
			IsLocal:                isLocal,
			SnapshotCount:          snapshotCounts[v.DatabaseID],
			LastError:              rtErr.Message,
			LastErrorAt:            rtErr.At,
			AutoSelect:             v.AutoSelect,
			ID:                     i + 1,
			Host:                   host,
			Address:                v.Address,
			Status:                 SubscriptionStatus(v.Status),
			Servers:                serverRawsToServersWithPins(v.Servers, runtimeIsolated, setting, &subCopy, certPins),
			Info:                   v.Info,
		}
	}
	rawConnected := configure.GetConnectedServers().ToWhiches()
	filteredConnected := make([]*configure.Which, 0, len(rawConnected))
	for _, w := range rawConnected {
		if w.TYPE == configure.SubscriptionServerType && w.Sub >= 0 && w.Sub < len(subscriptions) && subscriptions[w.Sub].Disabled {
			continue
		}
		filteredConnected = append(filteredConnected, w)
	}
	t.ConnectedServers = filteredConnected
	markSelected(t.ConnectedServers, configure.LocatorOf(servers, subscriptions))
	//补充TYPE
	for i := range t.Subscriptions {
		t.Subscriptions[i].TYPE = configure.SubscriptionType
		for j := range t.Subscriptions[i].Servers {
			t.Subscriptions[i].Servers[j].TYPE = configure.SubscriptionServerType
		}
	}
	for i := range t.Servers {
		t.Servers[i].TYPE = configure.ServerType
	}
	return
}

// markSelected flags the member each group routes through alone, when its
// setting names one that is still a member.
func markSelected(connected []*configure.Which, loc *configure.Locator) {
	selected := make(map[string]string)
	for _, w := range connected {
		if _, ok := selected[w.Outbound]; !ok {
			selected[w.Outbound] = configure.GetOutboundSetting(w.Outbound).Selected
		}
		link := selected[w.Outbound]
		if link == "" {
			continue
		}
		sr, err := loc.Locate(&w.NodeRef)
		if err != nil || sr.ServerObj == nil {
			continue
		}
		w.Selected = sr.ServerObj.ExportToURL() == link
	}
}
