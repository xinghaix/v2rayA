package configure

import (
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/tidwall/gjson"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

// SubscriptionSnapshotMeta is the lightweight snapshot metadata returned to the UI.
type SubscriptionSnapshotMeta struct {
	ID           int64  `json:"id"`
	Address      string `json:"address"`
	ProfileTitle string `json:"profileTitle,omitempty"`
	Status       string `json:"status"`
	Info         string `json:"info"`
	ServerCount  int    `json:"serverCount"`
	CreatedAt    string `json:"createdAt"`
}

// SubscriptionSnapshot holds a full point-in-time snapshot ready for restore.
type SubscriptionSnapshot struct {
	SubscriptionSnapshotMeta
	Servers []ServerRaw
}

func SaveSubscriptionSnapshot(sub *SubscriptionRaw, maxKeep int) error {
	if sub == nil || sub.DatabaseID <= 0 || len(sub.Servers) == 0 {
		return nil
	}
	b, err := jsoniter.Marshal(sub.Servers)
	if err != nil {
		return err
	}
	return db.SaveSubscriptionSnapshot(
		sub.DatabaseID,
		sub.Address,
		sub.ProfileTitle,
		sub.Status,
		sub.Info,
		string(b),
		len(sub.Servers),
		maxKeep,
	)
}

func ListSubscriptionSnapshots(subID int64) ([]SubscriptionSnapshotMeta, error) {
	records, err := db.ListSubscriptionSnapshots(subID)
	if err != nil {
		return nil, err
	}
	out := make([]SubscriptionSnapshotMeta, 0, len(records))
	for _, r := range records {
		out = append(out, SubscriptionSnapshotMeta{
			ID:           r.ID,
			Address:      r.Address,
			ProfileTitle: r.ProfileTitle,
			Status:       r.Status,
			Info:         r.Info,
			ServerCount:  r.ServerCount,
			CreatedAt:    r.CreatedAt,
		})
	}
	return out, nil
}

func GetSubscriptionSnapshot(subID int64, snapshotID int64) (*SubscriptionSnapshot, error) {
	r, err := db.GetSubscriptionSnapshot(subID, snapshotID)
	if err != nil || r == nil {
		return nil, err
	}
	rawList := gjson.Parse(r.ServersJSON).Array()
	servers := make([]ServerRaw, 0, len(rawList))
	for i, item := range rawList {
		sr, err := Bytes2ServerRaw([]byte(item.Raw))
		if err != nil {
			log.Warn("GetSubscriptionSnapshot: skipping corrupt snapshot server #%d: %v", i+1, err)
			continue
		}
		servers = append(servers, *sr)
	}
	return &SubscriptionSnapshot{
		SubscriptionSnapshotMeta: SubscriptionSnapshotMeta{
			ID:           r.ID,
			Address:      r.Address,
			ProfileTitle: r.ProfileTitle,
			Status:       r.Status,
			Info:         r.Info,
			ServerCount:  len(servers),
			CreatedAt:    r.CreatedAt,
		},
		Servers: servers,
	}, nil
}

func CountSubscriptionSnapshotsBySubID() map[int64]int {
	counts, err := db.CountSubscriptionSnapshotsBySubID()
	if err != nil {
		return nil
	}
	return counts
}

type SubscriptionRuntimeError struct {
	Message string
	At      string
}

// SetSubscriptionRuntimeError persists the latest fetch/update warning in a
// dedicated runtime status table so it survives restarts without mutating the
// stored subscription row itself.
func SetSubscriptionRuntimeError(databaseID int64, message string) {
	if databaseID <= 0 || message == "" {
		return
	}
	_ = db.SetSubscriptionRuntimeStatus(databaseID, message, time.Now().Format(time.RFC3339))
}

func ClearSubscriptionRuntimeError(databaseID int64) {
	if databaseID <= 0 {
		return
	}
	_ = db.ClearSubscriptionRuntimeStatus(databaseID)
}

func ListSubscriptionRuntimeErrors() map[int64]SubscriptionRuntimeError {
	rows, err := db.ListSubscriptionRuntimeStatuses()
	if err != nil {
		return nil
	}
	out := make(map[int64]SubscriptionRuntimeError, len(rows))
	for id, pair := range rows {
		out[id] = SubscriptionRuntimeError{Message: pair[0], At: pair[1]}
	}
	return out
}

func GetSubscriptionRuntimeError(databaseID int64) (SubscriptionRuntimeError, bool) {
	if databaseID <= 0 {
		return SubscriptionRuntimeError{}, false
	}
	all := ListSubscriptionRuntimeErrors()
	st, ok := all[databaseID]
	return st, ok
}
