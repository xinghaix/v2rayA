package db

import (
	"database/sql"
	"fmt"
	"time"
)

const DefaultMaxSubscriptionSnapshots = 3

// SubscriptionSnapshotRecord stores a point-in-time backup of a subscription's
// server list before an update overwrites it.
type SubscriptionSnapshotRecord struct {
	ID           int64  `json:"id"`
	SubID        int64  `json:"subId"`
	Address      string `json:"address"`
	ProfileTitle string `json:"profileTitle,omitempty"`
	Status       string `json:"status"`
	Info         string `json:"info"`
	ServerCount  int    `json:"serverCount"`
	ServersJSON  string `json:"-"`
	CreatedAt    string `json:"createdAt"`
}

func SaveSubscriptionSnapshot(subID int64, address, profileTitle, status, info, serversJSON string, serverCount, maxKeep int) error {
	if subID <= 0 {
		return fmt.Errorf("invalid subscription id %d", subID)
	}
	if maxKeep <= 0 {
		maxKeep = DefaultMaxSubscriptionSnapshots
	}
	return ReadModifyWrite(func(tx *sql.Tx) error {
		return saveSubscriptionSnapshotTx(tx, subID, address, profileTitle, status, info, serversJSON, serverCount, maxKeep)
	})
}

func saveSubscriptionSnapshotTx(tx *sql.Tx, subID int64, address, profileTitle, status, info, serversJSON string, serverCount, maxKeep int) error {
	now := time.Now().Format(time.RFC3339)
	if _, err := tx.Exec(
		`INSERT INTO subscription_snapshots (sub_id, address, profile_title, status, info, server_count, servers_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		subID, address, profileTitle, status, info, serverCount, serversJSON, now,
	); err != nil {
		return err
	}
	_, err := tx.Exec(
		`DELETE FROM subscription_snapshots
		 WHERE sub_id = ? AND id NOT IN (
		   SELECT id FROM subscription_snapshots WHERE sub_id = ? ORDER BY id DESC LIMIT ?
		 )`,
		subID, subID, maxKeep,
	)
	return err
}

func ListSubscriptionSnapshots(subID int64) ([]SubscriptionSnapshotRecord, error) {
	rows, err := GetDB().Query(
		`SELECT id, sub_id, address, profile_title, status, info, server_count, created_at
		 FROM subscription_snapshots WHERE sub_id = ? ORDER BY id DESC`,
		subID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SubscriptionSnapshotRecord, 0)
	for rows.Next() {
		var r SubscriptionSnapshotRecord
		if err := rows.Scan(&r.ID, &r.SubID, &r.Address, &r.ProfileTitle, &r.Status, &r.Info, &r.ServerCount, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func GetSubscriptionSnapshot(subID int64, snapshotID int64) (*SubscriptionSnapshotRecord, error) {
	var r SubscriptionSnapshotRecord
	var row *sql.Row
	if snapshotID > 0 {
		row = GetDB().QueryRow(
			`SELECT id, sub_id, address, profile_title, status, info, server_count, servers_json, created_at
			 FROM subscription_snapshots WHERE sub_id = ? AND id = ?`,
			subID, snapshotID,
		)
	} else {
		row = GetDB().QueryRow(
			`SELECT id, sub_id, address, profile_title, status, info, server_count, servers_json, created_at
			 FROM subscription_snapshots WHERE sub_id = ? ORDER BY id DESC LIMIT 1`,
			subID,
		)
	}
	err := row.Scan(&r.ID, &r.SubID, &r.Address, &r.ProfileTitle, &r.Status, &r.Info, &r.ServerCount, &r.ServersJSON, &r.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func CountSubscriptionSnapshotsBySubID() (map[int64]int, error) {
	rows, err := GetDB().Query(`SELECT sub_id, COUNT(*) FROM subscription_snapshots GROUP BY sub_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[int64]int)
	for rows.Next() {
		var subID int64
		var count int
		if err := rows.Scan(&subID, &count); err != nil {
			return nil, err
		}
		counts[subID] = count
	}
	return counts, rows.Err()
}

func SetSubscriptionRuntimeStatus(subID int64, lastError, lastErrorAt string) error {
	if subID <= 0 {
		return nil
	}
	_, err := GetDB().Exec(
		`INSERT INTO subscription_runtime_status (sub_id, last_error, last_error_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(sub_id) DO UPDATE SET last_error = excluded.last_error, last_error_at = excluded.last_error_at`,
		subID, lastError, lastErrorAt,
	)
	return err
}

func ClearSubscriptionRuntimeStatus(subID int64) error {
	if subID <= 0 {
		return nil
	}
	_, err := GetDB().Exec(`DELETE FROM subscription_runtime_status WHERE sub_id = ?`, subID)
	return err
}

func ListSubscriptionRuntimeStatuses() (map[int64][2]string, error) {
	rows, err := GetDB().Query(`SELECT sub_id, last_error, last_error_at FROM subscription_runtime_status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64][2]string)
	for rows.Next() {
		var subID int64
		var msg, at string
		if err := rows.Scan(&subID, &msg, &at); err != nil {
			return nil, err
		}
		if msg != "" {
			out[subID] = [2]string{msg, at}
		}
	}
	return out, rows.Err()
}
