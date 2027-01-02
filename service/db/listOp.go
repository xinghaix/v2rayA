package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	jsoniter "github.com/json-iterator/go"
	"github.com/tidwall/gjson"
)

// ErrLatencyFastPathFallback signals that targeted in-place latency SQL update
// could not match all rows directly, so the caller should fall back to full rewrite.
var ErrLatencyFastPathFallback = errors.New("latency fast path fallback")

// SubscriptionRow holds subscription metadata and raw server JSON rows directly
// from SQLite without intermediate full-subscription JSON marshaling.
type SubscriptionRow struct {
	DatabaseID             int64
	Address                string
	Remarks                string
	ProfileTitle           string
	Status                 string
	Info                   string
	AutoSelect             bool
	NodeDns                string
	UpdateMode             string
	UpdateIntervalMinutes  int
	FailureIntervalMinutes int
	AllowDirectRecovery    bool
	UserAgent              string
	Temporary              bool
	Disabled               bool
	AutoPinCert            string
	Servers                []string
}

// ListSet sets an element at a specific index in a list.
func ListSet(bucket string, key string, index int, val interface{}) (err error) {
	switch bucket + "/" + key {
	case "touch/servers":
		return ServersSet(index, val)
	case "touch/subscriptions":
		return SubscriptionsSet(index, val, nil)
	default:
		return fmt.Errorf("ListSet: unsupported bucket/key: %s/%s", bucket, key)
	}
}

func ServersSet(index int, val interface{}) error {
	b, err := jsoniter.Marshal(val)
	if err != nil {
		return err
	}
	result, err := GetDB().Exec(
		"UPDATE servers SET config_json = ?, updated_at = CURRENT_TIMESTAMP WHERE type = 'server' AND sort = ?",
		string(b), index,
	)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("ListSet: server at index %d not found", index)
	}
	return nil
}

// ListSetWithTransaction runs beforeSet and the list replacement in one
// transaction. The callback may write related state through transaction-aware
// database operations.
func ListSetWithTransaction(bucket string, key string, index int, val interface{}, beforeSet func(tx *sql.Tx) error) error {
	if bucket+"/"+key != "touch/subscriptions" {
		return fmt.Errorf("ListSetWithTransaction: unsupported bucket/key: %s/%s", bucket, key)
	}
	return SubscriptionsSet(index, val, beforeSet)
}

func SubscriptionsSet(index int, val interface{}, beforeSet func(tx *sql.Tx) error) error {
	b, err := jsoniter.Marshal(val)
	if err != nil {
		return err
	}
	return ReadModifyWrite(func(tx *sql.Tx) error {
		if beforeSet != nil {
			if err := beforeSet(tx); err != nil {
				return err
			}
		}
		return setSubscription(tx, index, gjson.ParseBytes(b))
	})
}

func setSubscription(tx *sql.Tx, index int, parsed gjson.Result) error {
	address := parsed.Get("address").String()
	remarks := parsed.Get("remarks").String()
	profileTitle := parsed.Get("profileTitle").String()
	status := parsed.Get("status").String()
	info := parsed.Get("info").String()
	nodeDns := parsed.Get("nodeDns").String()
	if nodeDns == "" {
		nodeDns = "auto"
	}
	autoSelect := 0
	if parsed.Get("autoSelect").Bool() {
		autoSelect = 1
	}
	updateMode := parsed.Get("updateMode").String()
	if updateMode == "" {
		updateMode = "disabled"
	}

	userAgent := parsed.Get("userAgent").String()
	temporary := 0
	if parsed.Get("temporary").Bool() {
		temporary = 1
	}
	disabled := 0
	if parsed.Get("disabled").Bool() {
		disabled = 1
	}
	autoPinCert := parsed.Get("autoPinCert").String()

	// The first statement writes, so the transaction takes the write lock
	// up front under busy_timeout instead of upgrading a read snapshot that
	// another connection's commit may have made stale (SQLITE_BUSY_SNAPSHOT).
	var subID int64
	err := tx.QueryRow(
		"UPDATE subscriptions SET address = ?, remarks = ?, profile_title = ?, status = ?, info = ?, auto_select = ?, node_dns = ?, update_mode = ?, update_interval_minutes = ?, failure_interval_minutes = ?, allow_direct_recovery = ?, user_agent = ?, temporary = ?, disabled = ?, auto_pin_cert = ?, updated_at = CURRENT_TIMESTAMP WHERE sort = ? RETURNING id",
		address, remarks, profileTitle, status, info, autoSelect, nodeDns, updateMode, parsed.Get("updateIntervalMinutes").Int(), max(1, parsed.Get("failureIntervalMinutes").Int()), parsed.Get("allowDirectRecovery").Bool(), userAgent, temporary, disabled, autoPinCert, index,
	).Scan(&subID)
	if err == sql.ErrNoRows {
		return fmt.Errorf("ListSet: subscription at index %d not found", index)
	}
	if err != nil {
		return err
	}

	if _, err := tx.Exec("DELETE FROM servers WHERE type = 'subscription_server' AND sub_id = ?", subID); err != nil {
		return fmt.Errorf("ListSet: failed to clear old servers of subscription %d: %w", index, err)
	}

	servers := parsed.Get("servers").Array()
	if len(servers) > 0 {
		stmt, err := tx.Prepare("INSERT INTO servers (type, sub_id, config_json, sort) VALUES ('subscription_server', ?, ?, ?)")
		if err != nil {
			return err
		}
		defer stmt.Close()
		for j, s := range servers {
			if _, err := stmt.Exec(subID, s.Raw, j); err != nil {
				return fmt.Errorf("ListSet: failed to update subscription server %d/%d: %w", index, j, err)
			}
		}
	}
	return nil
}

// ListGet retrieves an element at a specific index from a list.
func ListGet(bucket string, key string, index int) (b []byte, err error) {
	switch bucket + "/" + key {
	case "touch/servers":
		return serversGet(index)
	case "touch/subscriptions":
		return SubscriptionsGet(index)
	default:
		return nil, fmt.Errorf("ListGet: unsupported bucket/key: %s/%s", bucket, key)
	}
}

func serversGet(index int) ([]byte, error) {
	var configJSON string
	err := GetDB().QueryRow(
		"SELECT config_json FROM servers WHERE type = 'server' AND sort = ?", index,
	).Scan(&configJSON)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("ListGet: can't get element from an empty list")
	}
	if err != nil {
		return nil, err
	}
	return []byte(configJSON), nil
}

// ServerGetRawAt fetches a single raw server config_json by 0-based sort index
// without loading or decoding unrelated servers or subscriptions.
func ServerGetRawAt(typ string, subSort int, serverSort int) ([]byte, error) {
	var configJSON string
	var err error
	switch typ {
	case "server":
		err = GetDB().QueryRow(
			"SELECT config_json FROM servers WHERE type = 'server' AND sort = ?",
			serverSort,
		).Scan(&configJSON)
	case "subscription_server":
		err = GetDB().QueryRow(
			"SELECT config_json FROM servers WHERE type = 'subscription_server' AND sub_id = (SELECT id FROM subscriptions WHERE sort = ?) AND sort = ?",
			subSort, serverSort,
		).Scan(&configJSON)
	default:
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	return []byte(configJSON), nil
}

// SubscriptionLoad loads one subscription's metadata and ordered server JSON rows
// without intermediate subscriptionJSON marshaling.
func SubscriptionLoad(index int) (*SubscriptionRow, error) {
	db := GetDB()
	var row SubscriptionRow
	var autoSelectInt int
	err := db.QueryRow(
		"SELECT id, address, remarks, profile_title, status, info, auto_select, node_dns, update_mode, update_interval_minutes, failure_interval_minutes, allow_direct_recovery, user_agent, temporary, disabled, auto_pin_cert FROM subscriptions WHERE sort = ?", index,
	).Scan(
		&row.DatabaseID, &row.Address, &row.Remarks, &row.ProfileTitle, &row.Status, &row.Info,
		&autoSelectInt, &row.NodeDns, &row.UpdateMode, &row.UpdateIntervalMinutes, &row.FailureIntervalMinutes,
		&row.AllowDirectRecovery, &row.UserAgent, &row.Temporary, &row.Disabled, &row.AutoPinCert,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("ListGet: can't get element from an empty list")
	}
	if err != nil {
		return nil, err
	}
	row.AutoSelect = autoSelectInt != 0

	rows, err := db.Query(
		"SELECT config_json FROM servers WHERE type = 'subscription_server' AND sub_id = ? ORDER BY sort",
		row.DatabaseID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		row.Servers = append(row.Servers, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &row, nil
}

func SubscriptionsGet(index int) ([]byte, error) {
	row, err := SubscriptionLoad(index)
	if err != nil {
		return nil, err
	}
	return subscriptionJSON(
		row.DatabaseID, row.Remarks, row.ProfileTitle, row.Address, row.Status, row.Info,
		row.Servers, row.AutoSelect, row.NodeDns, row.UpdateMode,
		row.UpdateIntervalMinutes, row.FailureIntervalMinutes, row.AllowDirectRecovery,
		row.UserAgent, row.Temporary, row.Disabled, row.AutoPinCert,
	)
}

// ListAppend appends values to a list.
func ListAppend(bucket string, key string, val interface{}) (err error) {
	switch bucket + "/" + key {
	case "touch/servers":
		return ServersAppend(val)
	case "touch/subscriptions":
		return SubscriptionsAppend(val)
	default:
		db := GetDB()
		b, err := jsoniter.Marshal(val)
		if err != nil {
			return err
		}
		_, err = db.Exec("INSERT OR REPLACE INTO system_config (key, value) VALUES (?, ?)",
			bucket+"/"+key, string(b))
		return err
	}
}

func ServersAppend(val interface{}) (err error) {
	b, err := jsoniter.Marshal(val)
	if err != nil {
		return err
	}
	parsed := gjson.ParseBytes(b)
	return ReadModifyWrite(func(tx *sql.Tx) error {
		var nextSort int
		if err := tx.QueryRow("SELECT COALESCE(MAX(sort), -1) + 1 FROM servers WHERE type = 'server'").Scan(&nextSort); err != nil {
			return err
		}
		if parsed.IsArray() {
			items := parsed.Array()
			if len(items) == 0 {
				return nil
			}
			stmt, err := tx.Prepare("INSERT INTO servers (type, config_json, sort) VALUES ('server', ?, ?)")
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, item := range items {
				if _, err := stmt.Exec(item.Raw, nextSort); err != nil {
					return err
				}
				nextSort++
			}
			return nil
		}
		_, err := tx.Exec("INSERT INTO servers (type, config_json, sort) VALUES ('server', ?, ?)", string(b), nextSort)
		return err
	})
}

func SubscriptionsAppend(val interface{}) (err error) {
	b, err := jsoniter.Marshal(val)
	if err != nil {
		return err
	}
	parsed := gjson.ParseBytes(b)
	if !parsed.IsArray() {
		return nil
	}
	items := parsed.Array()
	if len(items) == 0 {
		return nil
	}
	return ReadModifyWrite(func(tx *sql.Tx) error {
		var nextSort int
		if err := tx.QueryRow("SELECT COALESCE(MAX(sort), -1) + 1 FROM subscriptions").Scan(&nextSort); err != nil {
			return err
		}
		subStmt, err := tx.Prepare(
			"INSERT INTO subscriptions (address, remarks, profile_title, status, info, auto_select, node_dns, update_mode, update_interval_minutes, failure_interval_minutes, allow_direct_recovery, user_agent, temporary, disabled, auto_pin_cert, sort) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		)
		if err != nil {
			return err
		}
		defer subStmt.Close()

		srvStmt, err := tx.Prepare(
			"INSERT INTO servers (type, sub_id, config_json, sort) VALUES ('subscription_server', ?, ?, ?)",
		)
		if err != nil {
			return err
		}
		defer srvStmt.Close()

		for _, item := range items {
			address := item.Get("address").String()
			remarks := item.Get("remarks").String()
			profileTitle := item.Get("profileTitle").String()
			status := item.Get("status").String()
			info := item.Get("info").String()
			nodeDns := item.Get("nodeDns").String()
			if nodeDns == "" {
				nodeDns = "auto"
			}
			autoSelect := 0
			if item.Get("autoSelect").Bool() {
				autoSelect = 1
			}
			updateMode := item.Get("updateMode").String()
			if updateMode == "" {
				updateMode = "disabled"
			}

			userAgent := item.Get("userAgent").String()
			temporary := 0
			if item.Get("temporary").Bool() {
				temporary = 1
			}
			disabled := 0
			if item.Get("disabled").Bool() {
				disabled = 1
			}
			autoPinCert := item.Get("autoPinCert").String()

			res, err := subStmt.Exec(
				address, remarks, profileTitle, status, info, autoSelect, nodeDns, updateMode,
				item.Get("updateIntervalMinutes").Int(), max(1, item.Get("failureIntervalMinutes").Int()),
				item.Get("allowDirectRecovery").Bool(), userAgent, temporary, disabled, autoPinCert, nextSort,
			)
			if err != nil {
				return err
			}
			nextSort++

			subID, _ := res.LastInsertId()
			servers := item.Get("servers").Array()
			for j, s := range servers {
				if _, err := srvStmt.Exec(subID, s.Raw, j); err != nil {
					return fmt.Errorf("ListAppend: failed to insert subscription server: %w", err)
				}
			}
		}
		return nil
	})
}

// ListGetAll retrieves all elements from a list.
func ListGetAll(bucket string, key string) (list [][]byte, err error) {
	switch bucket + "/" + key {
	case "touch/servers":
		return ServersGetAll()
	case "touch/subscriptions":
		return SubscriptionsGetAll()
	default:
		return nil, fmt.Errorf("ListGetAll: unsupported bucket/key: %s/%s", bucket, key)
	}
}

func ServersGetAll() (list [][]byte, err error) {
	rows, err := GetDB().Query("SELECT config_json FROM servers WHERE type = 'server' ORDER BY sort")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var configJSON string
		if err := rows.Scan(&configJSON); err != nil {
			return nil, err
		}
		list = append(list, []byte(configJSON))
	}
	return list, rows.Err()
}

// SubscriptionUpdateMeta updates only subscription metadata columns without
// deleting or rewriting any rows in the servers table.
func SubscriptionUpdateMeta(index int, row SubscriptionRow, beforeSet func(tx *sql.Tx) error) error {
	nodeDns := row.NodeDns
	if nodeDns == "" {
		nodeDns = "auto"
	}
	autoSelect := 0
	if row.AutoSelect {
		autoSelect = 1
	}
	updateMode := row.UpdateMode
	if updateMode == "" {
		updateMode = "disabled"
	}
	failureMin := row.FailureIntervalMinutes
	if failureMin < 1 {
		failureMin = 1
	}
	temporary := 0
	if row.Temporary {
		temporary = 1
	}
	disabled := 0
	if row.Disabled {
		disabled = 1
	}
	runUpdate := func(q interface {
		QueryRow(query string, args ...interface{}) *sql.Row
	}) error {
		var subID int64
		err := q.QueryRow(
			"UPDATE subscriptions SET address = ?, remarks = ?, profile_title = ?, status = ?, info = ?, auto_select = ?, node_dns = ?, update_mode = ?, update_interval_minutes = ?, failure_interval_minutes = ?, allow_direct_recovery = ?, user_agent = ?, temporary = ?, disabled = ?, auto_pin_cert = ?, updated_at = CURRENT_TIMESTAMP WHERE sort = ? RETURNING id",
			row.Address, row.Remarks, row.ProfileTitle, row.Status, row.Info, autoSelect, nodeDns, updateMode,
			row.UpdateIntervalMinutes, failureMin, row.AllowDirectRecovery, row.UserAgent, temporary, disabled, row.AutoPinCert, index,
		).Scan(&subID)
		if err == sql.ErrNoRows {
			return fmt.Errorf("ListSet: subscription at index %d not found", index)
		}
		return err
	}
	if beforeSet == nil {
		return runUpdate(GetDB())
	}
	return ReadModifyWrite(func(tx *sql.Tx) error {
		if err := beforeSet(tx); err != nil {
			return err
		}
		return runUpdate(tx)
	})
}

// SubscriptionServerSet updates a single subscription server row in place
// without deleting and reinserting sibling servers of the subscription.
func SubscriptionServerSet(subSort int, serverSort int, val interface{}) error {
	b, err := jsoniter.Marshal(val)
	if err != nil {
		return err
	}
	result, err := GetDB().Exec(
		"UPDATE servers SET config_json = ?, updated_at = CURRENT_TIMESTAMP WHERE type = 'subscription_server' AND sub_id = (SELECT id FROM subscriptions WHERE sort = ?) AND sort = ?",
		string(b), subSort, serverSort,
	)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SubscriptionSortByDatabaseID returns the 0-based sort index of the
// subscription with the given database ID without loading any server rows.
func SubscriptionSortByDatabaseID(id int64) (int, error) {
	var sortIdx int
	err := GetDB().QueryRow("SELECT sort FROM subscriptions WHERE id = ?", id).Scan(&sortIdx)
	if err != nil {
		return -1, err
	}
	return sortIdx, nil
}

// SubscriptionLoadMeta loads one subscription's metadata columns without
// querying the servers table.
func SubscriptionLoadMeta(index int) (*SubscriptionRow, error) {
	var row SubscriptionRow
	var autoSelectInt int
	err := GetDB().QueryRow(
		"SELECT id, address, remarks, profile_title, status, info, auto_select, node_dns, update_mode, update_interval_minutes, failure_interval_minutes, allow_direct_recovery, user_agent, temporary, disabled, auto_pin_cert FROM subscriptions WHERE sort = ?", index,
	).Scan(
		&row.DatabaseID, &row.Address, &row.Remarks, &row.ProfileTitle, &row.Status, &row.Info,
		&autoSelectInt, &row.NodeDns, &row.UpdateMode, &row.UpdateIntervalMinutes, &row.FailureIntervalMinutes,
		&row.AllowDirectRecovery, &row.UserAgent, &row.Temporary, &row.Disabled, &row.AutoPinCert,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("ListGet: can't get element from an empty list")
	}
	if err != nil {
		return nil, err
	}
	row.AutoSelect = autoSelectInt != 0
	return &row, nil
}

// SubscriptionsLoadMeta loads metadata for all subscriptions ordered by sort
// without querying or decoding any server rows.
func SubscriptionsLoadMeta() ([]SubscriptionRow, error) {
	rows, err := GetDB().Query("SELECT id, address, remarks, profile_title, status, info, auto_select, node_dns, update_mode, update_interval_minutes, failure_interval_minutes, allow_direct_recovery, user_agent, temporary, disabled, auto_pin_cert FROM subscriptions ORDER BY sort")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []SubscriptionRow
	for rows.Next() {
		var row SubscriptionRow
		var autoSelectInt int
		if err := rows.Scan(
			&row.DatabaseID, &row.Address, &row.Remarks, &row.ProfileTitle, &row.Status, &row.Info,
			&autoSelectInt, &row.NodeDns, &row.UpdateMode, &row.UpdateIntervalMinutes, &row.FailureIntervalMinutes,
			&row.AllowDirectRecovery, &row.UserAgent, &row.Temporary, &row.Disabled, &row.AutoPinCert,
		); err != nil {
			return nil, err
		}
		row.AutoSelect = autoSelectInt != 0
		result = append(result, row)
	}
	return result, rows.Err()
}

// SubscriptionsLoadAll loads all subscriptions and their server JSON rows in
// two sequential indexed queries (avoiding nested cursors and N+1 queries).
func SubscriptionsLoadAll() ([]SubscriptionRow, error) {
	db := GetDB()
	rows, err := db.Query("SELECT id, address, remarks, profile_title, status, info, auto_select, node_dns, update_mode, update_interval_minutes, failure_interval_minutes, allow_direct_recovery, user_agent, temporary, disabled, auto_pin_cert FROM subscriptions ORDER BY sort")
	if err != nil {
		return nil, err
	}

	var result []SubscriptionRow
	idToIdx := make(map[int64]int)
	for rows.Next() {
		var row SubscriptionRow
		var autoSelectInt int
		if err := rows.Scan(
			&row.DatabaseID, &row.Address, &row.Remarks, &row.ProfileTitle, &row.Status, &row.Info,
			&autoSelectInt, &row.NodeDns, &row.UpdateMode, &row.UpdateIntervalMinutes, &row.FailureIntervalMinutes,
			&row.AllowDirectRecovery, &row.UserAgent, &row.Temporary, &row.Disabled, &row.AutoPinCert,
		); err != nil {
			rows.Close()
			return nil, err
		}
		row.AutoSelect = autoSelectInt != 0
		idToIdx[row.DatabaseID] = len(result)
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if len(result) == 0 {
		return result, nil
	}

	serverRows, err := db.Query("SELECT sub_id, config_json FROM servers WHERE type = 'subscription_server' ORDER BY sub_id, sort")
	if err != nil {
		return nil, err
	}
	defer serverRows.Close()

	for serverRows.Next() {
		var subID int64
		var s string
		if err := serverRows.Scan(&subID, &s); err != nil {
			return nil, err
		}
		if idx, ok := idToIdx[subID]; ok {
			result[idx].Servers = append(result[idx].Servers, s)
		}
	}
	if err := serverRows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func SubscriptionsGetAll() (list [][]byte, err error) {
	rows, err := SubscriptionsLoadAll()
	if err != nil {
		return nil, err
	}
	list = make([][]byte, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		b, err := subscriptionJSON(
			row.DatabaseID, row.Remarks, row.ProfileTitle, row.Address, row.Status, row.Info,
			row.Servers, row.AutoSelect, row.NodeDns, row.UpdateMode,
			row.UpdateIntervalMinutes, row.FailureIntervalMinutes, row.AllowDirectRecovery,
			row.UserAgent, row.Temporary, row.Disabled, row.AutoPinCert,
		)
		if err != nil {
			return nil, err
		}
		list = append(list, b)
	}
	return list, nil
}

// ListRemove removes elements at specified indexes from a list.
func ListRemove(bucket, key string, indexes []int) error {
	if len(indexes) == 0 {
		return fmt.Errorf("ListRemove: nothing to remove")
	}
	switch bucket + "/" + key {
	case "touch/servers":
		return ServersRemove(indexes)
	case "touch/subscriptions":
		return SubscriptionsRemove(indexes)
	default:
		return fmt.Errorf("ListRemove: unsupported bucket/key: %s/%s", bucket, key)
	}
}

func ServersRemove(indexes []int) error {
	if len(indexes) == 0 {
		return fmt.Errorf("ListRemove: nothing to remove")
	}
	return ReadModifyWrite(func(tx *sql.Tx) error {
		return serversRemove(tx, indexes)
	})
}

// execer is what a removal needs from either the pool or one transaction.
type execer interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
	QueryRow(query string, args ...interface{}) *sql.Row
}

func serversRemove(db execer, indexes []int) error {
	if len(indexes) == 0 {
		return fmt.Errorf("ListRemove: nothing to remove")
	}
	for _, idx := range indexes {
		_, err := db.Exec("DELETE FROM servers WHERE type = 'server' AND sort = ?", idx)
		if err != nil {
			return err
		}
	}
	// Compact remaining sort ordinals in O(N log N) instead of a correlated O(N^2) subquery,
	// updating only rows whose ordinal actually shifted.
	_, err := db.Exec(`
		UPDATE servers
		SET sort = ranked.new_sort
		FROM (
			SELECT id, ROW_NUMBER() OVER (ORDER BY sort, id) - 1 AS new_sort
			FROM servers
			WHERE type = 'server'
		) AS ranked
		WHERE servers.id = ranked.id AND servers.sort != ranked.new_sort
	`)
	return err
}

func SubscriptionsRemove(indexes []int) error {
	if len(indexes) == 0 {
		return fmt.Errorf("ListRemove: nothing to remove")
	}
	return ReadModifyWrite(func(tx *sql.Tx) error {
		return subscriptionsRemove(tx, indexes)
	})
}

func subscriptionsRemove(db execer, indexes []int) error {
	if len(indexes) == 0 {
		return fmt.Errorf("ListRemove: nothing to remove")
	}
	for _, idx := range indexes {
		var subID int64
		err := db.QueryRow("SELECT id FROM subscriptions WHERE sort = ?", idx).Scan(&subID)
		if err != nil {
			if err == sql.ErrNoRows {
				continue
			}
			return err
		}
		_, err = db.Exec("DELETE FROM servers WHERE type = 'subscription_server' AND sub_id = ?", subID)
		if err != nil {
			return err
		}
		_, err = db.Exec("DELETE FROM subscription_snapshots WHERE sub_id = ?", subID)
		if err != nil {
			return err
		}
		_, err = db.Exec("DELETE FROM subscription_runtime_status WHERE sub_id = ?", subID)
		if err != nil {
			return err
		}
		_, err = db.Exec("DELETE FROM subscriptions WHERE id = ?", subID)
		if err != nil {
			return err
		}
	}
	// Compact remaining subscription ordinals in O(N log N) without rewriting unchanged rows.
	_, err := db.Exec(`
		UPDATE subscriptions
		SET sort = ranked.new_sort
		FROM (
			SELECT id, ROW_NUMBER() OVER (ORDER BY sort, id) - 1 AS new_sort
			FROM subscriptions
		) AS ranked
		WHERE subscriptions.id = ranked.id AND subscriptions.sort != ranked.new_sort
	`)
	return err
}

// RemoveTx deletes subscriptions and servers by ordinal, and stores the
// connected lists that were renumbered for the deletion, in one
// transaction: a reader never sees ordinals that point at the wrong row.
func RemoveTx(subscriptions, servers []int, connected func(tx *sql.Tx) error) error {
	return ReadModifyWrite(func(tx *sql.Tx) error {
		if err := connected(tx); err != nil {
			return err
		}
		if len(subscriptions) > 0 {
			if err := subscriptionsRemove(tx, subscriptions); err != nil {
				return err
			}
		}
		if len(servers) > 0 {
			if err := serversRemove(tx, servers); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListLen returns the length of a list.
func ListLen(bucket string, key string) (length int, err error) {
	switch bucket + "/" + key {
	case "touch/servers":
		return ServersLen()
	case "touch/subscriptions":
		return SubscriptionsLen()
	default:
		return 0, fmt.Errorf("ListLen: unsupported bucket/key: %s/%s", bucket, key)
	}
}

func ServersLen() (length int, err error) {
	err = GetDB().QueryRow("SELECT COUNT(*) FROM servers WHERE type = 'server'").Scan(&length)
	return length, err
}

func SubscriptionsLen() (length int, err error) {
	err = GetDB().QueryRow("SELECT COUNT(*) FROM subscriptions").Scan(&length)
	return length, err
}

// SubscriptionServersLen returns the server count of subscription at 0-based sort index
// without loading or marshaling server payloads.
func SubscriptionServersLen(index int) (int, error) {
	db := GetDB()
	var subID int64
	err := db.QueryRow("SELECT id FROM subscriptions WHERE sort = ?", index).Scan(&subID)
	if err == sql.ErrNoRows {
		return 0, fmt.Errorf("ListGet: can't get element from an empty list")
	}
	if err != nil {
		return 0, err
	}
	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM servers WHERE type = 'subscription_server' AND sub_id = ?", subID).Scan(&count)
	return count, err
}

// SubscriptionServerCounts returns the server count for every subscription
// ordered by subscriptions.sort in a single query.
func SubscriptionServerCounts() ([]int, error) {
	rows, err := GetDB().Query(`
		SELECT COUNT(sv.id)
		FROM subscriptions s
		LEFT JOIN servers sv ON sv.sub_id = s.id AND sv.type = 'subscription_server'
		GROUP BY s.id
		ORDER BY s.sort
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var counts []int
	for rows.Next() {
		var c int
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		counts = append(counts, c)
	}
	return counts, rows.Err()
}

func replaceServerLatencyJSON(configJSON string, latency string) (string, error) {
	rawObj := gjson.Get(configJSON, "serverObj").Raw
	if rawObj == "" {
		return "", ErrLatencyFastPathFallback
	}
	latBytes, err := jsoniter.Marshal(latency)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(len(rawObj) + len(latBytes) + 27)
	b.WriteString(`{"serverObj":`)
	b.WriteString(rawObj)
	b.WriteString(`,"latency":`)
	b.Write(latBytes)
	b.WriteByte('}')
	return b.String(), nil
}

// UpdateServerLatenciesTx updates latency fields in-place inside a single
// SQLite transaction without deleting and reinserting all subscription servers.
func UpdateServerLatenciesTx(serverUpdates map[int]string, subUpdates map[int]map[int]string) error {
	if len(serverUpdates) == 0 && len(subUpdates) == 0 {
		return nil
	}
	return ReadModifyWrite(func(tx *sql.Tx) error {
		if len(serverUpdates) > 0 {
			selStmt, err := tx.Prepare("SELECT config_json FROM servers WHERE type = 'server' AND sort = ?")
			if err != nil {
				return err
			}
			defer selStmt.Close()
			updStmt, err := tx.Prepare("UPDATE servers SET config_json = ?, updated_at = CURRENT_TIMESTAMP WHERE type = 'server' AND sort = ?")
			if err != nil {
				return err
			}
			defer updStmt.Close()

			for sortIdx, lat := range serverUpdates {
				var cfg string
				if err := selStmt.QueryRow(sortIdx).Scan(&cfg); err != nil {
					if errors.Is(err, sql.ErrNoRows) {
						return ErrLatencyFastPathFallback
					}
					return err
				}
				updated, err := replaceServerLatencyJSON(cfg, lat)
				if err != nil {
					return err
				}
				if _, err := updStmt.Exec(updated, sortIdx); err != nil {
					return err
				}
			}
		}

		if len(subUpdates) > 0 {
			selSubStmt, err := tx.Prepare("SELECT id FROM subscriptions WHERE sort = ?")
			if err != nil {
				return err
			}
			defer selSubStmt.Close()
			selSrvStmt, err := tx.Prepare("SELECT config_json FROM servers WHERE type = 'subscription_server' AND sub_id = ? AND sort = ?")
			if err != nil {
				return err
			}
			defer selSrvStmt.Close()
			updSrvStmt, err := tx.Prepare("UPDATE servers SET config_json = ?, updated_at = CURRENT_TIMESTAMP WHERE type = 'subscription_server' AND sub_id = ? AND sort = ?")
			if err != nil {
				return err
			}
			defer updSrvStmt.Close()
			updSubTimeStmt, err := tx.Prepare("UPDATE subscriptions SET updated_at = CURRENT_TIMESTAMP WHERE id = ?")
			if err != nil {
				return err
			}
			defer updSubTimeStmt.Close()

			for subSort, srvMap := range subUpdates {
				var subID int64
				if err := selSubStmt.QueryRow(subSort).Scan(&subID); err != nil {
					if errors.Is(err, sql.ErrNoRows) {
						return ErrLatencyFastPathFallback
					}
					return err
				}
				for srvSort, lat := range srvMap {
					var cfg string
					if err := selSrvStmt.QueryRow(subID, srvSort).Scan(&cfg); err != nil {
						if errors.Is(err, sql.ErrNoRows) {
							return ErrLatencyFastPathFallback
						}
						return err
					}
					updated, err := replaceServerLatencyJSON(cfg, lat)
					if err != nil {
						return err
					}
					if _, err := updSrvStmt.Exec(updated, subID, srvSort); err != nil {
						return err
					}
				}
				if _, err := updSubTimeStmt.Exec(subID); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// SubscriptionsDisabledSet returns the 0-based sort indexes of disabled subscriptions
// without loading or decoding server payloads.
func SubscriptionsDisabledSet() (map[int]struct{}, error) {
	rows, err := GetDB().Query("SELECT sort FROM subscriptions WHERE disabled != 0")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	disabled := make(map[int]struct{})
	for rows.Next() {
		var sortIdx int
		if err := rows.Scan(&sortIdx); err != nil {
			return nil, err
		}
		disabled[sortIdx] = struct{}{}
	}
	return disabled, rows.Err()
}

// subscriptionJSON rebuilds a stored subscription from its columns. The
// server rows are already JSON; the scalar columns are user- or
// provider-supplied text and must be escaped, otherwise a remark with a
// quote made the whole subscription unreadable.
func subscriptionJSON(databaseID int64, remarks, profileTitle, address, status, info string, servers []string, autoSelect bool, nodeDns, updateMode string, regular, failure int, allowDirectRecovery bool, userAgent string, temporary, disabled bool, autoPinCert string) ([]byte, error) {
	raw := make([]jsoniter.RawMessage, 0, len(servers))
	for _, s := range servers {
		raw = append(raw, jsoniter.RawMessage(s))
	}
	return jsoniter.Marshal(struct {
		DatabaseID             int64                 `json:"databaseId"`
		Remarks                string                `json:"remarks"`
		ProfileTitle           string                `json:"profileTitle,omitempty"`
		Address                string                `json:"address"`
		Status                 string                `json:"status"`
		Info                   string                `json:"info"`
		Servers                []jsoniter.RawMessage `json:"servers"`
		AutoSelect             bool                  `json:"autoSelect"`
		NodeDns                string                `json:"nodeDns"`
		UpdateMode             string                `json:"updateMode"`
		UpdateIntervalMinutes  int                   `json:"updateIntervalMinutes"`
		FailureIntervalMinutes int                   `json:"failureIntervalMinutes"`
		AllowDirectRecovery    bool                  `json:"allowDirectRecovery"`
		UserAgent              string                `json:"userAgent,omitempty"`
		Temporary              bool                  `json:"temporary"`
		Disabled               bool                  `json:"disabled"`
		AutoPinCert            string                `json:"autoPinCert,omitempty"`
	}{databaseID, remarks, profileTitle, address, status, info, raw, autoSelect, nodeDns, updateMode, regular, failure, allowDirectRecovery, userAgent, temporary, disabled, autoPinCert})
}
