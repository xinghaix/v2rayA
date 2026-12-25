package db

import "database/sql"

// CertPinRow stores one TOFU-probed TLS/QUIC certificate fingerprint keyed by
// canonical endpoint identity (network|address|port|sni|obfs).
type CertPinRow struct {
	PinKey    string
	SHA256    string
	Status    string
	Subject   string
	Issuer    string
	NotAfter  string
	UpdatedAt string
}

func CertPinGet(pinKey string) (*CertPinRow, error) {
	if pinKey == "" {
		return nil, nil
	}
	var row CertPinRow
	err := GetDB().QueryRow(
		"SELECT pin_key, sha256, status, subject, issuer, not_after, updated_at FROM cert_pins WHERE pin_key = ?",
		pinKey,
	).Scan(&row.PinKey, &row.SHA256, &row.Status, &row.Subject, &row.Issuer, &row.NotAfter, &row.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

func CertPinList() (map[string]CertPinRow, error) {
	rows, err := GetDB().Query(
		"SELECT pin_key, sha256, status, subject, issuer, not_after, updated_at FROM cert_pins",
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]CertPinRow)
	for rows.Next() {
		var row CertPinRow
		if err := rows.Scan(&row.PinKey, &row.SHA256, &row.Status, &row.Subject, &row.Issuer, &row.NotAfter, &row.UpdatedAt); err != nil {
			return nil, err
		}
		out[row.PinKey] = row
	}
	return out, rows.Err()
}

func CertPinUpsert(row CertPinRow) error {
	_, err := GetDB().Exec(`
INSERT INTO cert_pins (pin_key, sha256, status, subject, issuer, not_after, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(pin_key) DO UPDATE SET
    sha256 = excluded.sha256,
    status = excluded.status,
    subject = excluded.subject,
    issuer = excluded.issuer,
    not_after = excluded.not_after,
    updated_at = excluded.updated_at
`, row.PinKey, row.SHA256, row.Status, row.Subject, row.Issuer, row.NotAfter, row.UpdatedAt)
	return err
}

func CertPinDelete(pinKey string) error {
	if pinKey == "" {
		return nil
	}
	_, err := GetDB().Exec("DELETE FROM cert_pins WHERE pin_key = ?", pinKey)
	return err
}
