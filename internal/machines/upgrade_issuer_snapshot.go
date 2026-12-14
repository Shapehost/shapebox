package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

// ReadUpgradeIssuerSnapshot returns canonical history for offline review.
// The trusted pool must use the pinned runtime role and schema. A locked
// database head establishes consistency only. The caller must independently
// authenticate the checkpoint, installation and execution trust before use.
// No issuance, renewal, signing or external delivery takes place here.
func ReadUpgradeIssuerSnapshot(ctx context.Context, db *sql.DB, role, schema, node, install, publicKey string) ([]string, error) {
	if ctx == nil || ctx.Err() != nil || db == nil || !migrations.RuntimeRoleName.MatchString(role) || schema == "" ||
		!commandID.MatchString(node) || !commandHash.MatchString(install) || len(publicKey) != base64.RawURLEncoding.EncodedLen(ed25519.PublicKeySize) {
		return nil, ErrInvalid
	}
	key := executiongrant.KeyIDFor(publicKey)
	if key == "" {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := migrations.CheckRuntimeRole(ctx, db, role); err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var pinned bool
	if err = tx.QueryRowContext(ctx, `SELECT session_user::text=$1 AND current_user=session_user AND current_schema()::text=$2`, role, schema).Scan(&pinned); err != nil || !pinned {
		return nil, ErrConflict
	}
	if err = migrations.LockUpgradeSchema(ctx, tx); err != nil {
		return nil, err
	}
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT sequence FROM node_upgrade_heads
 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND key_id=decode($3,'hex')
 FOR SHARE NOWAIT`, node, install, key).Scan(&count); err != nil {
		return nil, err
	}
	rows, err := readUpgradeHistory(ctx, tx, node, install, key)
	if err != nil {
		return nil, err
	}
	if len(rows) != count {
		return nil, ErrConflict
	}
	if err = checkIssuerRequests(ctx, tx, node, install, publicKey, rows); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}

// Verify every retained request digest, including grants no node consumed.
// The head remains locked across both ordered scans.
func checkIssuerRequests(ctx context.Context, tx *sql.Tx, node, install, publicKey string, history []string) error {
	rows, err := tx.QueryContext(ctx, `SELECT sequence,encode(request_sha256,'hex') FROM node_service_upgrades
 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') ORDER BY sequence LIMIT 1025`, node, install)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var seq int
		var stored string
		if err := rows.Scan(&seq, &stored); err != nil {
			return err
		}
		if ctx.Err() != nil || seen >= len(history) || seq != seen+1 {
			return ErrConflict
		}
		var entry upgradeHistoryEntry
		var grant upgradegrant.Envelope
		if json.Unmarshal([]byte(history[seen]), &entry) != nil || json.Unmarshal(entry.Authorization, &grant) != nil || !verifyAppendEnvelope(grant, publicKey) {
			return ErrConflict
		}
		canonical, err := json.Marshal(grant)
		if err != nil || !bytes.Equal(canonical, entry.Authorization) {
			return ErrConflict
		}
		digest, err := upgradeEnvelopeRequestDigest(grant.Payload, install)
		if err != nil || digest != stored {
			return ErrConflict
		}
		seen++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if seen != len(history) {
		return ErrConflict
	}
	return nil
}
