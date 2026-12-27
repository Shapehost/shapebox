package machines

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// replayUpgrade runs after locking the administrator and node. A miss leaves
// the transaction open for new issuance. A hit commits before returning the
// exact original bytes, even after expiry or invalidation. It never renews
// authority. On any error the caller rolls back. The caller pins the original
// execution key and installation and independently establishes head freshness.
func (l upgradeMaintenanceLock) replayUpgrade(ctx context.Context, requestKey, requestSHA256, installSHA256, publicKey string) ([]byte, bool, error) {
	return l.replayReviewedUpgrade(ctx, requestKey, requestSHA256, installSHA256, publicKey, nil)
}

func (l upgradeMaintenanceLock) replayReviewedUpgrade(ctx context.Context, requestKey, requestSHA256, installSHA256, publicKey string, session *upgradeSessionAttempt) ([]byte, bool, error) {
	keyID := executiongrant.KeyIDFor(publicKey)
	if l.tx == nil || !commandID.MatchString(l.actor) || !commandID.MatchString(l.node) || !text(requestKey, 256) || !commandHash.MatchString(requestSHA256) || !commandHash.MatchString(installSHA256) || keyID == "" {
		return nil, false, ErrInvalid
	}
	// Do not filter by node, installation or request digest: an existing
	// actor/key with different inputs is a conflict, never a new request.
	keyHash := upgradeHistoryHash([]byte(requestKey))
	var sequence int
	var matched bool
	err := l.tx.QueryRowContext(ctx, `SELECT sequence,node_id=$3 AND install_receipt_sha256=decode($4,'hex') AND request_sha256=decode($5,'hex')
 FROM node_service_upgrades WHERE admin_id=$1 AND request_key_sha256=decode($2,'hex')`, l.actor, keyHash, l.node, installSHA256, requestSHA256).Scan(&sequence, &matched)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !matched || sequence < 1 {
		return nil, false, ErrConflict
	}
	// Pin the head across the READ COMMITTED checks of the canonical rows,
	// projections, retained outcomes, byte count and hash chain.
	var count int
	err = l.tx.QueryRowContext(ctx, `SELECT sequence FROM node_upgrade_heads WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND key_id=decode($3,'hex') FOR SHARE`, l.node, installSHA256, keyID).Scan(&count)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrConflict
	}
	if err != nil {
		return nil, false, err
	}
	if sequence > count {
		return nil, false, ErrConflict
	}
	rows, err := readUpgradeHistory(ctx, l.tx, l.node, installSHA256, keyID)
	if err != nil {
		return nil, false, err
	}
	if len(rows) != count {
		return nil, false, ErrConflict
	}
	var result []byte
	for i, raw := range rows {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		var entry upgradeHistoryEntry
		var signed upgradegrant.Envelope
		if json.Unmarshal([]byte(raw), &entry) != nil || json.Unmarshal(entry.Authorization, &signed) != nil || !verifyAppendEnvelope(signed, publicKey) {
			return nil, false, ErrConflict
		}
		canonical, err := json.Marshal(signed)
		if err != nil || !bytes.Equal(canonical, entry.Authorization) {
			return nil, false, ErrConflict
		}
		if i+1 != sequence {
			continue
		}
		digest, err := upgradeEnvelopeRequestDigest(signed.Payload, installSHA256)
		if err != nil || digest != requestSHA256 || entry.AdminID != l.actor || entry.RequestKeySHA256 != keyHash {
			return nil, false, ErrConflict
		}
		result = entry.Authorization
	}
	if session != nil {
		if _, err := lockUpgradeOperator(ctx, l.tx, session.principal, session.maxAge); err != nil {
			return nil, false, err
		}
	}
	if err := l.tx.Commit(); err != nil {
		return nil, false, err
	}
	return result, true, nil
}
