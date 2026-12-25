package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

// Project only a strictly parsed terminal report. Receipt is the digest of
// the exact journal bytes retained at first acceptance.
type upgradeReportRetry struct {
	Authorization, Plan, Receipt, Outcome string
}

func (r upgradeReportRetry) valid() bool {
	return r.Outcome == "completed" && commandHash.MatchString(r.Authorization) &&
		commandHash.MatchString(r.Plan) && commandHash.MatchString(r.Receipt)
}

func (r upgradeReportRetry) matches(raw []byte) bool {
	if !r.valid() || len(raw) == 0 || len(raw) > 16<<10 || upgradeHistoryHash(raw) != r.Receipt {
		return false
	}
	var receipt upgradegrant.JournalReceipt
	if json.Unmarshal(raw, &receipt) != nil || receipt.Outcome != r.Outcome ||
		receipt.Binding.AuthorizationSHA256 != r.Authorization || receipt.Binding.PlanSHA256 != r.Plan ||
		!commandHash.MatchString(receipt.Binding.FromReceiptSHA256) || !commandHash.MatchString(receipt.LastStageSHA256) ||
		!slices.Equal(receipt.Stages, upgradegrant.CompletedStages()) {
		return false
	}
	canonical, err := json.Marshal(receipt)
	return err == nil && bytes.Equal(canonical, raw)
}

// matchCompletedUpgradeRetry checks an already committed outcome only. The
// caller supplies the fresh transport-verified peer leaf and independently
// pinned installation and execution trust. A match neither establishes first
// acceptance nor authorizes delivery, marker removal or another audit event.
func matchCompletedUpgradeRetry(ctx context.Context, db *sql.DB, node string, leaf *x509.Certificate, install, publicKey string, report upgradeReportRetry) error {
	if ctx == nil || db == nil || !commandID.MatchString(node) || leaf == nil || len(leaf.Raw) == 0 ||
		!commandHash.MatchString(install) || len(publicKey) != base64.RawURLEncoding.EncodedLen(ed25519.PublicKeySize) || !report.valid() {
		return ErrInvalid
	}
	key := executiongrant.KeyIDFor(publicKey)
	if key == "" {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	peer := &x509.Certificate{Raw: bytes.Clone(leaf.Raw)}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := migrations.LockUpgradeSchema(ctx, tx); err != nil {
		return err
	}
	if err := authenticateUpgradeReporter(ctx, tx, peer, node); err != nil {
		return err
	}
	var count int
	err = tx.QueryRowContext(ctx, `SELECT sequence FROM node_upgrade_heads
 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND key_id=decode($3,'hex') FOR SHARE`,
		node, install, key).Scan(&count)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	// The issuer may have advanced since completion. Select by exact
	// envelope digest, never by the latest sequence or a journal index.
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT o.receipt FROM node_service_upgrades u
 JOIN node_upgrade_outcomes o USING(node_id,install_receipt_sha256,sequence)
 WHERE u.node_id=$1 AND u.install_receipt_sha256=decode($2,'hex')
 AND u.envelope_sha256=decode($3,'hex') AND o.reported_at IS NOT NULL
 AND o.report_sha256=decode($4,'hex') AND octet_length(o.receipt) BETWEEN 1 AND 16384
 FOR SHARE OF o`, node, install, report.Authorization, report.Receipt).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if !report.matches(raw) {
		return ErrConflict
	}
	if err := checkUpgradeReportHistory(ctx, tx, node, install, key, publicKey, count); err != nil {
		return err
	}
	// Certificate validity and rotation overlap can lapse during lock waits.
	if err := authenticateUpgradeReporter(ctx, tx, peer, node); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return ctx.Err()
}

func authenticateUpgradeReporter(ctx context.Context, tx *sql.Tx, peer *x509.Certificate, node string) error {
	id, err := enrollment.LockIdentity(ctx, tx, peer)
	if err != nil {
		return err
	}
	if id != node {
		return ErrConflict
	}
	return nil
}

// The caller holds the installation head across both scans.
func checkUpgradeReportHistory(ctx context.Context, tx *sql.Tx, node, install, key, publicKey string, count int) error {
	history, err := readUpgradeHistory(ctx, tx, node, install, key)
	if err != nil {
		return err
	}
	if len(history) != count || count == 0 {
		return ErrConflict
	}
	return checkIssuerRequests(ctx, tx, node, install, publicKey, history)
}
