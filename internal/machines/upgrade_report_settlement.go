package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

// Private storage input, never a request body. The caller must independently
// verify the installation, issuer and journal heads, grant use at intent,
// exact receipt and running generation, and keep that review valid through
// commit. A compact legacy receipt can only be used for retry lookup.
type upgradeCompletionReview struct {
	Node, Fingerprint, Generation string
	LastSequence                  int64
	Head                          upgradeAppendHead
	Report                        upgradeReportRetry
	Envelope, Receipt             []byte
	ReviewUntil, HeartbeatAt      time.Time
	Capabilities                  []byte
}

func (r upgradeCompletionReview) valid() bool {
	h := r.Head
	return commandID.MatchString(r.Node) && commandHash.MatchString(r.Generation) && r.LastSequence > 0 &&
		commandHash.MatchString(h.InstallSHA256) && commandHash.MatchString(h.HeadSHA256) &&
		len(h.PublicKey) == base64.RawURLEncoding.EncodedLen(ed25519.PublicKeySize) &&
		commandHash.MatchString(h.KeyID) && executiongrant.KeyIDFor(h.PublicKey) == h.KeyID &&
		h.Sequence > 0 && h.Sequence <= 1024 && h.CanonicalBytes > 0 && h.CanonicalBytes <= 16<<20 &&
		upgradeHistoryHash(r.Envelope) == r.Report.Authorization
}

// settleCompletedUpgrade consumes only a terminal report already accepted by
// enrollment.Heartbeat. It never writes heartbeat state or supplies evidence
// to the node. For a lost reply after review expiry or head advancement use
// matchCompletedUpgradeRetry, which requires no new installation observation.
func settleCompletedUpgrade(ctx context.Context, db *sql.DB, leaf *x509.Certificate, r upgradeCompletionReview) error {
	if ctx == nil || db == nil || leaf == nil || len(leaf.Raw) == 0 || len(leaf.Raw) > 16<<10 ||
		len(r.Capabilities) > 16<<10 || len(r.Envelope) == 0 || len(r.Envelope) > 16<<10 || len(r.Receipt) == 0 || len(r.Receipt) > 16<<10 {
		return ErrInvalid
	}
	peer := &x509.Certificate{Raw: bytes.Clone(leaf.Raw)}
	r.Envelope, r.Receipt = bytes.Clone(r.Envelope), bytes.Clone(r.Receipt)
	fp := sha256.Sum256(peer.Raw)
	if r.Fingerprint != hex.EncodeToString(fp[:]) || !r.valid() {
		return ErrInvalid
	}
	r.Capabilities = bytes.Clone(r.Capabilities)
	terminal, generation, _, valid := upgradegrant.ParseTerminalCapabilities(r.Capabilities)
	if !valid {
		return ErrInvalid
	}
	if upgradeReportRetry(terminal) != r.Report || generation != r.Generation {
		return ErrConflict
	}
	completion, ok := r.Report.parseReceipt(r.Receipt)
	if !ok || completion == nil {
		return ErrInvalid
	}
	if completion.ToGenerationSHA256 != r.Generation {
		return ErrConflict
	}
	now := time.Now()
	if !r.ReviewUntil.After(now) || r.ReviewUntil.After(now.Add(30*time.Second)) {
		return ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, r.ReviewUntil)
	defer cancel()
	// The authenticated request or the live inspector may expire first.
	// Carry that earlier bound through the database audit commit window.
	until, _ := ctx.Deadline()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := migrations.LockUpgradeSchema(ctx, tx); err != nil {
		return err
	}
	if err := authenticateUpgradeReporter(ctx, tx, peer, r.Node); err != nil {
		return err
	}
	if err := (upgradeInventoryPin{r.LastSequence, r.HeartbeatAt, r.Generation, r.Capabilities}).check(ctx, tx, r.Node); err != nil {
		return err
	}
	h := r.Head
	var sequence int
	err = tx.QueryRowContext(ctx, `SELECT sequence FROM node_upgrade_heads
 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND key_id=decode($3,'hex')
 AND head_sha256=decode($4,'hex') AND canonical_bytes=$5 FOR SHARE`,
		r.Node, h.InstallSHA256, h.KeyID, h.HeadSHA256, h.CanonicalBytes).Scan(&sequence)
	if errors.Is(err, sql.ErrNoRows) || err == nil && sequence != h.Sequence {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	// The heartbeat and generation invalidations commit under the node
	// lock. Refuse an inconsistent open grant instead of repairing it here.
	// An expiry observation is independent of void status.
	var grant int
	var reported bool
	var retained []byte
	var start, end, observed time.Time
	err = tx.QueryRowContext(ctx, `SELECT u.sequence,o.reported_at IS NOT NULL,o.receipt,least(n.last_heartbeat_at,o.reported_at),
 greatest(c.not_before,n.last_heartbeat_at,$8::timestamptz-interval '30 seconds'),least(c.not_after,c.overlap_until,$8::timestamptz)
 FROM node_service_upgrades u JOIN node_upgrade_outcomes o USING(node_id,install_receipt_sha256,sequence)
 JOIN nodes n ON n.id=u.node_id JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=$7
 WHERE u.node_id=$1 AND u.install_receipt_sha256=decode($2,'hex')
 AND u.envelope_sha256=decode($3,'hex') AND u.envelope=$4
 AND n.last_sequence=$5 AND n.reported_generation=$6
 AND n.last_heartbeat_at>=u.issued_at AND n.last_heartbeat_at<=clock_timestamp()
 AND (u.generation_sha256=decode($6,'hex') OR o.voided_at IS NOT NULL OR u.expires_at<=n.last_heartbeat_at OR o.expired_at IS NOT NULL)
 FOR UPDATE OF o`, r.Node, h.InstallSHA256, r.Report.Authorization, r.Envelope, r.LastSequence,
		r.Generation, fp[:], until).Scan(&grant, &reported, &retained, &observed, &start, &end)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if !completionMatchesGrant(completion, r.Envelope, observed) {
		return ErrConflict
	}
	if err := checkUpgradeReportHistory(ctx, tx, r.Node, h.InstallSHA256, h.KeyID, h.PublicKey, sequence); err != nil {
		return err
	}
	if err := authenticateUpgradeReporter(ctx, tx, peer, r.Node); err != nil {
		return err
	}
	if reported {
		if !bytes.Equal(retained, r.Receipt) {
			return ErrConflict
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return ctx.Err()
	}
	var state string
	err = tx.QueryRowContext(ctx, `UPDATE node_upgrade_outcomes SET
 reported_at=clock_timestamp(),receipt=$4,report_sha256=sha256($4::bytea),
 authorization_state=CASE WHEN voided_at IS NULL THEN 'open' ELSE 'voided' END
 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND sequence=$3 AND reported_at IS NULL
 RETURNING authorization_state,reported_at`, r.Node, h.InstallSHA256, grant, r.Receipt).Scan(&state, &observed)
	if err != nil {
		return err
	}
	if completion.StageTimes[len(completion.StageTimes)-1].After(observed) {
		return ErrConflict
	}
	event := audit.Node(r.Node, fp[:], "node.upgrade.reported", audit.OutcomeSucceeded).Target("", r.Node).With(
		"authorization_sha256", r.Report.Authorization, "receipt_sha256", r.Report.Receipt,
		"generation_sha256", r.Generation, "outcome", r.Report.Outcome, "authorization_state", state)
	if err := audit.RecordAndCommit(ctx, tx, event.WithCommitWindow(start, end)); err != nil {
		if errors.Is(err, audit.ErrCommitWindow) {
			return ErrConflict
		}
		// A failed response from the audit/commit operation cannot be
		// used as proof that no receipt was written. Preserve the cause.
		return errors.Join(errUpgradeReportUnconfirmed, err)
	}
	return nil
}
