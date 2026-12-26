package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The reviewer independently authenticates the installer, journal intent,
// plan and observed target generation. Neither a node certificate nor the
// signed source grant authenticates the plan digest. Keep that review live
// through registration and never decode this value from the agent request.
type upgradeRegistrationReview struct {
	Head         upgradeAppendHead
	Registration upgradegrant.HeartbeatRegistration
	ReviewUntil  time.Time
}

// registerUpgradeHeartbeat corroborates use of an existing grant. It
// neither issues a new grant nor authorizes a second apply. The short review
// deadline governs registration only. The caller retains the original
// startup deadline for the returned waiter.
func registerUpgradeHeartbeat(ctx context.Context, db *sql.DB, r upgradeRegistrationReview, request upgradegrant.HeartbeatRegistration, record enrollment.HeartbeatCommit, authorize func(context.Context, *sql.Tx) error) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error) {
	h := r.Head
	if ctx == nil || db == nil || !request.Valid() || !r.Registration.Valid() ||
		!commandHash.MatchString(h.InstallSHA256) || !commandHash.MatchString(h.HeadSHA256) ||
		len(h.PublicKey) != base64.RawURLEncoding.EncodedLen(ed25519.PublicKeySize) ||
		!commandHash.MatchString(h.KeyID) || executiongrant.KeyIDFor(h.PublicKey) != h.KeyID ||
		h.Sequence < 1 || h.Sequence > 1024 || h.CanonicalBytes < 1 || h.CanonicalBytes > 16<<20 {
		return nil, ErrInvalid
	}
	// Normalize time zones and strip process-local monotonic readings
	// before comparing every field, including the independent plan pin.
	request.Intent, request.Expires = request.Intent.UTC(), request.Expires.UTC()
	r.Registration.Intent, r.Registration.Expires = r.Registration.Intent.UTC(), r.Registration.Expires.UTC()
	now := time.Now()
	if request != r.Registration || !r.ReviewUntil.After(now) || r.ReviewUntil.After(now.Add(30*time.Second)) {
		return nil, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, r.ReviewUntil)
	defer cancel()
	return enrollment.NewStore(db, nil).PrepareUpgradeHeartbeat(ctx, request.HeartbeatAttempt, record, authorize, func(ctx context.Context, tx *sql.Tx) error {
		// Enrollment already holds the schema and node locks. Keep the
		// independently pinned issuer head and outcome locked until the
		// observation is armed in this same transaction.
		var sequence int
		err := tx.QueryRowContext(ctx, `SELECT sequence FROM node_upgrade_heads
 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND key_id=decode($3,'hex')
 AND head_sha256=decode($4,'hex') AND canonical_bytes=$5 FOR SHARE`,
			request.Node, h.InstallSHA256, h.KeyID, h.HeadSHA256, h.CanonicalBytes).Scan(&sequence)
		if errors.Is(err, sql.ErrNoRows) || err == nil && sequence != h.Sequence {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		var raw []byte
		var voided sql.NullTime
		err = tx.QueryRowContext(ctx, `SELECT u.envelope,o.voided_at FROM node_service_upgrades u
 JOIN node_upgrade_outcomes o USING(node_id,install_receipt_sha256,sequence)
 WHERE u.node_id=$1 AND u.install_receipt_sha256=decode($2,'hex')
 AND u.envelope_sha256=decode($3,'hex') AND o.reported_at IS NULL
 FOR SHARE OF o`, request.Node, h.InstallSHA256, request.Pending.Authorization).Scan(&raw, &voided)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if err := checkUpgradeReportHistory(ctx, tx, request.Node, h.InstallSHA256, h.KeyID, h.PublicKey, sequence); err != nil {
			return err
		}
		// History verifies every canonical envelope and signature. Match
		// the selected grant against the original intent, even if it has
		// since expired or a generation change has voided further use.
		var grant upgradegrant.Envelope
		if upgradeHistoryHash(raw) != request.Pending.Authorization || json.Unmarshal(raw, &grant) != nil {
			return ErrConflict
		}
		p := grant.Payload
		var observed time.Time
		if err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&observed); err != nil {
			return err
		}
		if p.NodeID != request.Node || p.GenerationSHA256 != request.SourceGeneration ||
			p.ManifestSHA256 != request.TargetManifest || p.Artifacts.Helper != request.TargetHelper ||
			request.Intent.Before(p.IssuedAt) || !request.Intent.Before(p.ExpiresAt) ||
			voided.Valid && !request.Intent.Before(voided.Time) || request.Intent.After(observed) ||
			!observed.Before(r.ReviewUntil) {
			return ErrConflict
		}
		return nil
	})
}
