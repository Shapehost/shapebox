package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Independent operator evidence, never a request body. Prior covers the
// resolved attempts preceding this rollback. The coordinator authenticates
// the installer, journal prefix and timestamps, source files, restored
// generation and absent marker. Cancel the review if any observation lapses.
type rollbackRegistrationReview struct {
	Actor                        string
	Head                         upgradeAppendHead
	Prior                        upgradeRestoreJournal
	Registration                 upgradegrant.RollbackHeartbeatRegistration
	IntentRecord                 string
	TargetManifest, TargetHelper string
	ReviewUntil                  time.Time
}

// Replay the canonical journal links from the pinned plan. Only the isolated
// crash rehearsal has a third predecessor for its fixed target. The record
// does not encode time, so compare both observed times in the registration.
func matchesRollbackIntent(binding upgradegrant.ReplayBinding, record, targetManifest, targetHelper string) bool {
	type stage struct {
		Stage          string
		Binding        upgradegrant.ReplayBinding
		PreviousSHA256 string
	}
	previous := binding.PlanSHA256
	for _, name := range upgradegrant.CompletedStages() {
		raw, err := json.Marshal(stage{name, binding, previous})
		if err != nil {
			return false
		}
		previous = upgradeHistoryHash(raw)
		if name == "swap_intent" || name == "helper_started" || name == "swapped" && ins01CrashTarget(targetManifest, targetHelper) {
			intent, err := json.Marshal(stage{"rollback_intent", binding, previous})
			if err == nil && string(intent) == record {
				return true
			}
			if name == "helper_started" {
				break
			}
		}
	}
	return false
}

// The actor comes from an authenticated administrator session with step-up.
// Lock it before the node. Registration never authorizes a new grant,
// service dispatch, admission or release of the restored process.
func registerRollbackHeartbeat(ctx context.Context, db *sql.DB, actor string, r rollbackRegistrationReview, request upgradegrant.RollbackHeartbeatRegistration, record enrollment.HeartbeatCommit, authorize func(context.Context, *sql.Tx) error) (func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error), error) {
	h := r.Head
	if ctx == nil || db == nil || !commandID.MatchString(actor) || !request.Valid() || !r.Registration.Valid() ||
		!commandHash.MatchString(h.KeyID) || h.Sequence < 1 || len(r.IntentRecord) > 16384 ||
		!commandHash.MatchString(r.TargetManifest) || !commandHash.MatchString(r.TargetHelper) {
		return nil, ErrInvalid
	}
	normalize := func(a upgradegrant.RollbackHeartbeatRegistration) upgradegrant.RollbackHeartbeatRegistration {
		a.Intent, a.RollbackIntent, a.Expires = a.Intent.UTC(), a.RollbackIntent.UTC(), a.Expires.UTC()
		return a
	}
	now := time.Now()
	if actor != r.Actor || normalize(request) != normalize(r.Registration) || !r.ReviewUntil.After(now) ||
		r.ReviewUntil.After(now.Add(30*time.Second)) || h.HeadSHA256 != request.IssuerHeadSHA256 ||
		r.Prior.HeadSHA256 != request.Binding.FromReceiptSHA256 || request.RollbackIntentSHA256 != upgradeHistoryHash([]byte(r.IntentRecord)) ||
		!matchesRollbackIntent(request.Binding, r.IntentRecord, r.TargetManifest, r.TargetHelper) {
		return nil, ErrConflict
	}
	used, err := r.Prior.consumed(request.Node, h)
	if err != nil {
		return nil, err
	}
	if _, exists := used[request.Binding.AuthorizationSHA256]; exists {
		return nil, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, r.ReviewUntil)
	defer cancel()
	return enrollment.NewStore(db, nil).PrepareRollbackHeartbeat(ctx, request, record, authorize, func(ctx context.Context, tx *sql.Tx) error {
		// Pin the current issuer head and the unreported outcome of the
		// selected grant through the same commit that arms the heartbeat.
		var raw []byte
		var voided sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT u.envelope,o.voided_at FROM node_upgrade_heads h
 JOIN node_service_upgrades u USING(node_id,install_receipt_sha256)
 JOIN node_upgrade_outcomes o ON (o.node_id,o.install_receipt_sha256,o.sequence)=(u.node_id,u.install_receipt_sha256,u.sequence)
 WHERE h.node_id=$1 AND h.install_receipt_sha256=decode($2,'hex')
 AND h.key_id=decode($3,'hex') AND h.head_sha256=decode($4,'hex')
 AND h.sequence=$5 AND h.canonical_bytes=$6
 AND u.envelope_sha256=decode($7,'hex') AND o.reported_at IS NULL
 FOR SHARE OF h,o`, request.Node, h.InstallSHA256, h.KeyID, h.HeadSHA256, h.Sequence, h.CanonicalBytes, request.Binding.AuthorizationSHA256).Scan(&raw, &voided)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		// Revalidate all signed envelopes, request digests, outcomes and
		// previously consumed grants against the independent installation.
		if _, err := reconcileUpgradeRestoreTx(ctx, tx, request.Node, h, used); err != nil {
			return err
		}
		var grant upgradegrant.Envelope
		if upgradeHistoryHash(raw) != request.Binding.AuthorizationSHA256 || json.Unmarshal(raw, &grant) != nil {
			return ErrConflict
		}
		p := grant.Payload
		var observed time.Time
		if err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&observed); err != nil {
			return err
		}
		if p.NodeID != request.Node || p.GenerationSHA256 != request.SourceGeneration ||
			p.ManifestSHA256 != r.TargetManifest || p.Artifacts.Helper != r.TargetHelper ||
			request.Intent.Before(p.IssuedAt) || !request.Intent.Before(p.ExpiresAt) ||
			voided.Valid && !request.Intent.Before(voided.Time) || request.RollbackIntent.After(observed) ||
			!observed.Before(r.ReviewUntil) {
			return ErrConflict
		}
		return nil
	})
}
