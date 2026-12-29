package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// RollbackAuditPins are selected by the offline reviewer independently of
// the database, operator archive and installed node. Session is a non-bearer
// identifier. Checkpoints must cover the selected events in the initial epoch.
type RollbackAuditPins struct {
	Installation, FirstKey     [32]byte           `json:"-"`
	Checkpoints                []SignedCheckpoint `json:"-"`
	Actor, Session             string             `json:"-"`
	Registration, Confirmation string             `json:"-"`
}

var errRollbackEvidence = errors.New("audit: rollback confirmation does not match the reviewed events")
var rollbackAuditID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// CheckRollbackConfirmation compares one independently retained operator
// confirmation with a signed part of a complete read-only database snapshot.
// It verifies the chain through its current head but cannot attest to the
// freshness of the checkpoint set, operator custody or terminal settlement.
func (p RollbackAuditPins) CheckRollbackConfirmation(ctx context.Context, db *sql.DB, c upgradegrant.RollbackHeartbeatConfirmation) error {
	if ctx == nil || db == nil || len(p.Checkpoints) > maxCheckpoints ||
		!rollbackAuditID.MatchString(p.Actor) || !rollbackAuditID.MatchString(p.Session) ||
		!rollbackAuditID.MatchString(p.Registration) || !rollbackAuditID.MatchString(p.Confirmation) ||
		p.Registration == p.Confirmation || c.AcceptedAt.Nanosecond()%1000 != 0 {
		return errRollbackEvidence
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, ok := c.OperatorArchive()
	if !ok {
		return errRollbackEvidence
	}
	digest := sha256.Sum256(raw)
	checkpoints := slices.Clone(p.Checkpoints)
	if err := verifySignatures(ctx, p.Installation, p.FirstKey, checkpoints); err != nil {
		return err
	}
	last := checkpoints[len(checkpoints)-1].Seq
	remaining := checkpointCursor(checkpoints)
	var registered time.Time
	var confirmed bool
	receipt, err := verifyDatabase(ctx, db, 1, false, nil, func(r Row) error {
		if err := remaining.check(r); err != nil {
			return err
		}
		switch r.EventID {
		case p.Registration:
			if !registered.IsZero() || r.OccurredAt.Before(c.Registration.RollbackIntent) || r.OccurredAt.After(c.AcceptedAt) ||
				!p.matches(r, c.Registration, "") {
				return errRollbackEvidence
			}
			registered = r.OccurredAt
		case p.Confirmation:
			if registered.IsZero() || confirmed || r.Seq > last || r.OccurredAt.Before(c.AcceptedAt) ||
				!r.OccurredAt.Before(c.Registration.Expires) || !r.OccurredAt.Before(registered.Add(180*time.Second)) ||
				!p.matches(r, c.Registration, hex.EncodeToString(digest[:])) {
				return errRollbackEvidence
			}
			confirmed = true
		default:
			// Both directions share one node slot. Never pair an older
			// registration with a later attempt, even if its digests match.
			if !registered.IsZero() && !confirmed && r.TargetID == c.Registration.Node &&
				(r.Action == "node.upgrade.heartbeat.register" || r.Action == "node.upgrade.heartbeat.confirm") {
				return errRollbackEvidence
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if _, err := remaining.finish(receipt, last); err != nil {
		return err
	}
	if !confirmed {
		return errRollbackEvidence
	}
	return ctx.Err()
}

func (p RollbackAuditPins) matches(r Row, registration upgradegrant.RollbackHeartbeatRegistration, digest string) bool {
	if r.ActorKind != string(ActorUser) || !r.PlatformAdmin || r.ActorID != p.Actor ||
		r.AuthnMethod != string(AuthnSession) || r.AuthSessionID != p.Session || len(r.NodeCertFingerprint) != 0 ||
		r.TargetKind != "node" || r.TargetID != registration.Node || r.Outcome != string(OutcomeSucceeded) ||
		r.ProjectID != "" || r.OperationID != "" || r.ReasonCode != "" {
		return false
	}
	action := "node.upgrade.heartbeat.register"
	fields := map[string]any{
		"direction": "rollback", "authorization_sha256": registration.Binding.AuthorizationSHA256,
		"plan_sha256": registration.Binding.PlanSHA256, "generation_sha256": registration.Generation,
	}
	if digest != "" {
		action = "node.upgrade.heartbeat.confirm"
		fields["confirmation_sha256"] = digest
	}
	want, err := canonicalDetails(fields)
	if err != nil || r.Action != action {
		return false
	}
	got, err := CanonicalJSON(r.Details)
	return err == nil && bytes.Equal(got, want)
}
