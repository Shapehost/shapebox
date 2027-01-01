package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeIssuerHead pins the independently witnessed issuer history.
type UpgradeIssuerHead = upgradeAppendHead

// UpgradePriorJournal covers the resolved installation prefix immediately
// before the attempt being rolled back.
type UpgradePriorJournal = upgradeRestoreJournal
type UpgradePriorAttempt = upgradeRestoreAttempt

type UpgradeRollbackEvidence struct {
	Registration                 upgradegrant.RollbackHeartbeatRegistration
	Prior                        UpgradePriorJournal
	IntentRecord                 string
	TargetManifest, TargetHelper string
}

// UpgradeHeartbeatEvidence is supplied in process by the trusted observer.
// Exactly one direction must carry its independently measured registration.
// Keep this separate from both the HTTP proposal and the enrolled node.
type UpgradeHeartbeatEvidence struct {
	Head        UpgradeIssuerHead                   `json:"-"`
	ReviewUntil time.Time                           `json:"-"`
	Forward     *upgradegrant.HeartbeatRegistration `json:"-"`
	Rollback    *UpgradeRollbackEvidence            `json:"-"`
}

// ReviewUpgradeHeartbeat snapshots one authenticated observation. The caller
// must verify the installer, generation, journal and issuer pins independently,
// preserve the original deadlines and cancel observer on any loss of continuity.
// Registration still checks the exact proposal, session and history under lock.
func (s *Store) ReviewUpgradeHeartbeat(observer context.Context, p auth.Principal, evidence UpgradeHeartbeatEvidence) (UpgradeHeartbeatReviewer, error) {
	var zero UpgradeHeartbeatReviewer
	if s == nil || s.db == nil || observer == nil || (evidence.Forward == nil) == (evidence.Rollback == nil) {
		return zero, ErrInvalid
	}
	now := time.Now().UTC()
	if !p.User.PlatformAdmin || !commandID.MatchString(p.User.ID) || !commandID.MatchString(p.SessionID) || !p.ExpiresAt.After(now) {
		return zero, ErrUnauthorized
	}
	deadline, ok := observer.Deadline()
	if !ok {
		return zero, ErrInvalid
	}
	e, err := evidence.validatedObservation(now, deadline)
	if err != nil {
		return zero, err
	}
	var reviewer UpgradeHeartbeatReviewer
	if e.Forward != nil {
		reviewer = reviewedUpgradeHeartbeat(observer, s.db, p, &upgradeRegistrationReview{
			Head: e.Head, Registration: *e.Forward, ReviewUntil: e.ReviewUntil,
		}, nil)
	} else {
		b := e.Rollback
		reviewer = reviewedUpgradeHeartbeat(observer, s.db, p, nil, &rollbackRegistrationReview{
			Actor: p.User.ID, Head: e.Head, Prior: b.Prior, Registration: b.Registration, IntentRecord: b.IntentRecord,
			TargetManifest: b.TargetManifest, TargetHelper: b.TargetHelper, ReviewUntil: e.ReviewUntil,
		})
	}
	if !reviewer.ReadyFor(s, s.db) {
		return zero, ErrInvalid
	}
	return reviewer, nil
}

// Apply the same structural checks to the private supervisor packet and
// the in-process snapshot. Normalize timestamps on copies. The reviewer
// separately clones the journal attempts before retaining the snapshot.
func (evidence UpgradeHeartbeatEvidence) validatedObservation(now, deadline time.Time) (UpgradeHeartbeatEvidence, error) {
	var zero UpgradeHeartbeatEvidence
	until := evidence.ReviewUntil.UTC()
	if (evidence.Forward == nil) == (evidence.Rollback == nil) || deadline.After(now.Add(180*time.Second)) ||
		!until.After(now) || until.After(now.Add(30*time.Second)) || until.After(deadline) {
		return zero, ErrInvalid
	}
	h := evidence.Head
	if !validHeartbeatHead(h) {
		return zero, ErrInvalid
	}

	evidence.ReviewUntil = until
	if evidence.Forward != nil {
		a := *evidence.Forward
		a.Intent, a.Expires = a.Intent.UTC(), a.Expires.UTC()
		if !a.Valid() || a.Intent.After(now) || !a.Expires.After(now) {
			return zero, ErrInvalid
		}
		evidence.Forward = &a
	} else {
		b := *evidence.Rollback
		a := b.Registration
		a.Intent, a.RollbackIntent, a.Expires = a.Intent.UTC(), a.RollbackIntent.UTC(), a.Expires.UTC()
		if !a.Valid() || a.RollbackIntent.After(now) || !a.Expires.After(now) ||
			len(b.IntentRecord) > 16384 || !commandHash.MatchString(b.TargetManifest) || !commandHash.MatchString(b.TargetHelper) {
			return zero, ErrInvalid
		}
		if h.HeadSHA256 != a.IssuerHeadSHA256 || b.Prior.HeadSHA256 != a.Binding.FromReceiptSHA256 ||
			a.RollbackIntentSHA256 != upgradeHistoryHash([]byte(b.IntentRecord)) ||
			!matchesRollbackIntent(a.Binding, b.IntentRecord, b.TargetManifest, b.TargetHelper) {
			return zero, ErrConflict
		}
		used, err := b.Prior.consumed(a.Node, h)
		if err != nil {
			return zero, err
		}
		if _, exists := used[a.Binding.AuthorizationSHA256]; exists || len(used) >= h.Sequence {
			return zero, ErrConflict
		}
		b.Registration = a
		evidence.Rollback = &b
	}
	return evidence, nil
}

// SharesDatabase checks store identity without exposing the database handle.
func (s *Store) SharesDatabase(db *sql.DB) bool { return s != nil && db != nil && s.db == db }

// ReadyFor checks wiring before installing the reviewer on a server.
// It does not claim the review or authorize a registration.
func (r UpgradeHeartbeatReviewer) ReadyFor(s *Store, db *sql.DB) bool {
	if !s.SharesDatabase(db) || r.db != db || r.observer == nil || r.claimed == nil ||
		r.claimed.Load() || (r.forward == nil) == (r.rollback == nil) || r.live(r.observer) != nil {
		return false
	}
	now := time.Now()
	if r.forward != nil {
		return r.forward.ReviewUntil.After(now) && r.forward.Registration.Expires.After(now)
	}
	return r.rollback.ReviewUntil.After(now) && r.rollback.Registration.Expires.After(now)
}

func validHeartbeatHead(h UpgradeIssuerHead) bool {
	return commandHash.MatchString(h.InstallSHA256) && commandHash.MatchString(h.HeadSHA256) &&
		len(h.PublicKey) == base64.RawURLEncoding.EncodedLen(ed25519.PublicKeySize) &&
		commandHash.MatchString(h.KeyID) && executiongrant.KeyIDFor(h.PublicKey) == h.KeyID &&
		h.Sequence >= 1 && h.Sequence <= 1024 && h.CanonicalBytes >= 1 && h.CanonicalBytes <= 16<<20
}

// ReviewedNode returns the independently selected routing key only while
// this review is eligible for registration on the supplied database.
// Register still verifies the exact proposal, session and issuer history.
func (r UpgradeHeartbeatReviewer) ReviewedNode(store *Store, db *sql.DB) string {
	if !r.ReadyFor(store, db) {
		return ""
	}
	if r.forward != nil {
		return r.forward.Registration.Node
	}
	return r.rollback.Registration.Node
}
