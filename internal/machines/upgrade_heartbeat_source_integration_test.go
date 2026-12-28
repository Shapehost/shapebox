//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Build the operator's snapshot and the installer's proposal in separate
// storage. Only the proposal travels through Register.
func heartbeatSourceFixture(t *testing.T, f *upgradeSettlementCase, direction string) (UpgradeHeartbeatEvidence, upgradegrant.CoordinationRegistration, string, []byte) {
	t.Helper()
	if _, err := f.db.ExecContext(f.ctx, "UPDATE nodes SET cert_not_before=$2,cert_not_after=$3 WHERE id=$1", f.node, f.leaf.NotBefore, f.leaf.NotAfter); err != nil {
		t.Fatal(err)
	}
	var grant upgradegrant.Envelope
	if err := json.Unmarshal(f.review.Envelope, &grant); err != nil {
		t.Fatal(err)
	}
	p := grant.Payload
	e := UpgradeHeartbeatEvidence{Head: f.pin, ReviewUntil: f.review.ReviewUntil}
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if direction == "forward" {
		request := upgradegrant.HeartbeatRegistration{
			HeartbeatAttempt: upgradegrant.HeartbeatAttempt{
				Node: f.node, Certificate: sha256.Sum256(f.leaf.Raw), Expires: f.leaf.NotAfter,
				Sequence: f.review.LastSequence + 1, Generation: f.review.Generation,
				Pending: upgradegrant.Pending{Authorization: f.review.Report.Authorization, Plan: f.review.Report.Plan},
			},
			Intent: p.IssuedAt, SourceGeneration: p.GenerationSHA256,
			TargetManifest: p.ManifestSHA256, TargetHelper: p.Artifacts.Helper,
		}
		reviewed := request
		e.Forward = &reviewed
		body := marshal(map[string]any{"host_generation_sha256": request.Generation, "service_upgrade": request.Pending})
		return e, upgradegrant.CoordinationRegistration{Forward: &request}, "", body
	}

	binding := upgradegrant.ReplayBinding{FromReceiptSHA256: f.pin.InstallSHA256, PlanSHA256: f.review.Report.Plan, AuthorizationSHA256: f.review.Report.Authorization}
	previous := binding.PlanSHA256
	stage := func(name string) []byte {
		return marshal(struct {
			Stage          string
			Binding        upgradegrant.ReplayBinding
			PreviousSHA256 string
		}{name, binding, previous})
	}
	for _, name := range upgradegrant.CompletedStages() {
		previous = upgradeHistoryHash(stage(name))
		if name == "swap_intent" {
			break
		}
	}
	intent := stage("rollback_intent")
	request := upgradegrant.RollbackHeartbeatRegistration{
		Node: f.node, Certificate: sha256.Sum256(f.leaf.Raw), Expires: f.leaf.NotAfter,
		Sequence: f.review.LastSequence + 1, Generation: upgradeHistoryHash([]byte("restored generation")), SourceGeneration: p.GenerationSHA256,
		Binding: binding, Intent: p.IssuedAt, RollbackIntent: time.Now().UTC(),
		IssuerHeadSHA256: f.pin.HeadSHA256, RollbackIntentSHA256: upgradeHistoryHash(intent),
	}
	e.Rollback = &UpgradeRollbackEvidence{
		Registration: request, IntentRecord: string(intent), TargetManifest: p.ManifestSHA256, TargetHelper: p.Artifacts.Helper,
		Prior: UpgradePriorJournal{NodeID: f.node, InstallSHA256: f.pin.InstallSHA256, HeadSHA256: f.pin.InstallSHA256, PendingResolved: true, Attempts: []UpgradePriorAttempt{}},
	}
	invocation := strings.Repeat("4", 32)
	body := marshal(map[string]string{"host_generation_sha256": request.Generation, "service_invocation_id": invocation})
	return e, upgradegrant.CoordinationRegistration{Rollback: &request}, invocation, body
}

func TestUpgradeHeartbeatSource(t *testing.T) {
	for _, direction := range []string{"forward", "rollback"} {
		for _, outcome := range []string{"confirm", "lost_observation"} {
			t.Run(direction+"/"+outcome, func(t *testing.T) {
				f := upgradeSettlementWithValidity(t, 20*time.Minute)
				e, request, invocation, body := heartbeatSourceFixture(t, f, direction)
				operator := heartbeatTestOperator(t, f)
				store := NewStore(f.db)
				observer, lose := context.WithCancel(heartbeatTestWindow(t, f.ctx))
				defer lose()
				review := func() UpgradeHeartbeatReviewer {
					t.Helper()
					r, err := store.ReviewUpgradeHeartbeat(observer, operator, e)
					if err != nil {
						t.Fatal("snapshot", err)
					}
					return r
				}
				// A second signed issuance between independent observation
				// and POST must invalidate the captured head.
				stale := review()
				f.issue(t)
				before := f.settlementSnapshot(t)
				if wait, err := stale.Register(f.ctx, operator, time.Minute, request); wait != nil || !errors.Is(err, ErrConflict) {
					t.Fatal("accepted obsolete issuer head", err)
				}
				e.Head = f.pin
				if request.Rollback != nil {
					request.Rollback.IssuerHeadSHA256 = f.pin.HeadSHA256
					e.Rollback.Registration.IssuerHeadSHA256 = f.pin.HeadSHA256
				}
				r := review()
				// An edit to the source after review must neither authorize
				// a changed proposal nor invalidate the original one.
				changed := upgradeHistoryHash([]byte("changed generation"))
				var generation *string
				if request.Forward != nil {
					e.Forward.Generation = changed
					generation = &request.Forward.Generation
				} else {
					e.Rollback.Registration.Generation = changed
					generation = &request.Rollback.Generation
				}
				original := *generation
				*generation = changed
				if wait, err := r.Register(f.ctx, operator, time.Minute, request); wait != nil || !errors.Is(err, ErrConflict) {
					t.Fatal("accepted edited proposal", err)
				}
				*generation = original
				if f.settlementSnapshot(t) != before {
					t.Fatal("rejected registration changed inventory, issuer or audit state")
				}
				copyOfReview := r
				post, finish := context.WithCancel(f.ctx)
				wait, err := r.Register(post, operator, time.Minute, request)
				finish()
				if err != nil || wait == nil {
					t.Fatal("registration", err)
				}
				if retry, err := copyOfReview.Register(f.ctx, operator, time.Minute, request); retry != nil || !errors.Is(err, ErrConflict) {
					t.Fatal("replayed review", err)
				}
				poll := enrollment.WithHeartbeatPoll(f.ctx)
				var zero upgradegrant.CoordinationResult
				if got, err := wait(poll, invocation); !errors.Is(err, enrollment.ErrHeartbeatPending) || got != zero {
					t.Fatal("POST cancellation ended observation", err)
				}
				f.postHeartbeat(t, body)
				if outcome == "lost_observation" {
					lose()
					if got, err := wait(poll, invocation); !errors.Is(err, context.Canceled) || got != zero {
						t.Fatal("accepted evidence after observation loss", err)
					}
				} else {
					got, err := wait(poll, invocation)
					if err != nil {
						t.Fatal("confirmation", err)
					}
					if a := request.Forward; a != nil {
						if got.Rollback != nil || got.Forward == nil || !got.Forward.Matches(a.HeartbeatAttempt) || !got.Forward.AcceptedAt.Equal(f.review.HeartbeatAt) {
							t.Fatal("wrong forward evidence")
						}
					} else if got.Forward != nil || got.Rollback == nil || !got.Rollback.Matches(*request.Rollback, invocation) || !got.Rollback.AcceptedAt.Equal(f.review.HeartbeatAt) {
						t.Fatal("wrong rollback evidence")
					}
					if again, err := wait(poll, invocation); err == nil || again != zero {
						t.Fatal("replayed confirmation")
					}
				}
				var present bool
				if err := f.db.QueryRowContext(f.ctx, "SELECT upgrade_heartbeat IS NOT NULL FROM nodes WHERE id=$1", f.node).Scan(&present); err != nil || present != (outcome == "lost_observation") {
					t.Fatal("unexpected confirmation slot state", err)
				}
			})
		}
	}
}

func TestUpgradeHeartbeatSnapshotRefusals(t *testing.T) {
	f := upgradeSettlementWithValidity(t, 20*time.Minute)
	store := NewStore(f.db)
	operator := heartbeatTestOperator(t, f)
	observer := heartbeatTestWindow(t, f.ctx)
	base, _, _, _ := heartbeatSourceFixture(t, f, "rollback")
	forward, _, _, _ := heartbeatSourceFixture(t, f, "forward")
	before := f.settlementSnapshot(t)
	for _, name := range []string{"none", "both", "no_deadline", "short_observation", "late_review", "extended_review", "no_admin", "expired_session", "bad_key", "over_count", "over_bytes", "no_head", "future_intent", "future_rollback", "wrong_issuer", "unknown_prior", "unresolved", "different_install", "different_parent", "record", "target", "helper", "expired_certificate", "consumed", "full_prefix"} {
		t.Run(name, func(t *testing.T) {
			e, p, ctx := base, operator, observer
			b := *base.Rollback
			e.Rollback = &b
			now := time.Now().UTC()
			switch name {
			case "none":
				e.Rollback = nil
			case "both":
				e.Forward = forward.Forward
			case "no_deadline":
				ctx = context.Background()
			case "short_observation":
				short, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				ctx = short
			case "late_review":
				e.ReviewUntil = now
			case "extended_review":
				e.ReviewUntil = now.Add(time.Minute)
			case "no_admin":
				p.User.PlatformAdmin = false
			case "expired_session":
				p.ExpiresAt = now
			case "bad_key":
				e.Head.KeyID = e.Head.HeadSHA256
			case "over_count":
				e.Head.Sequence = 1025
			case "over_bytes":
				e.Head.CanonicalBytes = 16<<20 + 1
			case "no_head":
				e.Head.HeadSHA256 = ""
			case "future_intent":
				e = forward
				a := *forward.Forward
				a.Intent = now.Add(time.Minute)
				e.Forward = &a
			case "future_rollback":
				b.Registration.RollbackIntent = now.Add(time.Minute)
			case "wrong_issuer":
				b.Registration.IssuerHeadSHA256 = e.Head.InstallSHA256
			case "unknown_prior":
				b.Prior.Attempts = nil
			case "unresolved":
				b.Prior.PendingResolved = false
			case "different_install":
				b.Prior.InstallSHA256 = e.Head.HeadSHA256
			case "different_parent":
				b.Prior.HeadSHA256 = e.Head.HeadSHA256
			case "record":
				b.IntentRecord += " "
				b.Registration.RollbackIntentSHA256 = upgradeHistoryHash([]byte(b.IntentRecord))
			case "target":
				b.TargetManifest = ""
			case "helper":
				b.TargetHelper = ""
			case "expired_certificate":
				b.Registration.Expires = now.Truncate(time.Second)
				b.Registration.Intent = now.Add(-time.Minute)
				b.Registration.RollbackIntent = now.Add(-time.Second)
			case "consumed", "full_prefix":
				old := upgradeHistoryHash([]byte("previous installation"))
				e.Head.InstallSHA256 = old
				b.Prior.InstallSHA256 = old
				a := UpgradePriorAttempt{GrantID: strings.Repeat("a", 32), ParentSHA256: old, ReceiptSHA256: b.Prior.HeadSHA256, EnvelopeSHA256: e.Head.HeadSHA256}
				if name == "consumed" {
					e.Head.Sequence = 2
					a.EnvelopeSHA256 = b.Registration.Binding.AuthorizationSHA256
				}
				b.Prior.Attempts = []UpgradePriorAttempt{a}
			}
			if r, err := store.ReviewUpgradeHeartbeat(ctx, p, e); err == nil || r != (UpgradeHeartbeatReviewer{}) {
				t.Fatal("accepted invalid review")
			}
		})
	}
	if f.settlementSnapshot(t) != before {
		t.Fatal("refusal changed persisted state")
	}
}
