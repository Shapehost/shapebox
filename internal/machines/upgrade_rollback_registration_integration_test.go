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

func TestRollbackRegistration(t *testing.T) {
	f := upgradeSettlementWithValidity(t, 20*time.Minute)
	if _, err := f.db.ExecContext(f.ctx, "UPDATE nodes SET cert_not_before=$2,cert_not_after=$3 WHERE id=$1", f.node, f.leaf.NotBefore, f.leaf.NotAfter); err != nil {
		t.Fatal(err)
	}
	var grant upgradegrant.Envelope
	if err := json.Unmarshal(f.review.Envelope, &grant); err != nil {
		t.Fatal(err)
	}
	p := grant.Payload
	actor := strings.Repeat("a", 32)
	req := upgradegrant.RollbackHeartbeatRegistration{
		Node: f.node, Certificate: sha256.Sum256(f.leaf.Raw), Expires: f.leaf.NotAfter,
		Sequence: f.review.LastSequence + 1, Generation: upgradeHistoryHash([]byte("restored generation")), SourceGeneration: p.GenerationSHA256,
		Binding: upgradegrant.ReplayBinding{FromReceiptSHA256: f.pin.InstallSHA256, PlanSHA256: f.review.Report.Plan, AuthorizationSHA256: f.review.Report.Authorization},
		Intent:  p.IssuedAt, RollbackIntent: time.Now().UTC(), IssuerHeadSHA256: f.pin.HeadSHA256,
	}
	review := rollbackRegistrationReview{
		Actor: actor, Head: f.pin, ReviewUntil: f.review.ReviewUntil,
		Prior:          upgradeRestoreJournal{NodeID: f.node, InstallSHA256: f.pin.InstallSHA256, HeadSHA256: f.pin.InstallSHA256, PendingResolved: true, Attempts: []upgradeRestoreAttempt{}},
		TargetManifest: p.ManifestSHA256, TargetHelper: p.Artifacts.Helper,
	}
	record := func(binding upgradegrant.ReplayBinding, count int) string {
		t.Helper()
		wire, err := json.Marshal(binding)
		if err != nil {
			t.Fatal(err)
		}
		previous := binding.PlanSHA256
		stage := func(name string) string {
			return `{"Stage":"` + name + `","Binding":` + string(wire) + `,"PreviousSHA256":"` + previous + `"}`
		}
		for _, name := range upgradegrant.CompletedStages()[:count] {
			previous = upgradeHistoryHash([]byte(stage(name)))
		}
		return stage("rollback_intent")
	}
	review.IntentRecord = record(req.Binding, 6)
	req.RollbackIntentSHA256 = upgradeHistoryHash([]byte(review.IntentRecord))
	review.Registration = req
	operator := heartbeatTestOperator(t, f)
	register := func(r rollbackRegistrationReview, request upgradegrant.RollbackHeartbeatRegistration) (func(context.Context, string) (upgradegrant.CoordinationResult, error), error) {
		return reviewedUpgradeHeartbeat(heartbeatTestWindow(t, f.ctx), f.db, operator, nil, &r).Register(f.ctx, operator, 0, upgradegrant.CoordinationRegistration{Rollback: &request})
	}
	refuse := func(t *testing.T, r rollbackRegistrationReview, request upgradegrant.RollbackHeartbeatRegistration) {
		t.Helper()
		before := f.settlementSnapshot(t)
		if wait, err := register(r, request); err == nil || wait != nil {
			t.Fatal("unreviewed registration")
		}
		if f.settlementSnapshot(t) != before {
			t.Fatal("refusal changed inventory, issuer or audit state")
		}
	}
	other := upgradeHistoryHash([]byte("other"))
	for _, name := range []string{"actor", "expired_review", "extended_review", "head", "installation", "key", "prior", "unresolved", "consumed", "source", "target", "helper", "grant", "plan", "sequence", "generation", "certificate", "early", "future", "wrong_time", "wrong_record", "reencoded", "swapped", "verified", "reopen", "stale_issuer"} {
		t.Run(name, func(t *testing.T) {
			r, a := review, req
			switch name {
			case "actor":
				r.Actor = strings.Repeat("c", 32)
			case "expired_review":
				r.ReviewUntil = time.Now().Add(-time.Second)
			case "extended_review":
				r.ReviewUntil = time.Now().Add(time.Minute)
			case "head":
				a.IssuerHeadSHA256 = other
			case "installation":
				r.Head.InstallSHA256 = other
			case "key":
				r.Head.KeyID = other
			case "prior":
				a.Binding.FromReceiptSHA256 = other
			case "unresolved":
				r.Prior.PendingResolved = false
			case "consumed":
				r.Prior.Attempts = []upgradeRestoreAttempt{{GrantID: p.ID, EnvelopeSHA256: req.Binding.AuthorizationSHA256, ParentSHA256: f.pin.InstallSHA256, ReceiptSHA256: other}}
				r.Prior.HeadSHA256 = other
				a.Binding.FromReceiptSHA256 = other
			case "source":
				a.SourceGeneration = other
			case "target":
				r.TargetManifest = other
			case "helper":
				r.TargetHelper = other
			case "grant":
				a.Binding.AuthorizationSHA256 = other
			case "plan":
				a.Binding.PlanSHA256 = other
			case "sequence":
				a.Sequence++
			case "generation":
				a.Generation = other
			case "certificate":
				a.Certificate[0]++
			case "early":
				a.Intent = p.IssuedAt.Add(-time.Microsecond)
			case "future":
				a.RollbackIntent = time.Now().Add(time.Minute)
			case "wrong_time":
				a.RollbackIntent = a.RollbackIntent.Add(-time.Nanosecond)
			case "wrong_record":
				a.RollbackIntentSHA256 = other
			case "reencoded":
				r.IntentRecord += "\n"
			case "swapped":
				r.IntentRecord = record(a.Binding, 7)
			case "verified":
				r.IntentRecord = record(a.Binding, 9)
			case "reopen":
				r.IntentRecord = record(a.Binding, 10)
			case "stale_issuer":
				a.IssuerHeadSHA256 = other
				r.Head.HeadSHA256 = other
			}
			switch name {
			case "prior", "consumed", "grant":
				r.IntentRecord = record(a.Binding, 6)
				a.RollbackIntentSHA256 = upgradeHistoryHash([]byte(r.IntentRecord))
			case "reencoded", "swapped", "verified", "reopen":
				a.RollbackIntentSHA256 = upgradeHistoryHash([]byte(r.IntentRecord))
			}
			switch name {
			case "wrong_time", "sequence", "generation":
			default:
				r.Registration = a
			}
			refuse(t, r, a)
		})
	}
	t.Run("demoted", func(t *testing.T) {
		set := func(on bool) {
			if _, err := f.db.ExecContext(f.ctx, "UPDATE auth_users SET platform_admin=$2 WHERE id=$1", actor, on); err != nil {
				t.Fatal(err)
			}
		}
		set(false)
		defer set(true)
		refuse(t, review, req)
	})
	f.issue(t)
	refuse(t, review, req)
	review.Head = f.pin
	req.IssuerHeadSHA256 = f.pin.HeadSHA256
	id := strings.Repeat("4", 32)
	for _, count := range []int{6, 8} {
		req.Sequence = f.review.LastSequence + 1
		review.IntentRecord = record(req.Binding, count)
		req.RollbackIntentSHA256 = upgradeHistoryHash([]byte(review.IntentRecord))
		review.Registration = req
		review.Registration.Intent = req.Intent.In(time.FixedZone("operator", 7200))
		wait, err := register(review, req)
		if err != nil || wait == nil {
			t.Fatal("registration", count, err)
		}
		if got, err := wait(enrollment.WithHeartbeatPoll(f.ctx), id); !errors.Is(err, enrollment.ErrHeartbeatPending) || got != (upgradegrant.CoordinationResult{}) {
			t.Fatal("single pending rollback poll", err)
		}
		f.postHeartbeat(t, []byte(`{"host_generation_sha256":"`+req.Generation+`","service_invocation_id":"`+id+`"}`))
		if count == 6 {
			// Audit refusal must preserve the committed POST and the unresolved
			// grant. Only a later authorized poll may consume that same slot.
			if _, err := f.db.ExecContext(f.ctx, `ALTER TABLE audit_events ADD CONSTRAINT refuse_rollback_digest
 CHECK (NOT (details ? 'confirmation_sha256')) NOT VALID`); err != nil {
				t.Fatal(err)
			}
			before := f.settlementSnapshot(t)
			got, err := wait(enrollment.WithHeartbeatPoll(f.ctx), id)
			if err == nil || got != (upgradegrant.CoordinationResult{}) || f.settlementSnapshot(t) != before {
				t.Fatal("audit refusal changed the rollback slot, history or audit chain")
			}
			if _, err := f.db.ExecContext(f.ctx, "ALTER TABLE audit_events DROP CONSTRAINT refuse_rollback_digest"); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
		if count == 8 {
			if _, err := f.db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=false WHERE id=$1", actor); err != nil {
				t.Fatal(err)
			}
			if got, err := wait(ctx, id); !errors.Is(err, ErrUnauthorized) || got != (upgradegrant.CoordinationResult{}) {
				t.Fatal("demotion after POST did not stop consumption", err)
			}
			if _, err := f.db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=true WHERE id=$1", actor); err != nil {
				t.Fatal(err)
			}
		}
		result, err := wait(enrollment.WithHeartbeatPoll(ctx), id)
		got := result.Rollback
		cancel()
		if err != nil || got == nil || result.Forward != nil || !got.Matches(req, id) || !got.AcceptedAt.Equal(f.review.HeartbeatAt) {
			t.Fatal("unconfirmed rollback", err)
		}
		want := upgradegrant.RollbackHeartbeatConfirmation{Registration: req, Invocation: id, AcceptedAt: f.review.HeartbeatAt}
		raw, ok := want.OperatorArchive()
		var matches int
		if !ok || f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM audit_events WHERE action='node.upgrade.heartbeat.confirm'
 AND target_id=$1 AND details->>'confirmation_sha256'=$2`, f.node, upgradeHistoryHash(raw)).Scan(&matches) != nil || matches != 1 {
			t.Fatal("audit did not pin the original accepted heartbeat")
		}
	}
	for _, action := range []string{"node.upgrade.heartbeat.register", "node.upgrade.heartbeat.confirm"} {
		var total, matched int
		if err := f.db.QueryRowContext(f.ctx, `SELECT count(*), count(*) FILTER (WHERE platform_admin AND authn_method='session'
 AND actor_id=$2 AND auth_session_id=$3 AND target_id=$4 AND details->>'direction'='rollback'
 AND details->>'authorization_sha256'=$5 AND details->>'plan_sha256'=$6 AND details->>'generation_sha256'=$7)
 FROM audit_events WHERE action=$1`, action, operator.User.ID, operator.SessionID, f.node, req.Binding.AuthorizationSHA256, req.Binding.PlanSHA256, req.Generation).Scan(&total, &matched); err != nil || total != 2 || matched != total {
			t.Fatal(action, total, matched, err)
		}
	}
	req.Sequence++
	if err := f.db.QueryRowContext(f.ctx, "SELECT voided_at FROM node_upgrade_outcomes WHERE node_id=$1 AND sequence=1 AND reported_at IS NULL", f.node).Scan(&req.Intent); err != nil {
		t.Fatal(err)
	}
	req.RollbackIntent = time.Now().UTC()
	review.Registration = req
	refuse(t, review, req)
}
