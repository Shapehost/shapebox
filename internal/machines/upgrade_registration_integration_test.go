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

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func heartbeatTestOperator(t *testing.T, f *upgradeSettlementCase) auth.Principal {
	t.Helper()
	p := terminalTestPrincipal(t, f.db, f.ctx, strings.Repeat("a", 32))
	if err := f.db.QueryRowContext(f.ctx, `SELECT u.email,u.platform_admin,s.expires_at FROM auth_users u JOIN auth_sessions s ON u.id=s.user_id WHERE s.id=$1`, p.SessionID).Scan(&p.User.Email, &p.User.PlatformAdmin, &p.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUpgradeRegistration(t *testing.T) {
	f := upgradeSettlementWithValidity(t, 20*time.Minute)
	// deliveryCert replaces the fingerprint but leaves the inventory's
	// synthetic certificate times. Use the actual peer validity here.
	if _, err := f.db.ExecContext(f.ctx, "UPDATE nodes SET cert_not_before=$2,cert_not_after=$3 WHERE id=$1", f.node, f.leaf.NotBefore, f.leaf.NotAfter); err != nil {
		t.Fatal(err)
	}
	var grant upgradegrant.Envelope
	if err := json.Unmarshal(f.review.Envelope, &grant); err != nil {
		t.Fatal(err)
	}
	p := grant.Payload
	request := upgradegrant.HeartbeatRegistration{
		HeartbeatAttempt: upgradegrant.HeartbeatAttempt{
			Node: f.node, Certificate: sha256.Sum256(f.leaf.Raw), Expires: f.leaf.NotAfter,
			Sequence: f.review.LastSequence + 1, Generation: f.review.Generation,
			Pending: upgradegrant.Pending{Authorization: f.review.Report.Authorization, Plan: f.review.Report.Plan},
		},
		Intent: p.IssuedAt, SourceGeneration: p.GenerationSHA256,
		TargetManifest: p.ManifestSHA256, TargetHelper: p.Artifacts.Helper,
	}
	review := upgradeRegistrationReview{Head: f.pin, Registration: request, ReviewUntil: f.review.ReviewUntil}
	operator := heartbeatTestOperator(t, f)
	register := func(r upgradeRegistrationReview, req upgradegrant.HeartbeatRegistration) (func(context.Context, string) (upgradegrant.CoordinationResult, error), error) {
		return reviewedUpgradeHeartbeat(heartbeatTestWindow(t, f.ctx), f.db, operator, &r, nil).Register(f.ctx, operator, time.Minute, upgradegrant.CoordinationRegistration{Forward: &req})
	}
	refuse := func(t *testing.T, r upgradeRegistrationReview, req upgradegrant.HeartbeatRegistration) {
		t.Helper()
		before := f.settlementSnapshot(t)
		if wait, err := register(r, req); err == nil || wait != nil {
			t.Fatal("released unverified registration")
		}
		if f.settlementSnapshot(t) != before {
			t.Fatal("refusal changed inventory, issuer or audit state")
		}
	}
	other := upgradeHistoryHash([]byte("different pin"))
	for _, name := range []string{"unreviewed_plan", "unreviewed_target", "unreviewed_sequence", "expired_review", "installation", "issuer", "authorization", "source", "manifest", "helper", "early_intent", "expired_intent", "future_intent"} {
		t.Run(name, func(t *testing.T) {
			r, req := review, request
			switch name {
			case "unreviewed_plan":
				req.Pending.Plan = other
			case "unreviewed_target":
				req.Generation = other
			case "unreviewed_sequence":
				req.Sequence++
			case "expired_review":
				r.ReviewUntil = time.Now().Add(-time.Second)
			case "installation":
				r.Head.InstallSHA256 = other
			case "issuer":
				r.Head.KeyID = other
			case "authorization":
				req.Pending.Authorization = other
			case "source":
				req.SourceGeneration = other
			case "manifest":
				req.TargetManifest = other
			case "helper":
				req.TargetHelper = other
			case "early_intent":
				req.Intent = p.IssuedAt.Add(-time.Microsecond)
			case "expired_intent":
				req.Intent = p.ExpiresAt
			case "future_intent":
				req.Intent = p.IssuedAt.Add(time.Minute)
			}
			// Even matching installer and review inputs must agree with the
			// independent issuer history and the original grant window.
			switch name {
			case "unreviewed_plan", "unreviewed_target", "unreviewed_sequence":
			default:
				r.Registration = req
			}
			refuse(t, r, req)
		})
	}
	// A second issuance invalidates the previously pinned head.
	f.issue(t)
	refuse(t, review, request)
	// A fresh review still identifies the original grant by digest.
	review.Head, f.review.Head = f.pin, f.pin
	snapshot := reviewedUpgradeHeartbeat(heartbeatTestWindow(t, f.ctx), f.db, operator, &review, nil)
	proposal := upgradegrant.CoordinationRegistration{Forward: &request}
	for _, name := range []string{"wrong_session", "not_admin", "wrong_expiry", "negative_age", "expired_step_up", "revoked_session"} {
		t.Run(name, func(t *testing.T) {
			principal := operator
			age := time.Minute
			switch name {
			case "wrong_session":
				principal = heartbeatTestOperator(t, f)
			case "not_admin":
				principal.User.PlatformAdmin = false
			case "wrong_expiry":
				principal.ExpiresAt = principal.ExpiresAt.Add(time.Second)
			case "negative_age":
				age = -time.Second
			case "expired_step_up":
				age = time.Nanosecond
			case "revoked_session":
				principal = heartbeatTestOperator(t, f)
				if _, err := f.db.ExecContext(f.ctx, "UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1", principal.SessionID); err != nil {
					t.Fatal(err)
				}
			}
			reviewer := snapshot
			if name == "revoked_session" {
				reviewer = reviewedUpgradeHeartbeat(heartbeatTestWindow(t, f.ctx), f.db, principal, &review, nil)
			}
			if wait, err := reviewer.Register(f.ctx, principal, age, proposal); wait != nil || !errors.Is(err, ErrUnauthorized) {
				t.Fatal("unverified operator registration", err)
			}
		})
	}
	execAuditDDL := func(query string) {
		t.Helper()
		if _, err := f.db.ExecContext(f.ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	slot := func() []byte {
		t.Helper()
		var raw []byte
		if err := f.db.QueryRowContext(f.ctx, "SELECT upgrade_heartbeat FROM nodes WHERE id=$1", f.node).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	const drop = "ALTER TABLE audit_events DROP CONSTRAINT refuse_heartbeat"
	execAuditDDL("ALTER TABLE audit_events ADD CONSTRAINT refuse_heartbeat CHECK(action <> 'node.upgrade.heartbeat.register') NOT VALID")
	if w, err := register(review, request); w != nil || err == nil || slot() != nil {
		t.Fatal("registration survived audit refusal", err)
	}
	execAuditDDL(drop)
	wait, err := register(review, request)
	if err != nil || wait == nil {
		t.Fatal("registration", err)
	}
	if got, err := wait(enrollment.WithHeartbeatPoll(f.ctx), ""); !errors.Is(err, enrollment.ErrHeartbeatPending) || got != (upgradegrant.CoordinationResult{}) {
		t.Fatal("single pending poll", err)
	}
	pair, err := json.Marshal(request.Pending)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"host_generation_sha256":"` + request.Generation + `","service_upgrade":` + string(pair) + `}`)
	n, err := enrollment.NewStore(f.db, nil).Heartbeat(f.ctx, f.leaf, request.Sequence, raw)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	if _, err := f.db.ExecContext(ctx, "UPDATE auth_sessions SET created_at=clock_timestamp()-interval '2 minutes' WHERE id=$1", operator.SessionID); err != nil {
		t.Fatal(err)
	}
	if got, err := wait(enrollment.WithHeartbeatPoll(ctx), ""); !errors.Is(err, ErrUnauthorized) || got != (upgradegrant.CoordinationResult{}) {
		t.Fatal("stale step-up consumed confirmation", err)
	}
	if _, err := f.db.ExecContext(ctx, "UPDATE auth_sessions SET created_at=clock_timestamp() WHERE id=$1", operator.SessionID); err != nil {
		t.Fatal(err)
	}
	before := slot()
	execAuditDDL("ALTER TABLE audit_events ADD CONSTRAINT refuse_heartbeat CHECK(action <> 'node.upgrade.heartbeat.confirm') NOT VALID")
	if got, err := wait(enrollment.WithHeartbeatPoll(ctx), ""); err == nil || got != (upgradegrant.CoordinationResult{}) || len(before) == 0 || string(slot()) != string(before) {
		t.Fatal("confirmation survived audit refusal", err)
	}
	execAuditDDL(drop)
	result, err := wait(enrollment.WithHeartbeatPoll(ctx), "")
	got := result.Forward
	if err != nil || got == nil || result.Rollback != nil || !got.Matches(request.HeartbeatAttempt) || n.LastHeartbeat == nil || !got.AcceptedAt.Equal(*n.LastHeartbeat) {
		t.Fatal("missing committed confirmation", err)
	}
	for _, action := range []string{"node.upgrade.heartbeat.register", "node.upgrade.heartbeat.confirm"} {
		var total, matched int
		if err := f.db.QueryRowContext(f.ctx, `SELECT count(*), count(*) FILTER (WHERE platform_admin AND authn_method='session'
 AND actor_id=$2 AND auth_session_id=$3 AND target_id=$4 AND details->>'direction'='forward'
 AND details->>'authorization_sha256'=$5 AND details->>'plan_sha256'=$6 AND details->>'generation_sha256'=$7)
 FROM audit_events WHERE action=$1`, action, operator.User.ID, operator.SessionID, f.node, request.Pending.Authorization, request.Pending.Plan, request.Generation).Scan(&total, &matched); err != nil || total != 1 || matched != total {
			t.Fatal(action, total, matched, err)
		}
	}
	var voided bool
	if err := f.db.QueryRowContext(f.ctx, `SELECT voided_at IS NOT NULL AND void_reason='generation_changed' AND reported_at IS NULL
 FROM node_upgrade_outcomes WHERE node_id=$1 AND sequence=1`, f.node).Scan(&voided); err != nil || !voided {
		t.Fatal("target heartbeat must void the source grant without reporting completion", err)
	}
	t.Run("intent_after_void", func(t *testing.T) {
		req := request
		req.Sequence++
		if err := f.db.QueryRowContext(f.ctx, "SELECT voided_at FROM node_upgrade_outcomes WHERE node_id=$1 AND sequence=1", f.node).Scan(&req.Intent); err != nil {
			t.Fatal(err)
		}
		r := review
		r.Registration = req
		refuse(t, r, req)
	})
	t.Run("already_reported", func(t *testing.T) {
		f.review.LastSequence = request.Sequence
		f.heartbeat(t, f.review.Generation)
		if err := f.settle(); err != nil {
			t.Fatal(err)
		}
		req := request
		req.Sequence = f.review.LastSequence + 1
		review.Registration = req
		refuse(t, review, req)
	})
}
