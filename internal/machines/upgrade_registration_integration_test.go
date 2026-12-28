//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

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
	refuse := func(t *testing.T, r upgradeRegistrationReview, req upgradegrant.HeartbeatRegistration) {
		t.Helper()
		before := f.settlementSnapshot(t)
		if wait, err := prepareUpgradeRegistration(f.ctx, f.db, r, req); err == nil || wait != nil {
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
	wait, err := prepareUpgradeRegistration(f.ctx, f.db, review, request)
	if err != nil || wait == nil {
		t.Fatal("registration", err)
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
	got, err := wait(ctx)
	if err != nil || !got.Matches(request.HeartbeatAttempt) || n.LastHeartbeat == nil || !got.AcceptedAt.Equal(*n.LastHeartbeat) {
		t.Fatal("missing committed confirmation", err)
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
