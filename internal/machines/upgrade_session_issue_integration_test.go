//go:build integration

package machines

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

func TestSessionUpgradeIssuer(t *testing.T) {
	db, ctx, actor, prior, signer, target := upgradeInstallationFixture(t, false)
	s := NewStoreWithSigner(db, signer)
	issuer := newSessionUpgradeIssuer(s, actor, time.Minute)
	f := signedUpgradeRelease(t, "node-agent", "new helper", 0755, 2)
	f.pins.CPSchemaVersion = int(migrations.Version)
	source := *restartReceiptFixture(t).HostGeneration
	artifacts := target.Artifacts
	artifacts.Helper = strings.Repeat("1", 64)
	source.Artifacts = &artifacts
	source.HelperSHA256 = artifacts.Helper
	source.CgroupDevice, source.CgroupInode = 1, 2
	req := upgradeIssueRequest{
		NodeID: target.NodeID, InstallSHA256: prior.InstallSHA256, GenerationSHA256: source.SHA256(),
		ManifestSHA256: f.pins.ManifestSHA256, PolicyID: target.PolicyID, ValiditySeconds: 600,
	}
	if _, err := db.ExecContext(ctx, "UPDATE nodes SET reported_generation=$1 WHERE id=$2", req.GenerationSHA256, req.NodeID); err != nil {
		t.Fatal(err)
	}
	e := upgradeIssueEvidence{Head: prior, Source: source, Pins: f.pins, Manifest: f.manifest, Signature: f.signature, Archive: f.archive}
	e.VerifyGenesis = func(step context.Context) (upgradegrant.GenesisLease, error) {
		return &fixtureGenesisLease{ctx: step, proof: fixtureGenesisProof(req, prior)}, nil
	}
	session := func(t *testing.T) auth.Principal {
		t.Helper()
		p := terminalTestPrincipal(t, db, ctx, actor)
		// Read back the database timestamp at PostgreSQL precision.
		if err := db.QueryRowContext(ctx, `SELECT u.platform_admin,s.expires_at FROM auth_users u
 JOIN auth_sessions s ON s.user_id=u.id WHERE s.id=$1 AND u.id=$2`, p.SessionID, actor).Scan(&p.User.PlatformAdmin, &p.ExpiresAt); err != nil {
			t.Fatal(err)
		}
		return p
	}
	request := func(p auth.Principal) context.Context {
		return audit.WithRequest(ctx, audit.Request{UserID: actor, AuthnMethod: audit.AuthnSession, AuthSessionID: p.SessionID})
	}
	first, second := session(t), session(t)
	noGrant := func(t *testing.T) {
		t.Helper()
		var empty bool
		if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM node_upgrade_heads)
 AND NOT EXISTS(SELECT FROM node_service_upgrades) AND NOT EXISTS(SELECT FROM node_upgrade_outcomes)`).Scan(&empty); err != nil || !empty {
			t.Fatal("refusal retained genesis or grant state", err)
		}
		if issuer.refusals.Failures() != 0 {
			t.Fatal("unexpected refusal recording failure")
		}
	}

	t.Run("invalid_session", func(t *testing.T) {
		before := auditCount(t, ctx, db)
		revoked := session(t)
		if _, err := db.ExecContext(ctx, "UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1", revoked.SessionID); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			ctx context.Context
			p   auth.Principal
		}{
			{ctx, first},
			{request(second), first},
			{request(revoked), revoked},
		} {
			raw, err := issuer.issue(tc.ctx, tc.p, "invalid", req, e)
			if raw != nil || !errors.Is(err, ErrUnauthorized) {
				t.Fatal("unverified session reached issuance", err)
			}
		}
		noGrant(t)
		unchanged(t, ctx, db, before, "invalid session")
	})

	t.Run("missing_genesis", func(t *testing.T) {
		before := auditCount(t, ctx, db)
		missing := e
		missing.VerifyGenesis = nil
		if raw, err := issuer.issue(request(first), first, "missing", req, missing); raw != nil || !errors.Is(err, ErrConflict) {
			t.Fatal("missing genesis proof", err)
		}
		noGrant(t)
		unchanged(t, ctx, db, before, "missing genesis proof")
	})

	t.Run("policy_conflict", func(t *testing.T) {
		before := auditCount(t, ctx, db)
		// The original policy exists in the same pool but covers the old helper.
		mismatch := req
		if err := db.QueryRowContext(ctx, `SELECT id FROM node_artifact_policies
 WHERE pool='lab' AND manifest->>'helper'=$1 AND revoked_at IS NULL`, source.HelperSHA256).Scan(&mismatch.PolicyID); err != nil {
			t.Fatal(err)
		}
		// A failed witness must not consume the real refusal's suppression window.
		for _, drift := range []bool{false, true} {
			stale := e
			stale.VerifyGenesis = func(step context.Context) (upgradegrant.GenesisLease, error) {
				proof := fixtureGenesisProof(req, prior)
				if !drift {
					proof.ObservedAt = proof.ObservedAt.Add(-time.Minute)
				}
				return &fixtureGenesisLease{ctx: step, proof: proof, drift: drift}, nil
			}
			if raw, err := issuer.issue(request(first), first, "stale", mismatch, stale); raw != nil || !errors.Is(err, ErrConflict) {
				t.Fatal("accepted invalid installation evidence", err)
			}
			noGrant(t)
			unchanged(t, ctx, db, before, "invalid installation evidence")
		}
		for i, p := range []auth.Principal{first, second} {
			key := []string{"policy-first", "policy-second"}[i]
			if raw, err := issuer.issue(request(p), p, key, mismatch, e); raw != nil || !errors.Is(err, ErrConflict) {
				t.Fatal("mismatched target policy", err)
			}
			noGrant(t)
			unchanged(t, ctx, db, before+1, "suppression across administrator sessions")
		}
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events
 WHERE action='node.upgrade.authorize' AND outcome='refused' AND reason_code='conflict'
 AND actor_id=$1 AND platform_admin AND auth_session_id=$2 AND target_kind='node' AND target_id=$3
 AND operation_id='' AND details='{"suppressed":0}'::jsonb`, actor, first.SessionID, req.NodeID).Scan(&n); err != nil || n != 1 {
			t.Fatal("missing attributed policy refusal", n, err)
		}
	})

	t.Run("success_and_replay", func(t *testing.T) {
		// Isolate this assertion from the prior refusal suppression window.
		issuer := newSessionUpgradeIssuer(s, actor, time.Minute)
		before := auditCount(t, ctx, db)
		const key = "session-success"
		raw, err := issuer.issue(request(first), first, key, req, e)
		if err != nil || len(raw) == 0 {
			t.Fatal("reviewed issuance", err)
		}
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events
 WHERE action='node.upgrade.authorize' AND outcome='succeeded' AND actor_id=$1
 AND auth_session_id=$2 AND target_id=$3 AND details->>'authorization_sha256'=$4`,
			actor, first.SessionID, req.NodeID, upgradeHistoryHash(raw)).Scan(&n); err != nil || n != 1 {
			t.Fatal("missing committed grant audit", n, err)
		}
		// Supply an independent successor derived from the returned bytes.
		entry, err := json.Marshal(upgradeHistoryEntry{1, prior.HeadSHA256, actor, upgradeHistoryHash([]byte(key)), raw})
		if err != nil {
			t.Fatal(err)
		}
		next := prior
		next.Sequence, next.CanonicalBytes, next.HeadSHA256 = 1, len(entry), upgradeHistoryHash(entry)
		retry := e
		retry.Archive, retry.VerifyGenesis = "", nil
		refreshes := 0
		retry.Refresh = func(_ context.Context, old upgradeAppendHead) (upgradeAppendHead, error) {
			refreshes++
			if old != prior {
				t.Fatal("unexpected predecessor")
			}
			return next, nil
		}
		for _, head := range []upgradeAppendHead{prior, next} {
			retry.Head = head
			replayed, err := issuer.issue(request(second), second, key, req, retry)
			if err != nil || !bytes.Equal(raw, replayed) {
				t.Fatal("session retry did not return the original grant", err)
			}
		}
		if refreshes != 1 || issuer.refusals.Failures() != 0 {
			t.Fatal("unexpected refresh or audit failure", refreshes)
		}
		unchanged(t, ctx, db, before+1, "successful grant and retries")

		t.Run("session_ages_during_refresh", func(t *testing.T) {
			operator := session(t)
			stale := retry
			stale.Head = prior
			calls := 0
			stale.Refresh = func(step context.Context, old upgradeAppendHead) (upgradeAppendHead, error) {
				calls++
				if old != prior {
					t.Fatal("unexpected predecessor during session lapse")
				}
				// The first lookup has released its session lock. Cross the
				// authentication age limit without revoking or expiring the session.
				var expires time.Time
				err := db.QueryRowContext(step, `UPDATE auth_sessions SET created_at=clock_timestamp()-interval '2 minutes'
 WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp()
 RETURNING expires_at`, operator.SessionID, actor).Scan(&expires)
				if err != nil || !expires.Equal(operator.ExpiresAt) {
					t.Fatal("could not age the active session", err)
				}
				return next, nil
			}
			got, err := issuer.issue(request(operator), operator, key, req, stale)
			if calls != 1 || got != nil || !errors.Is(err, ErrUnauthorized) {
				t.Fatal("expected session refusal after one refresh", calls, err)
			}
			// A fresh session can still replay the exact grant without an archive.
			fresh := session(t)
			replay := stale
			replay.Head, replay.Refresh = next, nil
			got, err = issuer.issue(request(fresh), fresh, key, req, replay)
			if err != nil || !bytes.Equal(got, raw) || issuer.refusals.Failures() != 0 {
				t.Fatal("session lapse affected the original grant or refusal recorder", err)
			}
			unchanged(t, ctx, db, before+1, "session lapse and fresh replay")
		})
	})
}
