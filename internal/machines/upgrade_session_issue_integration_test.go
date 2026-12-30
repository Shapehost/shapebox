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

// Observe cancellation at release, before the issuer's own deferred cancel
// can make a still-live observation look interrupted.
type auditWaitGenesisLease struct {
	*fixtureGenesisLease
	atClose error
}

func (l *auditWaitGenesisLease) Close() {
	l.atClose = l.Context().Err()
	l.fixtureGenesisLease.Close()
}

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
	noGrant := func(t *testing.T, issuer *sessionUpgradeIssuer) {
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
		noGrant(t, issuer)
		unchanged(t, ctx, db, before, "invalid session")
	})

	t.Run("missing_genesis", func(t *testing.T) {
		before := auditCount(t, ctx, db)
		missing := e
		missing.VerifyGenesis = nil
		if raw, err := issuer.issue(request(first), first, "missing", req, missing); raw != nil || !errors.Is(err, ErrConflict) {
			t.Fatal("missing genesis proof", err)
		}
		noGrant(t, issuer)
		unchanged(t, ctx, db, before, "missing genesis proof")
	})

	checkRefusal := func(t *testing.T, operator auth.Principal) {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events
 WHERE action='node.upgrade.authorize' AND outcome='refused' AND reason_code='conflict'
 AND actor_id=$1 AND platform_admin AND auth_session_id=$2 AND target_kind='node' AND target_id=$3
 AND operation_id='' AND details='{"suppressed":0}'::jsonb`, actor, operator.SessionID, req.NodeID).Scan(&n); err != nil || n != 1 {
			t.Fatal("missing attributed policy refusal", n, err)
		}
	}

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
			noGrant(t, issuer)
			unchanged(t, ctx, db, before, "invalid installation evidence")
		}
		for i, p := range []auth.Principal{first, second} {
			key := []string{"policy-first", "policy-second"}[i]
			if raw, err := issuer.issue(request(p), p, key, mismatch, e); raw != nil || !errors.Is(err, ErrConflict) {
				t.Fatal("mismatched target policy", err)
			}
			noGrant(t, issuer)
			unchanged(t, ctx, db, before+1, "suppression across administrator sessions")
		}
		checkRefusal(t, first)
	})

	for _, mode := range []string{NodeModeActive, NodeModeDraining} {
		t.Run("maintenance_"+mode, func(t *testing.T) {
			// Give each first refusal a fresh window and distinct sessions.
			issuer := newSessionUpgradeIssuer(s, actor, time.Minute)
			a, b := session(t), session(t)
			before := auditCount(t, ctx, db)
			update := func(query string, args ...any) {
				t.Helper()
				result, err := db.ExecContext(ctx, query, args...)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := result.RowsAffected(); err != nil || n != 1 {
					t.Fatal("expected one fixture row", n, err)
				}
			}
			const capacity = "UPDATE node_capacities SET maintenance=$2,drain_only=$3 WHERE node_id=$1"
			update(capacity, req.NodeID, mode != NodeModeActive, mode == NodeModeDraining)
			defer update(capacity, req.NodeID, true, false)

			// These conflicts must leave the window available to the first
			// authenticated, fully reviewed maintenance refusal.
			refuse := func(key string, evidence upgradeIssueEvidence, want error) {
				t.Helper()
				if raw, err := issuer.issue(request(a), a, key, req, evidence); raw != nil || !errors.Is(err, want) {
					t.Fatal(key, err)
				}
				noGrant(t, issuer)
				unchanged(t, ctx, db, before, key)
			}
			const privilege = "UPDATE auth_users SET platform_admin=$2 WHERE id=$1"
			func() {
				update(privilege, actor, false)
				defer update(privilege, actor, true)
				refuse("lost-admin", e, ErrUnauthorized)
			}()

			failed := e
			unavailable := errors.New("fixture witness unavailable")
			failed.VerifyGenesis = func(context.Context) (upgradegrant.GenesisLease, error) {
				return nil, unavailable
			}
			refuse("witness-unavailable", failed, unavailable)
			// Even an identical error value from a witness cannot stand
			// in for the locked maintenance decision.
			failed.VerifyGenesis = func(context.Context) (upgradegrant.GenesisLease, error) {
				return nil, errUpgradeMaintenancePolicy
			}
			refuse("witness-error", failed, errUpgradeMaintenancePolicy)
			failed.VerifyGenesis = func(step context.Context) (upgradegrant.GenesisLease, error) {
				return &fixtureGenesisLease{ctx: step, proof: fixtureGenesisProof(req, prior), drift: true}, nil
			}
			refuse("witness-drift", failed, ErrConflict)

			const observation = `UPDATE nodes SET reported_generation=$2,
 last_heartbeat_at=clock_timestamp()-CASE WHEN $3 THEN interval '2 minutes' ELSE interval '0' END,
 cert_not_after=clock_timestamp()+CASE WHEN $4 THEN interval '29 minutes' ELSE interval '1 hour' END WHERE id=$1`
			func() {
				defer update(observation, req.NodeID, req.GenerationSHA256, false, false)
				update(observation, req.NodeID, strings.Repeat("a", 64), false, false)
				refuse("generation-drift", e, ErrConflict)
				update(observation, req.NodeID, req.GenerationSHA256, true, false)
				refuse("stale-heartbeat", e, ErrConflict)
				update(observation, req.NodeID, req.GenerationSHA256, false, true)
				refuse("short-certificate", e, ErrConflict)
			}()

			for i, p := range []auth.Principal{a, b} {
				key := []string{"maintenance-first", "maintenance-second"}[i]
				if raw, err := issuer.issue(request(p), p, key, req, e); raw != nil || err != ErrConflict {
					t.Fatal("expected ordinary maintenance conflict", err)
				}
				noGrant(t, issuer)
				unchanged(t, ctx, db, before+1, "maintenance suppression across sessions")
				checkRefusal(t, a)
			}
		})
	}

	waitThroughAudit := func(t *testing.T, operator auth.Principal, shorten func(context.Context) (time.Time, error), issue func(context.Context) ([]byte, error)) {
		t.Helper()
		step, cancel := context.WithTimeout(request(operator), 10*time.Second)
		defer cancel()
		holder := upgradeMaintenanceTx(t, db, step)
		defer holder.Rollback()
		var blocker int
		if err := holder.QueryRowContext(step, "SELECT pg_backend_pid() FROM audit_chain_head FOR UPDATE").Scan(&blocker); err != nil {
			t.Fatal(err)
		}
		deadline, err := shorten(step)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		var issueErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			raw, issueErr = issue(step)
		}()
		defer func() {
			cancel()
			holder.Rollback()
			<-done
		}()

		// Observe the same issuer backend queued behind this fixture's head
		// lock on both sides of the database deadline. Use a third connection
		// so each observation gets a fresh pg_stat_activity snapshot.
		waiter := 0
		for {
			var pid int
			var live bool
			err := db.QueryRowContext(step, `SELECT COALESCE((SELECT pid FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'
 AND $1=ANY(pg_blocking_pids(pid))),0),clock_timestamp()<$2::timestamptz`, blocker, deadline).Scan(&pid, &live)
			if err != nil {
				t.Fatal(err)
			}
			if waiter == 0 {
				if !live {
					t.Fatal("issuer did not queue before the issuance window closed")
				}
				if pid != 0 {
					waiter = pid
					if _, err := holder.ExecContext(step, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM $1::timestamptz-clock_timestamp()))+0.01)`, deadline); err != nil {
						t.Fatal(err)
					}
					continue
				}
			} else if pid != waiter {
				t.Fatal("issuer left the audit wait before lock release")
			} else if !live {
				break
			}
			select {
			case <-done:
				t.Fatal("issuer finished before audit lock release", issueErr)
			case <-time.After(5 * time.Millisecond):
			}
		}
		if err := holder.Commit(); err != nil {
			t.Fatal(err)
		}
		<-done
		if raw != nil || !errors.Is(issueErr, ErrConflict) || step.Err() != nil {
			t.Fatal("expected expired commit window with no grant", issueErr, step.Err())
		}
	}

	t.Run("session_ages_during_audit_wait", func(t *testing.T) {
		before := auditCount(t, ctx, db)
		operator := session(t)
		waitThroughAudit(t, operator, func(step context.Context) (time.Time, error) {
			var deadline time.Time
			err := db.QueryRowContext(step, `UPDATE auth_sessions SET created_at=clock_timestamp()-interval '58 seconds'
 WHERE id=$1 AND user_id=$2 RETURNING created_at+interval '1 minute'`, operator.SessionID, actor).Scan(&deadline)
			return deadline, err
		}, func(step context.Context) ([]byte, error) {
			return issuer.issue(step, operator, "age-at-audit", req, e)
		})
		noGrant(t, issuer)
		unchanged(t, ctx, db, before, "session aged during audit wait")
	})

	t.Run("observation_lost_during_new_issue_audit_wait", func(t *testing.T) {
		operator := session(t)
		before := auditCount(t, ctx, db)
		step, cancel := context.WithTimeout(request(operator), 10*time.Second)
		defer cancel()
		holder := upgradeMaintenanceTx(t, db, step)
		var blocker int
		if err := holder.QueryRowContext(step, "SELECT pg_backend_pid() FROM audit_chain_head FOR UPDATE").Scan(&blocker); err != nil {
			t.Fatal(err)
		}
		observer, lose := context.WithTimeout(t.Context(), 20*time.Second)
		defer lose()
		const key = "lost-at-audit"
		proposal := UpgradeAuthorizationRequest{Key: key, Class: "ii", UpgradeAuthorizationInput: req}
		var lease *auditWaitGenesisLease
		leases := 0
		authorizer, err := s.NewUpgradeAuthorizer(actor, time.Minute, func(context.Context) (UpgradeAuthorizationReview, error) {
			return UpgradeAuthorizationReview{
				Actor: actor, KeySHA256: upgradeHistoryHash([]byte(key)), Proposal: req, Observer: observer, Head: prior,
				Source: e.Source, Pins: e.Pins, Manifest: e.Manifest, Signature: e.Signature, Archive: e.Archive,
				VerifyGenesis: func(live context.Context) (upgradegrant.GenesisLease, error) {
					leases++
					lease = &auditWaitGenesisLease{fixtureGenesisLease: &fixtureGenesisLease{ctx: live, proof: fixtureGenesisProof(req, prior)}}
					return lease, nil
				},
			}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		var issueErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			raw, issueErr = authorizer.Authorize(step, operator, proposal)
		}()
		defer func() {
			cancel()
			holder.Rollback()
			<-done
		}()

		// This fixture has a unique application name. Wait for the new
		// grant's transaction to reach the final audit write before losing
		// only the observation. Keep both the request and lock holder live.
		for {
			var waiting bool
			if err := db.QueryRowContext(step, `SELECT EXISTS(SELECT FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'
 AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%audit_chain_head%')`, blocker).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			select {
			case <-done:
				t.Fatal("new issuance failed before the audit wait", issueErr)
			case <-time.After(5 * time.Millisecond):
			}
		}
		lose()
		select {
		case <-done:
		case <-step.Done():
			t.Fatal("observation loss did not interrupt the audit wait")
		}
		if raw != nil || issueErr == nil || step.Err() != nil || leases != 1 || lease == nil ||
			lease.closed != 1 || lease.reads < 2 || !errors.Is(lease.atClose, context.Canceled) {
			t.Fatal("lost observation did not release exactly one canceled lease without a grant", issueErr)
		}
		if err := holder.Rollback(); err != nil {
			t.Fatal(err)
		}
		noGrant(t, authorizer.issuer)
		unchanged(t, ctx, db, before, "observation loss during issuance")
	})

	t.Run("success_and_replay", func(t *testing.T) {
		// Isolate this assertion from the prior refusal suppression window.
		before := auditCount(t, ctx, db)
		const key = "session-success"
		proposal := UpgradeAuthorizationRequest{Key: key, Class: "ii", UpgradeAuthorizationInput: req}
		observer, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		current := e
		reviews := 0
		authorizer, err := s.NewUpgradeAuthorizer(actor, time.Minute, func(context.Context) (UpgradeAuthorizationReview, error) {
			reviews++
			return UpgradeAuthorizationReview{
				Actor: actor, KeySHA256: upgradeHistoryHash([]byte(key)), Proposal: req, Observer: observer,
				Head: current.Head, VerifyGenesis: current.VerifyGenesis, Refresh: current.Refresh,
				Source: current.Source, Pins: current.Pins, Manifest: current.Manifest, Signature: current.Signature, Archive: current.Archive,
			}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		issuer := authorizer.issuer
		if got, err := authorizer.Authorize(request(second), first, proposal); got != nil || err != ErrUnauthorized || reviews != 0 {
			t.Fatal("mismatched audit context reached independent review", err)
		}
		changed := proposal
		changed.ValiditySeconds++
		wrongKey := proposal
		wrongKey.Key = "different-key"
		for _, bad := range []UpgradeAuthorizationRequest{changed, wrongKey} {
			if got, err := authorizer.Authorize(request(first), first, bad); got != nil || err != ErrConflict {
				t.Fatal("changed proposal or retry key reached issuer", err)
			}
		}
		noGrant(t, issuer)
		unchanged(t, ctx, db, before, "unreviewed requests")
		raw, err := authorizer.Authorize(request(first), first, proposal)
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
			current = retry
			replayed, err := authorizer.Authorize(request(second), second, proposal)
			if err != nil || !bytes.Equal(raw, replayed) {
				t.Fatal("session retry did not return the original grant", err)
			}
		}
		if reviews != 5 || refreshes != 1 || issuer.refusals.Failures() != 0 {
			t.Fatal("unexpected reviews, refreshes or audit failure", reviews, refreshes)
		}
		current.Head = prior
		current.Refresh = func(step context.Context, old upgradeAppendHead) (upgradeAppendHead, error) {
			cancel()
			select {
			case <-step.Done():
				return next, nil
			case <-time.After(time.Second):
				t.Fatal("review cancellation did not reach refresh")
				return upgradeAppendHead{}, ErrConflict
			}
		}
		if got, err := authorizer.Authorize(request(second), second, proposal); err == nil || got != nil || observer.Err() == nil {
			t.Fatal("lost observation released a grant", err)
		}
		if got, err := authorizer.Authorize(request(second), second, proposal); err != ErrConflict || got != nil {
			t.Fatal("reused expired review", err)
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

		// Exercise later grants so no genesis lease can explain a refusal.
		// Keep the other node deadline and the session live throughout.
		for _, bound := range []string{"heartbeat", "certificate"} {
			t.Run(bound+"_ages_during_audit_wait", func(t *testing.T) {
				operator := session(t)
				before := auditCount(t, ctx, db)
				current := e
				current.Head, current.VerifyGenesis = next, nil
				issue := func(step context.Context) ([]byte, error) {
					return issuer.issue(step, operator, bound+"-at-audit", req, current)
				}
				waitThroughAudit(t, operator, func(step context.Context) (time.Time, error) {
					var deadline time.Time
					err := db.QueryRowContext(step, `UPDATE nodes SET
 last_heartbeat_at=clock_timestamp()-CASE WHEN $2 THEN interval '118 seconds' ELSE interval '0 seconds' END,
 cert_not_after=clock_timestamp()+CASE WHEN $2 THEN interval '1 hour' ELSE interval '30 minutes 2 seconds' END
 WHERE id=$1 RETURNING LEAST(last_heartbeat_at+interval '2 minutes',cert_not_after-interval '30 minutes')`,
						req.NodeID, bound == "heartbeat").Scan(&deadline)
					return deadline, err
				}, issue)
				var intact bool
				if err := db.QueryRowContext(ctx, `SELECT sequence=$2 AND canonical_bytes=$3 AND head_sha256=decode($4,'hex')
 AND (SELECT count(*) FROM node_service_upgrades)=$2
 AND (SELECT count(*) FROM node_upgrade_outcomes)=$2
 FROM node_upgrade_heads WHERE node_id=$1`, req.NodeID, next.Sequence, next.CanonicalBytes, next.HeadSHA256).Scan(&intact); err != nil || !intact {
					t.Fatal("late issuer advanced retained history", err)
				}
				// An expired node observation cannot renew authority. The
				// original committed response is still available byte for byte.
				replay := current
				replay.Archive = ""
				if got, err := issuer.issue(request(operator), operator, key, req, replay); err != nil || !bytes.Equal(got, raw) {
					t.Fatal("node deadline prevented retained replay", err)
				}
				unchanged(t, ctx, db, before, "node deadline during audit wait")
				if _, err := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp(),
 cert_not_after=clock_timestamp()+interval '1 hour' WHERE id=$1`, req.NodeID); err != nil {
					t.Fatal(err)
				}
				issued, err := issue(request(operator))
				if err != nil || len(issued) == 0 || bytes.Equal(issued, raw) {
					t.Fatal("fresh node evidence did not permit retry", err)
				}
				unchanged(t, ctx, db, before+1, "fresh retry")
				entry, err := json.Marshal(upgradeHistoryEntry{next.Sequence + 1, next.HeadSHA256, actor, upgradeHistoryHash([]byte(bound + "-at-audit")), issued})
				if err != nil {
					t.Fatal(err)
				}
				next.Sequence++
				next.CanonicalBytes += len(entry)
				next.HeadSHA256 = upgradeHistoryHash(entry)
			})
		}
	})
}
