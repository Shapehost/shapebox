//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestTeardownExportTwoAdministrators(t *testing.T) {
	checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
		exec := func(t *testing.T, q string) {
			t.Helper()
			if _, err := s.db.ExecContext(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		exec(t, "INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('second','second@example.test','unused',true)")
		_, head := fixtureAssignment(scope, ordinary)
		var hash []byte
		if err := s.db.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_chain_head").Scan(&head.Anchor.Seq, &hash); err != nil {
			t.Fatal(err)
		}
		head.Anchor.Hash = [32]byte(hash)
		candidate, err := s.reviewTeardownInventory(ctx, func(context.Context) (teardownReviewScope, error) { return scope, nil }, func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }, time.Now, &head)
		if err != nil {
			t.Fatal(err)
		}
		review := teardownAssignmentReview{*candidate, head}
		pins := teardownExportPins{Scope: scope, SecondAdmin: "second", Tip: head.Anchor}
		var signers [2]ed25519.PrivateKey
		for i := range signers {
			pub, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			pins.Keys[i], signers[i] = [32]byte(pub), priv
		}
		sign := func(p teardownExportPins, r teardownAssignmentReview) [2][]byte {
			t.Helper()
			body, err := p.statement(r)
			if err != nil {
				t.Fatal(err)
			}
			return [2][]byte{ed25519.Sign(signers[0], body), ed25519.Sign(signers[1], body)}
		}
		// Check signer independence before any signature mismatch can mask it.
		for name, mutate := range map[string]func(*teardownExportPins){
			"duplicate identity":  func(p *teardownExportPins) { p.SecondAdmin = p.Scope.Actor },
			"shared approval key": func(p *teardownExportPins) { p.Keys[1] = p.Keys[0] },
			"issuer as requester": func(p *teardownExportPins) { p.Keys[0] = scope.Key },
			"issuer as approver":  func(p *teardownExportPins) { p.Keys[1] = scope.Key },
		} {
			t.Run(name, func(t *testing.T) {
				p := pins
				mutate(&p)
				if body, err := p.statement(review); body != nil || !errors.Is(err, ErrUnauthorized) {
					t.Fatal("issued approval statement for dependent signers", err)
				}
			})
		}
		signed := sign(pins, review)
		t.Run("separate installation approvals", func(t *testing.T) {
			// Keep the signed export, plan, administrator keys and assignment
			// history identical. Only the independent installation inputs differ.
			reinstalled := pins
			reinstalled.Scope.Installation.DataIdentity = sha256.Sum256([]byte("replacement DATA"))
			reinstalled.Scope.Installation.Intent = sha256.Sum256([]byte("replacement intent"))
			reinstalled.Scope.Installation.Complete = sha256.Sum256([]byte("replacement completion"))
			reinstalled.Scope.Installation.Enrollment = sha256.Sum256([]byte("replacement enrollment"))
			approvals := [2][2][]byte{signed, sign(reinstalled, review)}
			var first *approvedTeardownExport
			for i, installation := range []teardownExportPins{pins, reinstalled} {
				got, err := installation.verify(review, approvals[i])
				if err != nil || got == nil {
					t.Fatalf("installation %d refused its own approval pair: %v", i, err)
				}
				if first != nil && (first.inventory != got.inventory || first.approval == got.approval) {
					t.Fatal("expected distinct approvals for identical inventory bytes")
				}
				first = got
				other := approvals[1-i]
				for _, pair := range [][2][]byte{other, {other[0], approvals[i][1]}, {approvals[i][0], other[1]}} {
					if out, err := installation.verify(review, pair); out != nil || !errors.Is(err, ErrUnauthorized) {
						t.Fatalf("installation %d accepted transferred approvals: %v", i, err)
					}
				}
			}
		})
		t.Run("enrollment-only rollback", func(t *testing.T) {
			// The ten local pins cannot distinguish these two reviews. Only
			// the two-admin statement binds the independent enrollment digest.
			renewed := pins
			renewed.Scope.Installation.Enrollment = sha256.Sum256([]byte("new enrollment"))
			approvals := [2][2][]byte{signed, sign(renewed, review)}
			// Use a common synthetic successor to isolate the approval binding.
			// This comparison neither publishes nor witnesses an audit event.
			successor := head
			successor.Anchor.Seq++
			successor.Anchor.Hash = sha256.Sum256([]byte("fixture successor"))
			raw, err := json.Marshal(successor)
			if err != nil {
				t.Fatal(err)
			}
			public, private, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(private)
			install := scope.Installation
			plan := teardownproof.AssignmentPlan{
				Plan: sha256.Sum256([]byte("plan")), Signature: sha256.Sum256(candidate.Signature),
				PlanFile: install.PlanFile, Intent: install.Intent, Complete: install.Complete, DataIdentity: install.DataIdentity,
				Request: sha256.Sum256([]byte("request")), Graph: sha256.Sum256([]byte("graph")),
				ResponseKey: [32]byte(public), Checkpoint: sha256.Sum256(raw),
			}
			var observations [2]teardownproof.Revalidation
			var commitments [2][32]byte
			var records, messages [2][]byte
			// Hold the nonce fixed so freshness cannot mask a transferred signature.
			nonce := sha256.Sum256([]byte("same challenge"))
			for i, owner := range []teardownExportPins{pins, renewed} {
				approved, err := owner.verify(review, approvals[i])
				if err != nil || approved == nil {
					t.Fatal("own approvals refused", i, err)
				}
				obs := approved.observation(successor)
				observations[i] = obs
				commitments[i], err = obs.PlanCommitment(plan)
				if err != nil {
					t.Fatal(err)
				}
				records[i], err = obs.EncodeAssignmentRecord(plan)
				if err != nil {
					t.Fatal(err)
				}
				messages[i], err = obs.PlanMessage(plan, nonce)
				if err != nil {
					t.Fatal(err)
				}
			}
			comparison := observations[0]
			comparison.ApprovalSHA256 = observations[1].ApprovalSHA256
			if comparison != observations[1] || observations[0] == observations[1] || commitments[0] == commitments[1] {
				t.Fatal("expected only the approval digest to distinguish the two commitments")
			}
			for i, record := range records {
				// Supply the authentic digest even for a rolled-back file.
				pin := sha256.Sum256(record)
				if got, err := observations[i].DecodeAssignmentRecord(record, pin); err != nil || got != plan {
					t.Fatal("own record refused", i, err)
				}
				if got, err := observations[1-i].DecodeAssignmentRecord(record, pin); err == nil || got != (teardownproof.AssignmentPlan{}) {
					t.Fatal("accepted another enrollment's record", i)
				}
				sig := ed25519.Sign(private, messages[i])
				if !ed25519.Verify(public, messages[i], sig) || ed25519.Verify(public, messages[1-i], sig) {
					t.Fatal("response did not distinguish enrollments", i)
				}
			}
		})
		for name, field := range map[string]func(*teardownInstallationPins) *[32]byte{
			"plan file":  func(p *teardownInstallationPins) *[32]byte { return &p.PlanFile },
			"intent":     func(p *teardownInstallationPins) *[32]byte { return &p.Intent },
			"completion": func(p *teardownInstallationPins) *[32]byte { return &p.Complete },
			"DATA":       func(p *teardownInstallationPins) *[32]byte { return &p.DataIdentity },
			"enrollment": func(p *teardownInstallationPins) *[32]byte { return &p.Enrollment },
		} {
			t.Run(name, func(t *testing.T) {
				changed := pins
				value := field(&changed.Scope.Installation)
				value[0] ^= 0xff
				if _, err := changed.statement(review); err != nil {
					t.Fatal(err)
				}
				fresh := sign(changed, review)
				for i := range fresh {
					pair := fresh
					pair[i] = signed[i]
					if out, err := changed.verify(review, pair); out != nil || !errors.Is(err, ErrUnauthorized) {
						t.Fatal("reused approval", i, err)
					}
				}
				*value = [32]byte{}
				if b, err := changed.statement(review); b != nil || !errors.Is(err, ErrUnauthorized) {
					t.Fatal("missing installation evidence", err)
				}
			})
		}
		// Both administrators can agree on bytes that still combine histories.
		// Reject before treating the signed statement as a scoped approval.
		for _, name := range []string{
			"prior plan", "unassigned plan", "other node", "unassigned node", "other generation", "no owners",
			"not deleted", "reservation held", "duplicate row", "duplicate machine", "reused owner", "reused head",
			"missing project", "missing machine", "missing owner", "missing head", "missing stop digest", "missing delete digest",
		} {
			t.Run(name, func(t *testing.T) {
				var c teardownproof.Claims
				if err := json.Unmarshal(review.inventory.Body, &c); err != nil || len(c.Machines) < 2 {
					t.Fatal("expected multiple owners", err)
				}
				last := &c.Machines[len(c.Machines)-1]
				switch name {
				case "prior plan":
					last.InstallPlanSHA256 = strings.Repeat("9", 64)
				case "unassigned plan":
					last.InstallPlanSHA256 = ""
				case "other node":
					last.NodeID = "other"
				case "unassigned node":
					last.NodeID = ""
				case "other generation":
					last.Evidence.GenerationSHA256 = strings.Repeat("8", 64)
				case "no owners":
					c.Machines = nil
				case "not deleted":
					last.Deleted = false
				case "reservation held":
					last.ReservationReleased = false
				case "duplicate row":
					*last = c.Machines[0]
				case "duplicate machine":
					last.Evidence.Owner.MachineID = c.Machines[0].Evidence.Owner.MachineID
				case "reused owner", "reused head":
					// Give the first row a distinct resumed head so only
					// a cross-role operation collision can explain refusal.
					first := &c.Machines[0].Evidence
					first.HeadOperationID = strings.Repeat("f", 32)
					if name == "reused owner" {
						last.Evidence.Owner.OwnerOperationID = first.HeadOperationID
					} else {
						last.Evidence.HeadOperationID = first.Owner.OwnerOperationID
					}
				case "missing project":
					last.Evidence.Owner.ProjectID = ""
				case "missing machine":
					last.Evidence.Owner.MachineID = ""
				case "missing owner":
					last.Evidence.Owner.OwnerOperationID = ""
				case "missing head":
					last.Evidence.HeadOperationID = ""
				case "missing stop digest":
					last.Evidence.StopSHA256 = ""
				case "missing delete digest":
					last.Evidence.DeleteSHA256 = ""
				}
				changed := review
				body, err := json.Marshal(c)
				if err != nil || bytes.Equal(body, review.inventory.Body) {
					t.Fatal("unchanged fixture", err)
				}
				changed.inventory = teardownSignedReview{Body: body, Signature: ed25519.Sign(key, body)}
				signatures := sign(pins, changed)
				if got, err := pins.verify(changed, signatures); got != nil || !errors.Is(err, ErrConflict) {
					t.Fatal("accepted out-of-scope owner", err)
				}
				if out, err := s.releaseTeardownExport(ctx, pins, changed, signatures); out != nil || !errors.Is(err, ErrConflict) {
					t.Fatal("released out-of-scope owner", err)
				}
			})
		}
		for name, mutate := range map[string]func(*teardownExportPins, *teardownAssignmentReview, *[2][]byte){
			"one admin":        func(_ *teardownExportPins, _ *teardownAssignmentReview, a *[2][]byte) { a[1] = nil },
			"same admin":       func(p *teardownExportPins, _ *teardownAssignmentReview, _ *[2][]byte) { p.SecondAdmin = p.Scope.Actor },
			"same key":         func(p *teardownExportPins, _ *teardownAssignmentReview, _ *[2][]byte) { p.Keys[1] = p.Keys[0] },
			"inventory signer": func(p *teardownExportPins, _ *teardownAssignmentReview, _ *[2][]byte) { p.Keys[1] = scope.Key },
			"same signature":   func(_ *teardownExportPins, _ *teardownAssignmentReview, a *[2][]byte) { a[1] = a[0] },
			"other node":       func(p *teardownExportPins, _ *teardownAssignmentReview, _ *[2][]byte) { p.Scope.NodeID = "other" },
			"other installation": func(p *teardownExportPins, _ *teardownAssignmentReview, _ *[2][]byte) {
				p.Scope.InstallPlanSHA256 = strings.Repeat("d", 64)
			},
			"revision": func(p *teardownExportPins, _ *teardownAssignmentReview, _ *[2][]byte) { p.Scope.Snapshot++ },
			"challenge": func(p *teardownExportPins, _ *teardownAssignmentReview, _ *[2][]byte) {
				p.Scope.Challenge = strings.Repeat("c", 64)
			},
			"other schema": func(p *teardownExportPins, _ *teardownAssignmentReview, _ *[2][]byte) { p.Scope.Schema += "other" },
			"other assignments": func(_ *teardownExportPins, r *teardownAssignmentReview, _ *[2][]byte) {
				r.head.AssignmentsSHA256 = strings.Repeat("d", 64)
			},
			"other body": func(_ *teardownExportPins, r *teardownAssignmentReview, _ *[2][]byte) {
				r.inventory.Body = append(bytes.Clone(r.inventory.Body), ' ')
			},
			"other admin": func(p *teardownExportPins, _ *teardownAssignmentReview, _ *[2][]byte) { p.SecondAdmin = "operator" },
		} {
			t.Run(name, func(t *testing.T) {
				p, r, a := pins, review, signed
				mutate(&p, &r, &a)
				if out, err := s.releaseTeardownExport(ctx, p, r, a); out != nil || err == nil {
					t.Fatal("released changed request")
				}
			})
		}
		for _, id := range []string{"admin", "second"} {
			for _, change := range []string{"disabled_at=now()", "platform_admin=false"} {
				exec(t, "UPDATE auth_users SET "+change+" WHERE id='"+id+"'")
				if out, err := s.releaseTeardownExport(ctx, pins, review, signed); out != nil || !errors.Is(err, ErrUnauthorized) {
					t.Fatal("inactive administrator", id, change, err)
				}
				exec(t, "UPDATE auth_users SET disabled_at=NULL,platform_admin=true WHERE id='"+id+"'")
			}
		}
		missing := review
		missing.head = verifiedAssignmentHead{}
		if out, err := s.releaseTeardownExport(ctx, pins, missing, sign(pins, missing)); out != nil || !errors.Is(err, ErrConflict) {
			t.Fatal("mixed history lost assignment coverage", err)
		}
		other := pins
		other.Scope.InstallPlanSHA256 = strings.Repeat("9", 64)
		other.Tip.InstallPlanSHA256 = other.Scope.InstallPlanSHA256
		_, missing.head = fixtureAssignment(other.Scope, ordinary)
		missing.head.Anchor = other.Tip
		if out, err := s.releaseTeardownExport(ctx, other, missing, sign(other, missing)); out != nil || !errors.Is(err, ErrConflict) {
			t.Fatal("approved an inventory for a different installation", err)
		}
		// Even two valid signatures cannot move a different audit head.
		p, r := pins, review
		p.Tip.Hash[0] ^= 1
		r.head.Anchor = p.Tip
		if out, err := s.releaseTeardownExport(ctx, p, r, sign(p, r)); out != nil || !errors.Is(err, audit.ErrHeadChanged) {
			t.Fatal("wrong audit tip", err)
		}
		// Constrain the pool to the session carrying the override. Checking
		// cluster defaults on another connection cannot establish durability.
		t.Run("asynchronous audit session", func(t *testing.T) {
			limit := s.db.Stats().MaxOpenConnections
			s.db.SetMaxOpenConns(1)
			defer s.db.SetMaxOpenConns(limit)
			exec(t, "SET synchronous_commit = off")
			defer exec(t, "RESET synchronous_commit")
			if out, err := s.releaseTeardownExport(ctx, pins, review, signed); out != nil || !errors.Is(err, ErrConflict) {
				t.Fatal("released inventory without durable audit", err)
			}
			var events int
			if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&events); err != nil || events != 0 {
				t.Fatal("recorded an asynchronous export", events, err)
			}
		})
		// The signatures authorize a specific requester. Even the other
		// active approver cannot substitute their session for that actor.
		session := strings.Repeat("a", 32)
		for _, req := range []audit.Request{
			{UserID: pins.SecondAdmin, AuthnMethod: audit.AuthnSession, AuthSessionID: session},
			{UserID: scope.Actor, AuthnMethod: audit.AuthnSession},
			{UserID: scope.Actor, AuthnMethod: audit.AuthnNodeMTLS},
			{UserID: scope.Actor, AuthnMethod: audit.AuthnSession, AuthSessionID: "bad"},
			{},
		} {
			if out, err := s.releaseTeardownExport(audit.WithRequest(ctx, req), pins, review, signed); out != nil || !errors.Is(err, ErrUnauthorized) {
				t.Fatal("export did not refuse conflicting authenticated requester", err)
			}
		}
		ctx = audit.WithRequest(ctx, audit.Request{UserID: scope.Actor, AuthnMethod: audit.AuthnSession, AuthSessionID: session})
		// Two simultaneous claimants must produce just one disclosure.
		type result struct {
			out *teardownSignedReview
			err error
		}
		results := make(chan result, 2)
		for range 2 {
			go func() { out, err := s.releaseTeardownExport(ctx, pins, review, signed); results <- result{out, err} }()
		}
		wins := 0
		for range 2 {
			got := <-results
			if got.err == nil && got.out != nil && bytes.Equal(got.out.Body, candidate.Body) && bytes.Equal(got.out.Signature, candidate.Signature) {
				wins++
				continue
			}
			if got.out != nil || !errors.Is(got.err, audit.ErrHeadChanged) {
				t.Fatal("unexpected claim result", got.err)
			}
		}
		if wins != 1 {
			t.Fatal("wrong release count", wins)
		}
		if out, err := s.releaseTeardownExport(ctx, pins, review, signed); out != nil || !errors.Is(err, audit.ErrHeadChanged) {
			t.Fatal("replayed release", err)
		}
		var count int
		digest := sha256.Sum256(candidate.Body)
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action='node.inventory.export' AND platform_admin AND actor_id=$1 AND target_id=$2 AND operation_id=$3 AND project_id='' AND details->>'second_admin_id'=$4 AND details->>'install_plan_sha256'=$5 AND details->>'inventory_sha256'=$6 AND authn_method='session' AND auth_session_id=$7`, scope.Actor, scope.NodeID, scope.Challenge, pins.SecondAdmin, scope.InstallPlanSHA256, hex.EncodeToString(digest[:]), session).Scan(&count); err != nil || count != 1 {
			t.Fatal("export event", count, err)
		}
	})
}
