//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Only the integration test can send the review to the node comparator.
// Independent scope and observations stay outside the signed bytes.
type InventoryTestProjection struct {
	witnessProcesses       func() int
	Scope                  teardownReviewScope
	ExportSHA256           string
	Evidence               *teardownInventoryEvidence
	Head                   teardownproof.AssignmentHead
	Assignments            teardownproof.Assignments
	Authority              teardownAssignmentAuthority
	Revalidation           teardownproof.Revalidation
	RevalidationKey        ed25519.PublicKey
	Revalidate             func(context.Context, [32]byte) (teardownproof.Revalidation, []byte, error)
	revalidatePlan         func(context.Context, [32]byte, teardownproof.AssignmentPlan, assignmentPlanCustody) (teardownproof.Revalidation, []byte, error)
	publishIssuer          func(context.Context, teardownproof.AssignmentPlan, assignmentIssuerPaths) ([32]byte, error)
	retainIssuer           func(teardownproof.AssignmentPlan) ([]byte, assignmentIssuerAnchor, error)
	revalidateReopenedPlan func(context.Context, [32]byte, teardownproof.AssignmentPlan, [32]byte, string, string, string, bool) (teardownproof.Revalidation, []byte, error)
}

func (p InventoryTestProjection) RevalidatePlan(ctx context.Context, nonce [32]byte, plan teardownproof.AssignmentPlan, custody func(context.Context) ([32]byte, error)) (teardownproof.Revalidation, []byte, error) {
	return p.revalidatePlan(ctx, nonce, plan, custody)
}

type inventoryConsumer = func(teardownproof.SignedReview, InventoryTestProjection)

func CheckMixedSnapshotExport(t *testing.T, consume inventoryConsumer) {
	t.Helper()
	checkAssignmentExport(t, true, consume)
}

func CheckOrdinaryExport(t *testing.T, consume inventoryConsumer) {
	t.Helper()
	checkAssignmentExport(t, false, consume)
}

func checkAssignmentExport(t *testing.T, mixed bool, consume inventoryConsumer) {
	t.Helper()
	f, _, pool := assignmentReaderFixture(t)
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
	defer func() { machinesDatabase = prior }()
	inspect := func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, set teardownproof.Assignments) {
		inspectAssignmentExport(t, f.Owner, pool, s, ctx, scope, key, set, consume)
	}
	if mixed {
		checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
			set, _ := fixtureAssignment(scope, ordinary)
			inspect(s, ctx, scope, key, set)
		})
		return
	}
	s, first, head, _ := restartedAssignmentFixture(t)
	ctx := t.Context()
	if _, err := f.Owner.ExecContext(ctx, "UPDATE node_capacities SET maintenance=true WHERE node_id=$1", first.NodeID); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := teardownReviewScope{Installation: fixtureInstallationPins(), Schema: f.Schema, Actor: "admin", NodeID: first.NodeID, GenerationSHA256: first.NodeGeneration,
		QualificationChallengeID: teardownFixtureQualificationID, InstallPlanSHA256: strings.Repeat("a", 64), Challenge: strings.Repeat("b", 64), Snapshot: 1, Key: [32]byte(pub)}
	set, _ := fixtureAssignment(scope, first)
	set.Owners[0].HeadOperationID = head.OperationID
	set.Owners[0].CommandSHA256 = head.SHA256()
	inspect(s, ctx, scope, key, set)
}

func testAssignmentHeads(t *testing.T, owner *sql.DB, ctx context.Context, scope teardownReviewScope) (teardownAssignmentAnchor, teardownAssignmentAnchor) {
	t.Helper()
	retained := teardownAssignmentAnchor{NodeID: scope.NodeID, GenerationSHA256: scope.GenerationSHA256, InstallPlanSHA256: scope.InstallPlanSHA256}
	tip := retained
	var first, last []byte
	if err := owner.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_events WHERE seq=1").Scan(&retained.Seq, &first); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_chain_head").Scan(&tip.Seq, &last); err != nil {
		t.Fatal(err)
	}
	retained.Hash, tip.Hash = [32]byte(first), [32]byte(last)
	return retained, tip
}

func testAssignmentAuthority(t *testing.T, owner, pool *sql.DB, ctx context.Context, scope teardownReviewScope) (teardownAssignmentAuthority, teardownAssignmentAnchor, map[[32]byte]bool) {
	t.Helper()
	retained, tip := testAssignmentHeads(t, owner, ctx, scope)
	public, witness, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	nonces := map[[32]byte]bool{}
	authority := teardownAssignmentAuthority{
		Retained: retained, Witness: public,
		Fetch: func(ctx context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			if node != scope.NodeID || nonce == [32]byte{} || nonces[nonce] || pool.Stats().InUse != 0 {
				t.Error("unexpected assignment challenge")
				return teardownAssignmentAnchor{}, nil, ErrConflict
			}
			nonces[nonce] = true
			// Simulate external publication with the observed SQL tip.
			fresh := tip
			var hash []byte
			if err := owner.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_chain_head").Scan(&fresh.Seq, &hash); err != nil {
				t.Fatal(err)
			}
			fresh.Hash = [32]byte(hash)
			raw, err := json.Marshal(fresh)
			msg := append([]byte(assignmentHeadDomain), nonce[:]...)
			return fresh, ed25519.Sign(witness, append(msg, raw...)), err
		},
	}
	t.Cleanup(func() { clear(witness) })
	return authority, tip, nonces
}

func inspectAssignmentExport(t *testing.T, owner, pool *sql.DB, s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, set teardownproof.Assignments, consume inventoryConsumer, revalidationKey ...ed25519.PrivateKey) {
	inspectExportWithWitness(t, owner, pool, s, ctx, scope, key, set, consume, processInventoryBridge, revalidationKey...)
}

func inspectExportWithWitness(t *testing.T, owner, pool *sql.DB, s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, set teardownproof.Assignments, consume inventoryConsumer, processWitness bool, revalidationKey ...ed25519.PrivateKey) {
	t.Helper()
	var body, sig []byte
	var authority teardownAssignmentAuthority
	var pins teardownExportPins
	var approve teardownExportApprover
	var freeze func()
	var nonces map[[32]byte]bool
	if processWitness {
		authority, pins, approve, freeze, nonces = restartExportWitness(t, owner, pool, ctx, scope, func(tip teardownAssignmentAnchor) teardownAssignmentReview {
			return teardownAssignmentReview{inventory: teardownSignedReview{Body: body, Signature: sig}, head: verifiedAssignmentHead{Anchor: tip, AssignmentsSHA256: set.SHA256()}}
		})
	} else {
		var tip teardownAssignmentAnchor
		authority, tip, nonces = testAssignmentAuthority(t, owner, pool, ctx, scope)
		pins, approve = testExportApprovals(t, owner, scope, tip)
	}
	tip := pins.Tip
	reads, signs := 0, 0
	result, err := s.reviewAndReleaseTeardownAssignments(ctx, NewStore(pool), authority, pins, func(context.Context) (teardownReviewScope, error) { reads++; return scope, nil }, func(_ context.Context, b []byte) ([]byte, error) {
		signs++
		body = bytes.Clone(b)
		sig = ed25519.Sign(key, b)
		if freeze != nil {
			freeze()
		}
		return sig, nil
	}, approve)
	if err != nil || result == nil || result.successor.Anchor.Seq != tip.Seq+1 || result.successor.AssignmentsSHA256 != set.SHA256() || len(nonces) != 7 || reads != 6 || signs != 1 || !bytes.Equal(body, result.inventory.Body) || !bytes.Equal(sig, result.inventory.Signature) {
		t.Fatalf("approved handoff failed after %d challenges, %d reads and %d signatures: %v", len(nonces), reads, signs, err)
	}
	var count int
	if err := owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export' AND seq=$1 AND row_hash=$2 AND prev_hash=$3", tip.Seq+1, result.successor.Anchor.Hash[:], tip.Hash[:]).Scan(&count); err != nil || count != 1 {
		t.Fatal("missing approved successor", count, err)
	}
	independent, err := s.teardownEvidence(ctx, scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID)
	if err != nil {
		t.Fatal(err)
	}
	authority.Retained = tip
	var private ed25519.PrivateKey
	switch len(revalidationKey) {
	case 0:
		_, private, err = ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
	case 1:
		private = bytes.Clone(revalidationKey[0])
	default:
		t.Fatal("expected at most one revalidation key")
	}
	pub := private.Public().(ed25519.PublicKey)
	source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
	sign := func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(private, b), nil }
	revalidate := func(ctx context.Context, nonce [32]byte) (teardownproof.Revalidation, []byte, error) {
		before := len(nonces)
		observation, signature, err := result.revalidation.answer(ctx, s, NewStore(pool), authority, source, [32]byte(pub), sign, nonce)
		if err == nil && len(nonces) != before+4 {
			t.Fatal("expected four fresh witness challenges for refresh", len(nonces)-before)
		}
		return observation, signature, err
	}
	revalidatePlan := func(ctx context.Context, nonce [32]byte, plan teardownproof.AssignmentPlan, custody assignmentPlanCustody) (teardownproof.Revalidation, []byte, error) {
		return result.revalidation.answerPlan(ctx, s, NewStore(pool), authority, source, [32]byte(pub), sign, nonce, plan, custody)
	}
	// Only the retention step may consult the in-memory export. Answer each
	// plan challenge from independently pinned files and fresh SQL reads.
	revalidateReopenedPlan := func(ctx context.Context, nonce [32]byte, plan teardownproof.AssignmentPlan, anchorPin [32]byte, anchorPath, issuerPath, planPath string, preApply bool) (teardownproof.Revalidation, []byte, error) {
		anchor, err := openAssignmentAnchor(ctx, anchorPath, anchorPin)
		if err != nil {
			return teardownproof.Revalidation{}, nil, err
		}
		defer anchor.close()
		if anchor.Pins != pins || anchor.Witness != [32]byte(authority.Witness) || anchor.ResponseKey != [32]byte(pub) {
			t.Fatal("unexpected assignment issuer pins")
		}
		before := len(nonces)
		observation, signature, err := anchor.answerReopened(ctx, s, NewStore(pool), authority, source, sign, nonce, plan, issuerPath, planPath, preApply)
		if err == nil && len(nonces) != before+8 {
			t.Fatal("expected eight fresh witness challenges for held plan", len(nonces)-before)
		}
		return observation, signature, err
	}
	var processes func() int
	if processWitness {
		// restartExportWitness rejects duplicate nonces and waits for each
		// child to exit and its retained pin to be rechecked before returning.
		processes = func() int { return len(nonces) }
	}
	consume(result.inventory, InventoryTestProjection{
		witnessProcesses: processes,
		Scope:            scope, ExportSHA256: fmt.Sprintf("%x", sha256.Sum256(body)), Evidence: independent,
		Head: result.successor, Assignments: set, Authority: authority,
		Revalidation: result.revalidation.expected, RevalidationKey: pub, Revalidate: revalidate, revalidatePlan: revalidatePlan,
		publishIssuer: result.revalidation.publishAssignmentIssuer,
		retainIssuer:  result.revalidation.retainAssignmentIssuer, revalidateReopenedPlan: revalidateReopenedPlan,
	})
}

// Use the independently retained admission command and a synthetic tip here.
// TestTeardownAssignmentRead exercises the restricted reader and witness.
func checkMixedAssignmentExport(t *testing.T, s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
	t.Helper()
	_, head := fixtureAssignment(scope, ordinary)
	for _, name := range []string{"no head", "wrong assignment", "changed at refresh", "valid"} {
		t.Run(name, func(t *testing.T) {
			var body, sig []byte
			h := head
			if name == "wrong assignment" {
				h.AssignmentsSHA256 = ordinary.SHA256()
			}
			source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
			sign := func(_ context.Context, b []byte) ([]byte, error) {
				body = bytes.Clone(b)
				sig = ed25519.Sign(key, b)
				if name == "changed at refresh" {
					h.Anchor.Seq++
				}
				return sig, nil
			}
			if name == "no head" {
				result, err := s.reviewTeardownJournal(ctx, source, sign, time.Now)
				if result != nil || !errors.Is(err, ErrConflict) || body != nil {
					t.Fatal("ordinary disk bypassed assignment check", err)
				}
				return
			}
			result, err := s.reviewTeardownInventory(ctx, source, sign, time.Now, &h)
			if name != "valid" {
				if result != nil || !errors.Is(err, ErrConflict) || (body != nil) != (name == "changed at refresh") {
					t.Fatal("disclosed inconsistent review", err)
				}
				return
			}
			var c teardownproof.Claims
			if err != nil || result == nil || !bytes.Equal(body, result.Body) || !bytes.Equal(sig, result.Signature) || !ed25519.Verify(scope.Key[:], result.Body, result.Signature) || json.Unmarshal(result.Body, &c) != nil || c.Paired == nil || len(c.Machines) != 3 || len(c.Paired.Restores) != 1 || len(c.Paired.Snapshots) != 1 {
				t.Fatal("lost signed mixed history", err)
			}
		})
	}
}

func fixtureAssignment(scope teardownReviewScope, ordinary Command) (teardownproof.Assignments, verifiedAssignmentHead) {
	set := teardownproof.Assignments{Kind: teardownproof.AssignmentsKind, NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256, GenerationSHA256: scope.GenerationSHA256,
		Owners: []teardownproof.Assignment{{OwnerOperationID: ordinary.OperationID, ProjectID: execProject, MachineID: ordinary.MachineID, HeadOperationID: ordinary.OperationID, CommandSHA256: ordinary.SHA256()}}}
	head := verifiedAssignmentHead{Anchor: teardownAssignmentAnchor{NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256, GenerationSHA256: scope.GenerationSHA256, Seq: 1, Hash: [32]byte{1}}, AssignmentsSHA256: set.SHA256()}
	return set, head
}
