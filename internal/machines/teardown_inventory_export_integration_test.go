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
	Scope        teardownReviewScope
	ExportSHA256 string
	Evidence     *teardownInventoryEvidence
	Head         teardownproof.AssignmentHead
	Assignments  teardownproof.Assignments
	Authority    teardownAssignmentAuthority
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
	scope := teardownReviewScope{Schema: f.Schema, Actor: "admin", NodeID: first.NodeID, GenerationSHA256: first.NodeGeneration,
		QualificationChallengeID: teardownFixtureQualificationID, InstallPlanSHA256: strings.Repeat("a", 64), Challenge: strings.Repeat("b", 64), Snapshot: 1, Key: [32]byte(pub)}
	set, _ := fixtureAssignment(scope, first)
	set.Owners[0].HeadOperationID = head.OperationID
	set.Owners[0].CommandSHA256 = head.SHA256()
	inspect(s, ctx, scope, key, set)
}

func inspectAssignmentExport(t *testing.T, owner, pool *sql.DB, s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, set teardownproof.Assignments, consume inventoryConsumer) {
	t.Helper()
	// The restricted reader reconstructs the assignments from real
	// audit rows. Only the pinned tip and witness custody are simulated.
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
	public, witness, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	nonces := map[[32]byte]bool{}
	authority := teardownAssignmentAuthority{
		Retained: retained, Witness: public,
		Fetch: func(_ context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			if node != scope.NodeID || nonce == [32]byte{} || nonces[nonce] || pool.Stats().InUse != 0 {
				t.Error("unexpected assignment challenge")
				return teardownAssignmentAnchor{}, nil, ErrConflict
			}
			nonces[nonce] = true
			raw, err := json.Marshal(tip)
			msg := append([]byte(assignmentHeadDomain), nonce[:]...)
			return tip, ed25519.Sign(witness, append(msg, raw...)), err
		},
	}
	reads, signs := 0, 0
	var body, sig []byte
	result, err := s.reviewTeardownWithAssignments(ctx, NewStore(pool), authority, func(context.Context) (teardownReviewScope, error) { reads++; return scope, nil }, func(_ context.Context, b []byte) ([]byte, error) {
		signs++
		body = bytes.Clone(b)
		sig = ed25519.Sign(key, b)
		return sig, nil
	}, time.Now)
	if err != nil || result == nil || result.head.Anchor != tip || result.head.AssignmentsSHA256 != set.SHA256() ||
		len(nonces) != 4 || reads != 4 || signs != 1 || !bytes.Equal(body, result.inventory.Body) || !bytes.Equal(sig, result.inventory.Signature) {
		t.Fatalf("assignment review failed after %d challenges, %d reads and %d signatures: %v", len(nonces), reads, signs, err)
	}
	independent, err := s.teardownEvidence(ctx, scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID)
	if err != nil {
		t.Fatal(err)
	}
	// Retain the signer's input digest and build the checkpoint from
	// the frozen SQL tip and commands, independently of the result.
	consume(result.inventory, InventoryTestProjection{
		Scope: scope, ExportSHA256: fmt.Sprintf("%x", sha256.Sum256(body)), Evidence: independent,
		Head:        verifiedAssignmentHead{Anchor: tip, AssignmentsSHA256: set.SHA256()},
		Assignments: set, Authority: authority,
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
