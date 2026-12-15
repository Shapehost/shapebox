//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Only the integration test can send the review to the node comparator.
// Independent scope and observations stay outside the signed bytes.
type MixedTestScope = teardownReviewScope
type MixedTestEvidence = teardownInventoryEvidence
type MixedTestAuthority = teardownAssignmentAuthority
type mixedConsumer = func(teardownproof.SignedReview, MixedTestScope, *MixedTestEvidence, teardownproof.AssignmentHead, teardownproof.Assignments, MixedTestAuthority)

func CheckMixedSnapshotExport(t *testing.T, consume mixedConsumer) {
	t.Helper()
	f, _, pool := assignmentReaderFixture(t)
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
	defer func() { machinesDatabase = prior }()
	checkMixedSnapshotOwners(t, "ordinary assignment", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command) {
		// The restricted reader reconstructs the assignments from real
		// audit rows. Only the pinned tip and witness custody are simulated.
		set, _ := fixtureAssignment(scope, ordinary)
		retained := teardownAssignmentAnchor{NodeID: scope.NodeID, GenerationSHA256: scope.GenerationSHA256, InstallPlanSHA256: scope.InstallPlanSHA256}
		tip := retained
		var first, last []byte
		if err := f.Owner.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_events WHERE seq=1").Scan(&retained.Seq, &first); err != nil {
			t.Fatal(err)
		}
		if err := f.Owner.QueryRowContext(ctx, "SELECT seq,row_hash FROM audit_chain_head").Scan(&tip.Seq, &last); err != nil {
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
					t.Error("unexpected mixed history challenge")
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
			t.Fatalf("mixed review failed after %d challenges, %d reads and %d signatures: %v", len(nonces), reads, signs, err)
		}
		independent, err := s.teardownEvidence(ctx, scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID)
		if err != nil {
			t.Fatal(err)
		}
		consume(result.inventory, scope, independent, result.head, set, authority)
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
