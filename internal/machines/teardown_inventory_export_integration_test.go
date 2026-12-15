//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
type mixedConsumer = func(teardownproof.SignedReview, MixedTestScope, *MixedTestEvidence, teardownproof.AssignmentHead, teardownproof.Assignments)

func CheckMixedSnapshotExport(t *testing.T, consume mixedConsumer) {
	t.Helper()
	checkMixedSnapshotOwners(t, "ordinary assignment", consume)
}

// Use the independently retained admission command and a synthetic tip here.
// TestTeardownAssignmentRead exercises the restricted reader and witness.
func checkMixedAssignmentExport(t *testing.T, s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, ordinary Command, consume mixedConsumer) {
	t.Helper()
	set, head := fixtureAssignment(scope, ordinary)
	var signed *teardownSignedReview
	for _, name := range []string{"no head", "wrong assignment", "changed at refresh", "valid"} {
		check := func(t *testing.T) {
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
			signed = result
		}
		// The cross-package consumer needs the positive control even when
		// -run selects a single node-side substitution.
		if consume != nil {
			if name == "valid" {
				check(t)
			}
			continue
		}
		t.Run(name, check)
	}

	if consume != nil {
		independent, err := s.teardownEvidence(ctx, scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID)
		if err != nil || signed == nil {
			t.Fatal("missing independent comparison", err)
		}
		consume(*signed, scope, independent, head, set)
	}
}

func fixtureAssignment(scope teardownReviewScope, ordinary Command) (teardownproof.Assignments, verifiedAssignmentHead) {
	set := teardownproof.Assignments{Kind: teardownproof.AssignmentsKind, NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256, GenerationSHA256: scope.GenerationSHA256,
		Owners: []teardownproof.Assignment{{OwnerOperationID: ordinary.OperationID, ProjectID: execProject, MachineID: ordinary.MachineID, HeadOperationID: ordinary.OperationID, CommandSHA256: ordinary.SHA256()}}}
	head := verifiedAssignmentHead{Anchor: teardownAssignmentAnchor{NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256, GenerationSHA256: scope.GenerationSHA256, Seq: 1, Hash: [32]byte{1}}, AssignmentsSHA256: set.SHA256()}
	return set, head
}
