//go:build integration

package machines_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeteardown"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The external test can import both packages without giving the issuer
// access to node internals. No files or transport encoding intervene.
func TestTeardownMixedInventoryNodeReview(t *testing.T) {
	consumed := false
	machines.CheckMixedSnapshotExport(t, func(signed teardownproof.SignedReview, scope machines.MixedTestScope, proof *machines.MixedTestEvidence, head teardownproof.AssignmentHead, set teardownproof.Assignments, authority machines.MixedTestAuthority) {
		if consumed || proof == nil || proof.Paired == nil || len(proof.Owners) != 3 || len(set.Owners) != 1 {
			t.Fatal("expected one mixed export")
		}
		consumed = true
		f := nodeteardown.MixedInventoryFixture{
			Actor: scope.Actor, NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256, GenerationSHA256: scope.GenerationSHA256,
			ExportSHA256: nodeteardown.FileSHA256(signed.Body), Challenge: scope.Challenge, Snapshot: scope.Snapshot, Key: scope.Key,
			QualificationChallengeID: scope.QualificationChallengeID, QualificationReceiptSHA256: proof.QualificationReceiptSHA256,
			MachineIDHash: proof.Generation.MachineIDHash,
			Owners:        proof.Owners, Paired: *proof.Paired, Head: head, Ordinary: set.Owners[0],
			Witness: authority.Witness, Fetch: authority.Fetch,
		}
		nodeteardown.CheckMixedInventoryFixture(t, signed, f, true)
		for _, name := range []string{"changed signature", "changed body", "changed assignment", "changed command", "changed terminal", "changed fork head", "changed capture", "changed qualification", "changed scope", "changed tip", "zero witness", "zero inventory"} {
			t.Run(name, func(t *testing.T) {
				candidate, local := signed, f
				switch name {
				case "changed signature":
					candidate.Signature = bytes.Clone(signed.Signature)
					candidate.Signature[0] ^= 1
				case "changed body":
					candidate.Body = append(bytes.Clone(signed.Body), ' ')
				case "changed assignment":
					local.Head.AssignmentsSHA256 = local.Ordinary.CommandSHA256
				case "changed command":
					local.Ordinary.CommandSHA256 = local.Head.AssignmentsSHA256
				case "changed terminal":
					local.Owners = slices.Clone(f.Owners)
					local.Owners[0].DeleteSHA256 = local.Owners[1].DeleteSHA256
				case "changed fork head":
					local.Owners = slices.Clone(f.Owners)
					for i, e := range local.Owners {
						if e.Owner.OwnerOperationID == f.Paired.Restores[0].OperationID {
							local.Owners[i].HeadOperationID = e.Owner.OwnerOperationID
						}
					}
				case "changed capture":
					local.Paired.Snapshots = slices.Clone(f.Paired.Snapshots)
					local.Paired.Snapshots[0].CaptureSHA256 = local.Ordinary.CommandSHA256
				case "changed qualification":
					local.QualificationReceiptSHA256 = local.Ordinary.CommandSHA256
				case "changed tip":
					local.Head.Anchor.Seq++
				case "zero witness":
					local.Witness = make([]byte, len(f.Witness))
				case "zero inventory":
					clear(local.Key[:])
				case "changed scope":
					local.Snapshot++
				}
				nodeteardown.CheckMixedInventoryFixture(t, candidate, local, false)
			})
		}
	})
	if !consumed {
		t.Fatal("no PostgreSQL export reached node review")
	}
}
