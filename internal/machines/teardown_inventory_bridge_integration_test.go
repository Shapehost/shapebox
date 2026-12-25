//go:build integration

package machines_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeteardown"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

func inventoryFixture(p machines.InventoryTestProjection) nodeteardown.InventoryFixture {
	scope, proof := p.Scope, p.Evidence
	return nodeteardown.InventoryFixture{
		Actor: scope.Actor, NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256, GenerationSHA256: scope.GenerationSHA256,
		ExportSHA256: p.ExportSHA256, Challenge: scope.Challenge, Snapshot: scope.Snapshot, Key: scope.Key,
		QualificationChallengeID: scope.QualificationChallengeID, QualificationReceiptSHA256: proof.QualificationReceiptSHA256,
		MachineIDHash: proof.Generation.MachineIDHash,
		Owners:        proof.Owners, Head: p.Head, Ordinary: p.Assignments.Owners[0],
		Witness: p.Authority.Witness, Fetch: p.Authority.Fetch,
		Revalidation: p.Revalidation, RevalidationKey: p.RevalidationKey, Revalidate: p.Revalidate,
	}
}

func checkInventoryChallenges(t *testing.T, f nodeteardown.InventoryFixture, compare func(nodeteardown.InventoryFixture)) {
	t.Helper()
	seen := map[[32]byte]bool{}
	fetch := f.Revalidate
	f.Revalidate = func(ctx context.Context, nonce [32]byte) (teardownproof.Revalidation, []byte, error) {
		if nonce == [32]byte{} || seen[nonce] {
			t.Fatal("repeated revalidation nonce")
		}
		seen[nonce] = true
		return fetch(ctx, nonce)
	}
	compare(f)
	if len(seen) != 3 {
		t.Fatalf("expected three fresh CP observations, got %d", len(seen))
	}
}

// The external test can import both packages without giving the issuer
// access to node internals. No files or transport encoding intervene.
func TestTeardownMixedInventoryNodeReview(t *testing.T) {
	consumed := false
	machines.CheckMixedSnapshotExport(t, func(signed teardownproof.SignedReview, p machines.InventoryTestProjection) {
		proof, set := p.Evidence, p.Assignments
		if consumed || proof == nil || proof.Paired == nil || len(proof.Owners) != 3 || len(set.Owners) != 1 {
			t.Fatal("expected one mixed export")
		}
		consumed = true
		f := inventoryFixture(p)
		f.Paired = *proof.Paired
		checkInventoryChallenges(t, f, func(f nodeteardown.InventoryFixture) { nodeteardown.CheckMixedInventoryFixture(t, signed, f, true) })
		checkAssignmentPlanBridge(t, signed, p, f, nodeteardown.CheckMixedInventoryFixture)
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

func TestTeardownOrdinaryInventoryNodeReview(t *testing.T) {
	consumed := false
	machines.CheckOrdinaryExport(t, func(signed teardownproof.SignedReview, p machines.InventoryTestProjection) {
		proof, set := p.Evidence, p.Assignments
		if consumed || proof == nil || proof.Paired != nil || len(proof.Owners) != 1 || len(set.Owners) != 1 || set.Owners[0].HeadOperationID == set.Owners[0].OwnerOperationID {
			t.Fatal("expected one ordinary export with a restarted machine")
		}
		consumed = true
		f := inventoryFixture(p)
		checkInventoryChallenges(t, f, func(f nodeteardown.InventoryFixture) { nodeteardown.CheckOrdinaryInventoryFixture(t, signed, f, true) })
		checkAssignmentPlanBridge(t, signed, p, f, nodeteardown.CheckOrdinaryInventoryFixture)
		for _, name := range []string{"changed scope", "changed command", "changed assignment", "changed qualification", "changed witness"} {
			t.Run(name, func(t *testing.T) {
				local := f
				calls := 0
				switch name {
				case "changed scope":
					local.Snapshot++
				case "changed command":
					local.Ordinary.CommandSHA256 = f.Head.AssignmentsSHA256
				case "changed assignment":
					local.Head.AssignmentsSHA256 = f.Ordinary.CommandSHA256
				case "changed qualification":
					local.QualificationReceiptSHA256 = f.Ordinary.CommandSHA256
				case "changed witness":
					_, replacement, err := ed25519.GenerateKey(nil)
					if err != nil {
						t.Fatal(err)
					}
					local.Fetch = func(ctx context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
						calls++
						tip, sig, err := f.Fetch(ctx, node, nonce)
						if calls == 3 && err == nil {
							raw, err := json.Marshal(tip)
							msg := append([]byte("shapebox/teardown-assignment-head/v1\x00"), nonce[:]...)
							return tip, ed25519.Sign(replacement, append(msg, raw...)), err
						}
						return tip, sig, err
					}
				}
				nodeteardown.CheckOrdinaryInventoryFixture(t, signed, local, false)
				if name == "changed witness" && calls != 3 {
					t.Fatalf("expected refusal on final witness challenge, got %d calls", calls)
				}
			})
		}
	})
	if !consumed {
		t.Fatal("no ordinary PostgreSQL export reached node review")
	}
}

// The planner and workspace digests are synthetic. The issuer, signed
// export, assignment history and replies come from the PostgreSQL fixture.
func checkAssignmentPlanBridge(t *testing.T, signed teardownproof.SignedReview, p machines.InventoryTestProjection, f nodeteardown.InventoryFixture, compare func(*testing.T, teardownproof.SignedReview, nodeteardown.InventoryFixture, bool)) {
	t.Helper()
	checkpoint, err := json.Marshal(p.Head)
	if err != nil {
		t.Fatal(err)
	}
	install := p.Scope.Installation
	plan := teardownproof.AssignmentPlan{
		Plan: sha256.Sum256([]byte("planner")), Request: sha256.Sum256([]byte("request")), Graph: sha256.Sum256([]byte("workspace")),
		Signature: sha256.Sum256(signed.Signature), Checkpoint: sha256.Sum256(checkpoint), ResponseKey: [32]byte(p.RevalidationKey),
		PlanFile: install.PlanFile, Intent: install.Intent, Complete: install.Complete, DataIdentity: install.DataIdentity,
	}
	pin, err := p.Revalidation.PlanCommitment(plan)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[32]byte]bool{}
	for _, tc := range []struct {
		name             string
		reads, witnesses int
		accept           bool
	}{
		{"bound", 12, 3, true}, {"last_custody_changed", 12, 2, false}, {"last_reply_plain", 8, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := f
			local.Revalidate = nil
			reads, calls, witnesses := 0, 0, 0
			local.Fetch = func(ctx context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
				witnesses++
				return f.Fetch(ctx, node, nonce)
			}
			custody := func(context.Context) ([32]byte, error) {
				reads++
				got := pin
				if tc.name == "last_custody_changed" && reads == 12 {
					got[0] ^= 1
				}
				return got, nil
			}
			local.Bound = &nodeteardown.AssignmentPlanFixture{Plan: plan, Commitment: pin, Fetch: func(ctx context.Context, nonce [32]byte, candidate teardownproof.AssignmentPlan) (teardownproof.Revalidation, []byte, error) {
				calls++
				if nonce == [32]byte{} || seen[nonce] || candidate != plan {
					t.Fatal("unexpected assignment challenge")
				}
				seen[nonce] = true
				if tc.name == "last_reply_plain" && calls == 3 {
					observation, sig, err := p.Revalidate(ctx, nonce)
					msg, encodeErr := p.Revalidation.Message(nonce)
					if err != nil || encodeErr != nil || observation != p.Revalidation || !ed25519.Verify(p.RevalidationKey, msg, sig) {
						t.Fatal("invalid plain control response", err, encodeErr)
					}
					return observation, sig, nil
				}
				observation, sig, err := p.RevalidatePlan(ctx, nonce, candidate, custody)
				if tc.name == "last_custody_changed" && calls == 3 {
					if err == nil || observation != (teardownproof.Revalidation{}) || sig != nil || ctx.Err() != nil {
						t.Fatal("custody change did not stop disclosure", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				return observation, sig, err
			}}
			compare(t, signed, local, tc.accept)
			if calls != 3 || witnesses != tc.witnesses || reads != tc.reads {
				t.Fatal("unexpected issuer, witness or custody count", calls, witnesses, reads)
			}
		})
	}
}
