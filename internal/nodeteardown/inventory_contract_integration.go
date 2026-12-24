//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// InventoryFixture supplies a separately read PostgreSQL projection,
// retained command and simulated checkpoint. None of these inputs
// is derived from the signed body by the node.
type InventoryFixture struct {
	Bound                                                                       *AssignmentPlanFixture
	Revalidation                                                                teardownproof.Revalidation
	RevalidationKey                                                             ed25519.PublicKey
	Revalidate                                                                  func(context.Context, [32]byte) (teardownproof.Revalidation, []byte, error)
	Actor, NodeID, InstallPlanSHA256, GenerationSHA256, Challenge, ExportSHA256 string
	QualificationChallengeID, QualificationReceiptSHA256, MachineIDHash         string
	Snapshot                                                                    uint64
	Key                                                                         [ed25519.PublicKeySize]byte
	Owners                                                                      []teardownproof.Terminal
	Paired                                                                      teardownproof.Paired
	Head                                                                        teardownproof.AssignmentHead
	Ordinary                                                                    teardownproof.Assignment
	Witness                                                                     ed25519.PublicKey
	Fetch                                                                       func(context.Context, string, [32]byte) (teardownproof.AssignmentAnchor, []byte, error)
}

// AssignmentPlanFixture keeps the preselected commitment separate from the reply.
type AssignmentPlanFixture struct {
	Plan       teardownproof.AssignmentPlan
	Commitment [32]byte
	Fetch      func(context.Context, [32]byte, teardownproof.AssignmentPlan) (teardownproof.Revalidation, []byte, error)
}

// CheckMixedInventoryFixture exercises the portable reviewer only. The
// witness, execution key, decision and local walks are synthetic. No plan,
// preview, signed evidence or authority is returned to the calling test.
func CheckMixedInventoryFixture(t *testing.T, signed teardownproof.SignedReview, f InventoryFixture, want bool) {
	t.Helper()
	checkInventoryFixture(t, signed, f, false, want)
}

func CheckOrdinaryInventoryFixture(t *testing.T, signed teardownproof.SignedReview, f InventoryFixture, want bool) {
	t.Helper()
	checkInventoryFixture(t, signed, f, true, want)
}

func checkInventoryFixture(t *testing.T, signed teardownproof.SignedReview, f InventoryFixture, ordinary, want bool) {
	t.Helper()
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	execution, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	local := inventoryObservation{
		NodeID: f.NodeID, Hostname: "fixture", MachineIDHash: f.MachineIDHash,
		InstallPlanSHA256: f.InstallPlanSHA256, AcceptedGenerationSHA256: f.GenerationSHA256,
		Owners: f.Owners,
	}
	local.Decision = encode(Decision{
		Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill,
		Hostname: local.Hostname, MachineIDHash: local.MachineIDHash, InstallPlanDigest: f.InstallPlanSHA256,
		Enrollment: EnrollmentEnrolled, NodeID: f.NodeID, WorkloadTeardown: WorkloadTeardownCompleted,
		Reason: "fixture", DecidedBy: "reviewer", Reference: "test",
	})
	authority := inventoryAuthority{
		Actor: f.Actor, NodeID: f.NodeID, InstallPlanSHA256: f.InstallPlanSHA256, PlatformAdmin: true, Snapshot: f.Snapshot, Challenge: f.Challenge,
		PublicKey: f.Key[:], ExportSHA256: f.ExportSHA256, OrdinaryAssignments: f.Head,
		Qualification: inventoryQualification{QualificationChallengeID: f.QualificationChallengeID, ExecutionPublicKey: base64.RawURLEncoding.EncodeToString(execution)},
	}
	checkpoint := encode(f.Head)
	reads, observations, walks, rechecks := 0, 0, 0, 0
	nonces := map[[32]byte]bool{}
	review := inventoryReview{
		observe: func(context.Context) (inventoryAuthority, error) { observations++; return authority, nil },
		witness: &inventoryWitness{key: f.Witness, checkpointSHA256: FileSHA256(checkpoint),
			readCheckpoint: func(_ context.Context, b []byte) (int, error) {
				reads++
				return bytes.NewReader(checkpoint).ReadAt(b, 0)
			},
			fetch: func(ctx context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
				if node != f.NodeID || nonces[nonce] || nonce == [32]byte{} {
					t.Fatal("unexpected witness challenge")
				}
				nonces[nonce] = true
				return f.Fetch(ctx, node, nonce)
			},
		},
	}
	if f.Revalidation != (teardownproof.Revalidation{}) || f.RevalidationKey != nil || f.Revalidate != nil || f.Bound != nil {
		review.revalidation = &inventoryRevalidation{expected: f.Revalidation, key: f.RevalidationKey, fetch: f.Revalidate}
		if b := f.Bound; b != nil {
			review.revalidation.bound = &assignmentPlanRefresh{plan: b.Plan, commitment: b.Commitment, fetch: b.Fetch}
		}
	}
	// Reconstruct the simulated local journals and terminals independently
	// of the export, including the restarted head when present.
	owners := make([]hostruntime.RecoveryOwnerClaim, len(f.Owners))
	records := make([]hostruntime.TeardownTerminal, len(f.Owners))
	for i, e := range f.Owners {
		owners[i] = e.Owner
		records[i] = hostruntime.TeardownTerminal{OwnerOperationID: e.Owner.OwnerOperationID, HeadOperationID: e.HeadOperationID, StopSHA256: e.StopSHA256, DeleteSHA256: e.DeleteSHA256}
		if e.Owner.OwnerOperationID == f.Ordinary.OwnerOperationID {
			records[i].OrdinaryCommandSHA256 = f.Ordinary.CommandSHA256
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var got verifiedInventory
	recheck := func() bool { rechecks++; return true }
	if ordinary {
		got, err = review.verifyOrdinary(ctx, signed, local, func(c context.Context, keys inventoryWalkKeys) (ordinaryObservation, error) {
			walks++
			if c != ctx || keys.inventoryQualification != authority.Qualification || keys.inventoryKey != base64.RawURLEncoding.EncodeToString(f.Key[:]) || keys.witnessKey != base64.RawURLEncoding.EncodeToString(f.Witness) {
				t.Fatal("wrong ordinary review inputs")
			}
			return ordinaryObservation{NoPairedHistory: true, QualificationReceiptSHA256: f.QualificationReceiptSHA256, GenerationSHA256: f.GenerationSHA256, Terminals: records}, nil
		}, recheck)
	} else {
		index, ok := pairedIndex(f.Paired, owners)
		if !ok {
			t.Fatal("incomplete comparison fixture")
		}
		journal := index.journalOwners(owners)
		got, err = review.verify(ctx, signed, local, func(v inventoryPreview, subset []hostruntime.RecoveryOwnerClaim, keys inventoryWalkKeys, digest string) (inventoryPairedIndex, bool) {
			walks++
			return index, len(journal) == 2 && slices.Equal(journal, subset) && slices.Equal(owners, v.Owners) &&
				v.QualificationReceiptSHA256 == f.QualificationReceiptSHA256 && keys.inventoryQualification == authority.Qualification &&
				pairedTerminalsMatch(v.NodeID, f.GenerationSHA256, local.Owners, records) && pairedAssignmentsMatch(v, journal, records, digest)
		}, recheck)
	}
	if f.Bound != nil {
		if want && (got.assignmentAuthority != f.Revalidation || got.responseKey != f.Bound.Plan.ResponseKey) {
			t.Fatal("wrong authority or response key retained")
		}
		// Both bound refusal cases deliberately fail on the final response, before the rebuild.
		if !want && (ctx.Err() != nil || reads != 3 || observations != 3 || len(nonces) != 2 || walks != 2 || rechecks != 0) {
			t.Fatal("unexpected refusal boundary", ctx.Err(), reads, observations, len(nonces), walks, rechecks)
		}
	}
	if !want {
		if (!inventoryKeyPresent(f.Witness) && (reads != 0 || observations != 0)) || !inventoryKeyPresent(f.Key[:]) && len(nonces) != 0 {
			t.Fatal("missing key reached checkpoint or witness")
		}
		if err != errInventoryPreview || !reflect.DeepEqual(got, verifiedInventory{}) {
			t.Fatal("refusal exposed review evidence")
		}
		return
	}
	if err != nil || walks != 3 || observations != 3 || len(nonces) != 3 || reads != 4 || rechecks != 1 || got.checkpointSHA256 != FileSHA256(checkpoint) ||
		got.preview.ExportSHA256 != FileSHA256(signed.Body) || !bytes.Equal(got.signed.Body, signed.Body) || !bytes.Equal(got.signed.Signature, signed.Signature) {
		t.Fatalf("inventory review mismatch after %d observations, %d walks, %d challenges, %d checkpoint reads and %d rechecks: %v", observations, walks, len(nonces), reads, rechecks, err)
	}
}
