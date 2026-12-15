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

// MixedInventoryFixture supplies a separately read PostgreSQL projection,
// retained admission command and simulated checkpoint. None of these inputs
// is derived from the signed body by the node.
type MixedInventoryFixture struct {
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

// CheckMixedInventoryFixture exercises the portable reviewer only. The
// witness, execution key, decision and local walks are synthetic. No plan,
// preview, signed evidence or authority is returned to the calling test.
func CheckMixedInventoryFixture(t *testing.T, signed teardownproof.SignedReview, f MixedInventoryFixture, want bool) {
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
	// Reconstruct the simulated local journals and terminals independently
	// of the export, including the original fork and its restarted head.
	owners := make([]hostruntime.RecoveryOwnerClaim, len(f.Owners))
	records := make([]hostruntime.TeardownTerminal, len(f.Owners))
	for i, e := range f.Owners {
		owners[i] = e.Owner
		records[i] = hostruntime.TeardownTerminal{OwnerOperationID: e.Owner.OwnerOperationID, HeadOperationID: e.HeadOperationID, StopSHA256: e.StopSHA256, DeleteSHA256: e.DeleteSHA256}
		if e.Owner.OwnerOperationID == f.Ordinary.OwnerOperationID {
			records[i].OrdinaryCommandSHA256 = f.Ordinary.CommandSHA256
		}
	}
	index, ok := pairedIndex(f.Paired, owners)
	if !ok {
		t.Fatal("incomplete comparison fixture")
	}
	journal := index.journalOwners(owners)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	got, err := review.verify(ctx, signed, local, func(v inventoryPreview, subset []hostruntime.RecoveryOwnerClaim, keys inventoryWalkKeys, digest string) (inventoryPairedIndex, bool) {
		walks++
		return index, len(journal) == 2 && slices.Equal(journal, subset) && slices.Equal(owners, v.Owners) &&
			v.QualificationReceiptSHA256 == f.QualificationReceiptSHA256 && keys.inventoryQualification == authority.Qualification &&
			pairedTerminalsMatch(v.NodeID, f.GenerationSHA256, local.Owners, records) && pairedAssignmentsMatch(v, journal, records, digest)
	}, func() bool { rechecks++; return true })
	if !want {
		if (!inventoryKeyPresent(f.Witness) && (reads != 0 || observations != 0)) || !inventoryKeyPresent(f.Key[:]) && len(nonces) != 0 {
			t.Fatal("missing key reached checkpoint or witness")
		}
		if err != errInventoryPreview || !reflect.DeepEqual(got, verifiedInventory{}) {
			t.Fatal("refusal exposed mixed review evidence")
		}
		return
	}
	if err != nil || walks != 3 || observations != 3 || len(nonces) != 3 || reads != 4 || rechecks != 1 || got.checkpointSHA256 != FileSHA256(checkpoint) ||
		got.preview.ExportSHA256 != FileSHA256(signed.Body) || !bytes.Equal(got.signed.Body, signed.Body) || !bytes.Equal(got.signed.Signature, signed.Signature) {
		t.Fatalf("mixed review mismatch after %d observations, %d walks, %d challenges, %d checkpoint reads and %d rechecks: %v", observations, walks, len(nonces), reads, rechecks, err)
	}
}
