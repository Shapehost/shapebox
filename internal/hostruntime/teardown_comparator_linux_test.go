package hostruntime

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Run only in a disposable offline Linux container. Build hostruntime.test and
// nodeteardown.test side by side. Mount an empty private tmpfs at
// /etc/shapebox-services. The child reads the original workspace while this
// package's test writers and their cleanup functions are still in scope.
func TestTeardownPreviewFixture(t *testing.T) {
	pairedFixture(t, false)
}

// Run with the same guarded tmpfs mounts as TestTeardownOrdinaryComposedFixture.
// This child receives no writable record descriptors.
func TestTeardownPairedComposedFixture(t *testing.T) {
	pairedFixture(t, true)
}

func pairedFixture(t *testing.T, composed bool) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" {
		t.Skip("requires isolated teardown fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires disposable Linux root")
	}
	for _, mixed := range []bool{false, true} {
		name := "ordinary"
		if mixed {
			name = "ordinary and warm"
		}
		t.Run(name, func(t *testing.T) { teardownComparatorFixture(t, mixed, composed) })
	}
}

// Install synthetic lane evidence before the warm fixture binds the
// checkpoint, its source and the resumed runtime to this generation.
func teardownComparatorQualification(t *testing.T, q *RecoveryInventoryRequest) (string, string) {
	t.Helper()
	return teardownQualificationWithEnvelope(t, q, envelopeFixture())
}

func teardownQualificationWithEnvelope(t *testing.T, q *RecoveryInventoryRequest, envelope ResourceEnvelope) (string, string) {
	t.Helper()
	return teardownQualificationWithExchange(t, q, envelope, nil)
}

type teardownQualificationExchange struct {
	issue  func(public string, r *Receipt)
	accept func(public string, a *QualificationProvenanceAcceptance)
}

func teardownQualificationWithExchange(t *testing.T, q *RecoveryInventoryRequest, envelope ResourceEnvelope, exchange *teardownQualificationExchange) (string, string) {
	t.Helper()
	profile := q.FleetProfile
	lane, err := laneWorkspace(profile)
	deletedPairCheck(t, err)
	deletedPairCheck(t, os.Mkdir(filepath.Join(lane.Workspace, "runs"), 0700))
	base := q.OldGeneration
	base.RuntimeProfile, base.RuntimeProfileSHA256 = profile.RuntimeProfile, profile.RuntimeProfileSHA256
	base.CgroupDevice, base.CgroupInode = 1, 2
	envelope.NodeExecutableSHA256 = base.HelperSHA256
	base.ResourceEnvelope = &envelope
	base.PreflightPolicySHA256 = profileHash(profile)
	base.Artifacts = &RuntimeArtifacts{Architecture: base.Architecture, Helper: base.HelperSHA256, Firecracker: profile.Firecracker.SHA256, Jailer: profile.Jailer.SHA256, Kernel: profile.Kernel.SHA256, RootFS: profile.RootFS.SHA256, DataDisk: profile.DataDisk.SHA256, Initrd: profile.Initrd.SHA256}
	generation := base
	generation.WorkspaceInode = inventoryObject(t, lane.Workspace).Inode
	generation.ProfileSHA256 = profileHash(lane)
	q.Version, q.GenerationWorkspaceRole, q.OldGeneration, q.FleetLimits = 2, RecoveryQualificationLane, generation, envelope.Fleet

	// Synthetic smoke evidence bound to both workspace inodes and the actual
	// base and lane profiles. No VMM, systemd or installed signing key is used.
	key, err := executiongrant.GenerateKey()
	deletedPairCheck(t, err)
	signer, err := executiongrant.NewSigner(key)
	deletedPairCheck(t, err)
	r := qualificationReceipt(t)
	if exchange != nil {
		exchange.issue(signer.PublicKey(), &r)
	}
	r.HostGeneration, r.GenerationSHA256, r.ProfileSHA256 = &generation, generation.SHA256(), generation.ProfileSHA256
	r.Evidence.CgroupLimits = runtimeCgroupLimits(profile.RuntimeShape())
	_, ev := transitionFixture()
	comp := ev.Source.Compatibility
	comp.HostID, comp.HostBootID, comp.HostKernel, comp.CPUFingerprintSHA256 = base.MachineIDHash, base.BootID, base.Kernel, base.CPUIdentitySHA256
	capture := QualificationProvenance{Version: 1, Root: base, Lane: generation, RootCompatibility: comp, LaneCompatibility: comp, Receipt: r, ReceiptSHA256: snapshotHash(r), StartedAt: r.StartedAt, CompletedAt: r.CompletedAt}
	if !capture.Valid() {
		t.Fatal("qualification fixture")
	}
	inventoryJSON(t, lane.Workspace, "operations/"+r.OperationID+".intent.json", intent{OperationID: r.OperationID, GenerationSHA256: r.GenerationSHA256, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt})
	inventoryJSON(t, lane.Workspace, "operations/"+r.OperationID+".receipt.json", r)
	now := time.Now().UTC()
	a := QualificationProvenanceAcceptance{Version: 1, NodeID: q.NodeID, ChallengeID: r.OperationID, Epoch: 1, GenerationSHA256: generation.SHA256(), ReceiptSHA256: capture.ReceiptSHA256, ProvenanceSHA256: capture.SHA256(), AcceptedAt: now, ValidUntil: now.Add(15 * time.Minute)}
	if exchange != nil {
		exchange.accept(signer.PublicKey(), &a)
	}
	grant, err := signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, a.SHA256(), q.NodeID, generation.SHA256(), r.OperationID, a.AcceptedAt, a.AcceptedAt.Add(30*time.Second))
	deletedPairCheck(t, err)
	accepted := AcceptedQualificationProvenance{Version: 1, Acceptance: a, Grant: grant}
	if !accepted.ValidFor(capture, signer.PublicKey()) {
		t.Fatal("historical acceptance")
	}
	inventoryJSON(t, profile.Workspace, "qualification-provenance/"+r.OperationID+".capture.json", capture)
	inventoryJSON(t, profile.Workspace, "qualification-provenance/"+r.OperationID+".accepted.json", accepted)
	return signer.PublicKey(), capture.ReceiptSHA256
}

func teardownComparatorFixture(t *testing.T, mixed, composed bool) {
	t.Helper()
	var public, receipt string
	configure := func(q *RecoveryInventoryRequest) {
		public, receipt = teardownComparatorQualification(t, q)
	}
	var q RecoveryInventoryRequest
	var add func(string, string, uint32) PersistentOwnership
	if mixed {
		q, add, _ = teardownWarmConfigured(t, true, configure)
	} else {
		q, add = inventoryFixture(t)
		configure(&q)
	}
	profile := q.FleetProfile
	addOrdinaryTeardownPair(t, &q, add)
	slices.SortFunc(q.Owners, func(a, b RecoveryOwnerClaim) int { return strings.Compare(a.OwnerOperationID, b.OwnerOperationID) })
	before := deletedOwnerTree(t, profile.Workspace)
	pairs := 1
	if mixed {
		pairs = 2
	}
	raw, err := json.Marshal(struct {
		Request                    RecoveryInventoryRequest
		Public, Challenge, Receipt string
		Pairs                      int
	}{q, public, testID, receipt, pairs})
	deletedPairCheck(t, err)
	bin, err := os.Executable()
	deletedPairCheck(t, err)
	name := "TestTeardownPreviewComparator"
	if composed {
		name = "TestTeardownPairedComposed"
	}
	child := exec.CommandContext(t.Context(), filepath.Join(filepath.Dir(bin), "nodeteardown.test"), "-test.v", "-test.run=^"+name+"$")
	if !composed {
		// Only these two existing files in our disposable workspace are writable
		// by the mutation probes. The child never reopens an input path for writing.
		root, err := os.Open(profile.Workspace)
		deletedPairCheck(t, err)
		defer root.Close()
		history, err := VerifyDeletedSnapshotHistoryAt(t.Context(), root)
		deletedPairCheck(t, err)
		if len(history) != pairs {
			t.Fatal("wrong number of closed pairs")
		}
		for _, name := range []string{"qualification/operations/" + testID + ".receipt.json", history[pairs-1].Records[4].Path} {
			f, err := os.OpenFile(filepath.Join(profile.Workspace, name), os.O_RDWR, 0)
			deletedPairCheck(t, err)
			defer f.Close()
			child.ExtraFiles = append(child.ExtraFiles, f)
		}
	}
	child.Stdin = bytes.NewReader(raw)
	out, err := child.CombinedOutput()
	t.Logf("%s", out)
	if err != nil || !bytes.Contains(out, []byte("--- PASS: "+name+" (")) {
		t.Fatal("missing comparator pass", err)
	}
	if before != deletedOwnerTree(t, profile.Workspace) {
		t.Fatal("comparator modified retained history")
	}
}
