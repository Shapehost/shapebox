package hostruntime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// Step 1 of docs/design/multi-generation-reboot-contract.md: one constructor
// for the two qualification-lane generations of a single pre-reboot boot
// (a helper upgrade), shared by the Linux-root inventory fixture (which feeds
// it live root identities) and, through the pinned golden file below, by the
// PostgreSQL lineage fixture in internal/machines. Test-only: it changes no
// production behaviour.

// multiGenerationInputs are the observed facts of one boot. Only the helper,
// the node executable and the delegated cgroup differ between the two
// generations, which is exactly what ValidateCheckpointTransitionDiff permits.
type multiGenerationInputs struct {
	Fleet                 Profile
	Root                  ObjectIdentity // the fleet base directory (registration root)
	Lane                  ObjectIdentity // <root>/qualification
	FilesystemType        int64
	BootID                string
	MachineIDHash         string
	Kernel                string
	CPUIdentitySHA256     string
	PreflightPolicySHA256 string
	Envelope              ResourceEnvelope
	SourceHelper          string
	TargetHelper          string
	SourceCgroup          ObjectIdentity
	TargetCgroup          ObjectIdentity
}

// multiGenerationLineage is the generation pair, with every digest derived
// from its preimage: the lane generations' ProfileSHA256 is the hash of
// qualificationLaneProfile(FleetProfile), their artifacts are the fleet
// profile's, their workspace is the lane directory, and the node generation
// digests are the generation hashes. Root generations are the fleet-base
// observations the transition evidence pairs with each lane.
type multiGenerationLineage struct {
	FleetProfile           Profile               `json:"fleet_profile"`
	FleetProfileSHA256     string                `json:"fleet_profile_sha256"`
	LaneProfileSHA256      string                `json:"lane_profile_sha256"`
	LaneDirectory          RecoveryRootComponent `json:"lane_directory"`
	SourceHelperSHA256     string                `json:"source_helper_sha256"`
	TargetHelperSHA256     string                `json:"target_helper_sha256"`
	AllowCgroupRecreation  bool                  `json:"allow_cgroup_recreation"`
	SourceRoot             HostGeneration        `json:"source_root"`
	SourceLane             HostGeneration        `json:"source_lane"`
	TargetRoot             HostGeneration        `json:"target_root"`
	TargetLane             HostGeneration        `json:"target_lane"`
	SourceGenerationSHA256 string                `json:"source_generation_sha256"`
	TargetGenerationSHA256 string                `json:"target_generation_sha256"`
}

func newMultiGenerationLineage(in multiGenerationInputs) multiGenerationLineage {
	lane := qualificationLaneProfile(in.Fleet)
	initrd := ""
	if in.Fleet.Initrd != nil {
		initrd = in.Fleet.Initrd.SHA256
	}
	generation := func(helper string, cgroup ObjectIdentity, workspace ObjectIdentity, profile string) HostGeneration {
		shape := *in.Fleet.RuntimeProfile
		envelope := in.Envelope
		envelope.Cgroups = append([]ResourceCgroup(nil), in.Envelope.Cgroups...)
		if in.Envelope.QualificationReserve != nil {
			reserve := *in.Envelope.QualificationReserve
			envelope.QualificationReserve = &reserve
		}
		envelope.NodeExecutableSHA256 = helper
		return HostGeneration{Version: 1, BootID: in.BootID, MachineIDHash: in.MachineIDHash, Architecture: "amd64", Kernel: in.Kernel, CPUIdentitySHA256: in.CPUIdentitySHA256, HelperSHA256: helper, ProfileSHA256: profile, WorkspaceDevice: workspace.Device, WorkspaceInode: workspace.Inode, FilesystemType: in.FilesystemType, CgroupDevice: cgroup.Device, CgroupInode: cgroup.Inode, PreflightPolicySHA256: in.PreflightPolicySHA256, RuntimeProfile: &shape, RuntimeProfileSHA256: in.Fleet.RuntimeProfileSHA256, ResourceEnvelope: &envelope,
			Artifacts: &RuntimeArtifacts{Architecture: "amd64", Helper: helper, Firecracker: in.Fleet.Firecracker.SHA256, Jailer: in.Fleet.Jailer.SHA256, Kernel: in.Fleet.Kernel.SHA256, RootFS: in.Fleet.RootFS.SHA256, DataDisk: in.Fleet.DataDisk.SHA256, Initrd: initrd}}
	}
	l := multiGenerationLineage{FleetProfile: in.Fleet, FleetProfileSHA256: profileHash(in.Fleet), LaneProfileSHA256: profileHash(lane), LaneDirectory: RecoveryRootComponent{Path: lane.Workspace, Identity: in.Lane, Mode: 0700}, SourceHelperSHA256: in.SourceHelper, TargetHelperSHA256: in.TargetHelper, AllowCgroupRecreation: in.SourceCgroup != in.TargetCgroup}
	l.SourceRoot = generation(in.SourceHelper, in.SourceCgroup, in.Root, l.FleetProfileSHA256)
	l.SourceLane = generation(in.SourceHelper, in.SourceCgroup, in.Lane, l.LaneProfileSHA256)
	l.TargetRoot = generation(in.TargetHelper, in.TargetCgroup, in.Root, l.FleetProfileSHA256)
	l.TargetLane = generation(in.TargetHelper, in.TargetCgroup, in.Lane, l.LaneProfileSHA256)
	l.SourceGenerationSHA256 = l.SourceLane.hash()
	l.TargetGenerationSHA256 = l.TargetLane.hash()
	return l
}

// policy and evidence pair the lineage as a checkpoint transition. Checkpoint
// bindings (manifest, ownership, node) come from the caller's fixture.
func (l multiGenerationLineage) transition(p CheckpointTransitionPolicy, e CheckpointTransitionEvidence) (CheckpointTransitionPolicy, CheckpointTransitionEvidence) {
	p.SourceHelperSHA256 = l.SourceHelperSHA256
	p.TargetHelperSHA256 = l.TargetHelperSHA256
	p.AllowCgroupRecreation = l.AllowCgroupRecreation
	e.Source.Root, e.Source.Qualification = l.SourceRoot, l.SourceLane
	e.Target.Root, e.Target.Qualification = l.TargetRoot, l.TargetLane
	for _, env := range []*CheckpointTransitionEnvironment{&e.Source, &e.Target} {
		env.Compatibility.HostBootID = l.SourceLane.BootID
		env.Compatibility.HostID = l.SourceLane.MachineIDHash
		env.Compatibility.HostKernel = l.SourceLane.Kernel
		env.Compatibility.CPUFingerprintSHA256 = l.SourceLane.CPUIdentitySHA256
		env.Compatibility.Architecture = l.SourceLane.Architecture
	}
	e.PolicySHA256 = p.SHA256()
	transitionPins(&e)
	return p, e
}

func multiGenerationDigest(label string) string {
	sum := sha256.Sum256([]byte("agents-cloud multi-generation lineage fixture: " + label))
	return hex.EncodeToString(sum[:])
}

// multiGenerationGoldenInputs are the fixed facts behind
// testdata/multi-generation-lineage.json. They match the PostgreSQL fixture's
// control plane: the fleet artifact digests of admissionFixture's approved
// manifest, the legacy runtime shape, and the bounded resource envelope that
// transitionPreparationFixture uses for collection lineages.
func multiGenerationGoldenInputs() multiGenerationInputs {
	shape := runtimeprofile.Legacy()
	art := func(digit string) Artifact {
		hash := strings.Repeat(digit, 64)
		return Artifact{Path: "/images/" + hash, SHA256: hash}
	}
	fleet := Profile{Version: 1, Workspace: "/retained/runtime", UID: 61001, GID: 61001, Firecracker: art("2"), Jailer: art("3"), Kernel: art("4"), RootFS: art("5"), DataDisk: art("6"), RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	envelope := envelopeFixture()
	envelope.Fleet.DiskMiB = 8192
	return multiGenerationInputs{Fleet: fleet, Root: ObjectIdentity{Device: 1, Inode: 2}, Lane: ObjectIdentity{Device: 1, Inode: 20}, FilesystemType: 3, BootID: "01234567-89ab-cdef-0123-456789abcdee", MachineIDHash: multiGenerationDigest("machine-id"), Kernel: "6.8.0-149-generic", CPUIdentitySHA256: multiGenerationDigest("cpu"), PreflightPolicySHA256: multiGenerationDigest("preflight policy"), Envelope: envelope, SourceHelper: multiGenerationDigest("helper A"), TargetHelper: multiGenerationDigest("helper B"), SourceCgroup: ObjectIdentity{Device: 1, Inode: 3}, TargetCgroup: ObjectIdentity{Device: 1, Inode: 9}}
}

const multiGenerationGoldenPath = "testdata/multi-generation-lineage.json"

// requireMultiGenerationLineageValid pins the step 1 validity assertions: both
// lane generations are reboot-valid, each binds the same qualified lane, the
// pair is an admissible transition diff, and every boot- and root-scoped
// field (B10) is equal across the pair while the node generation digests differ.
func requireMultiGenerationLineageValid(t *testing.T, l multiGenerationLineage, p CheckpointTransitionPolicy, e CheckpointTransitionEvidence) {
	t.Helper()
	for name, g := range map[string]HostGeneration{"source root": l.SourceRoot, "source lane": l.SourceLane, "target root": l.TargetRoot, "target lane": l.TargetLane} {
		if !rebootGenerationValid(g) || !transitionGenerationComplete(g) {
			t.Fatalf("%s generation is not reboot- and transition-valid", name)
		}
	}
	for name, g := range map[string]HostGeneration{"source": l.SourceLane, "target": l.TargetLane} {
		if !qualifiedLaneBinding(l.FleetProfile, g, l.LaneDirectory) {
			t.Fatalf("%s lane generation does not bind the qualified lane", name)
		}
	}
	// A root (fleet-base) generation is never a lane member (design §6).
	for name, g := range map[string]HostGeneration{"source": l.SourceRoot, "target": l.TargetRoot} {
		if qualifiedLaneBinding(l.FleetProfile, g, l.LaneDirectory) {
			t.Fatalf("%s root generation binds the qualification lane", name)
		}
	}
	if e := ValidateCheckpointTransitionDiff(p, e); e != nil {
		t.Fatal("lineage pair is not an admissible transition", e)
	}
	if !transitionEnvironmentValid(e.Source) || !transitionEnvironmentValid(e.Target) {
		t.Fatal("lineage transition environments invalid")
	}
	a, b := l.SourceLane, l.TargetLane
	if a.hash() != l.SourceGenerationSHA256 || b.hash() != l.TargetGenerationSHA256 || l.SourceGenerationSHA256 == l.TargetGenerationSHA256 || e.SourceNodeGenerationSHA256 != l.SourceGenerationSHA256 || e.TargetNodeGenerationSHA256 != l.TargetGenerationSHA256 {
		t.Fatal("lineage node generation digests are not the pair's hashes")
	}
	if a.BootID != b.BootID || a.MachineIDHash != b.MachineIDHash || a.Kernel != b.Kernel || a.ProfileSHA256 != b.ProfileSHA256 || a.WorkspaceDevice != b.WorkspaceDevice || a.WorkspaceInode != b.WorkspaceInode || a.FilesystemType != b.FilesystemType || a.HelperSHA256 == b.HelperSHA256 {
		t.Fatal("lineage pair differs outside helper and cgroup")
	}
}

// TestMultiGenerationLineageGolden pins the shared pair the PostgreSQL fixture
// reads. Regenerate with AGENTS_CLOUD_UPDATE_GOLDEN=1 only when the
// constructor's inputs deliberately change.
func TestMultiGenerationLineageGolden(t *testing.T) {
	l := newMultiGenerationLineage(multiGenerationGoldenInputs())
	p, e := transitionFixture()
	p, e = l.transition(p, e)
	requireMultiGenerationLineageValid(t, l, p, e)
	raw, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if os.Getenv("AGENTS_CLOUD_UPDATE_GOLDEN") == "1" {
		if err = os.WriteFile(multiGenerationGoldenPath, raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile(multiGenerationGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(golden, raw) {
		t.Fatal("multi-generation lineage golden changed; the PostgreSQL fixture consumes it")
	}
	var decoded multiGenerationLineage
	if decode(golden, &decoded) != nil || decoded.SourceLane.hash() != decoded.SourceGenerationSHA256 || decoded.TargetLane.hash() != decoded.TargetGenerationSHA256 {
		t.Fatal("golden lineage does not round-trip to its digests")
	}
	// Pin the current single-generation refusal at the DTO layer (B1): a
	// version 2 graph qualified on one member binds only that member, so no
	// version 2 registration can name the other.
	for _, c := range []struct {
		registered, graph HostGeneration
		match             bool
	}{{l.SourceLane, l.SourceLane, true}, {l.TargetLane, l.TargetLane, true}, {l.SourceLane, l.TargetLane, false}, {l.TargetLane, l.SourceLane, false}} {
		r := RecoveryRootRegistration{Version: 2, GenerationWorkspaceRole: RecoveryQualificationLane, OldGeneration: c.registered, OldGenerationSHA256: c.registered.hash()}
		g := c.graph
		graph := RecoveryGraph{Version: 2, GenerationWorkspaceRole: RecoveryQualificationLane, QualifiedGeneration: &g}
		if r.generationGraphMatches(graph) != c.match {
			t.Fatal("version 2 graph generation binding is not single-generation", c.match)
		}
	}
}
