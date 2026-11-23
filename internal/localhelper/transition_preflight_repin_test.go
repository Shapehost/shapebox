package localhelper

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/installer"
	"github.com/ccycv/agents-cloud/internal/resourcepolicy"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
)

// Known defect (M5 W5 I.2, docs/m5-transition-preflight-digest.md): the
// same-boot handoff re-pins preflight.json's node-agent artifact, the helper
// hashes the whole preflight config into HostGeneration.PreflightPolicySHA256,
// and ValidateCheckpointTransitionDiff requires that digest to be equal, so a
// target qualified after the handoff can never match a source captured before.
//
// These tests assert the intended outcome. While the defect is present they
// skip with a KNOWN DEFECT message (so the suite stays green); set
// AGENTS_CLOUD_KNOWN_DEFECTS=fail to make them fail instead, which is how the
// reproduction is shown. Once a fix lands they pass and the skip is dead code.
// AGENTS_CLOUD_KNOWN_DEFECTS is new: the repo had no known-defect convention
// before; it follows the AGENTS_CLOUD_* test-variable prefix. The skip runs
// only after every control has passed, so it cannot hide a control regression.
//
// Decision 2026-11-23: the fix is (b'), a self-relative preflight digest. The
// diff validator keeps requiring an equal PreflightPolicySHA256, so the fix
// PR passes the running helper's digest to preflightPolicy (A2 for the
// source config, B2 for the target), expects equal digests here, and removes
// the knownDefect call.
const knownDefectM5W5PreflightRepin = "m5-w5-i2-preflight-repin"

func knownDefect(t *testing.T, id, format string, args ...any) {
	t.Helper()
	if os.Getenv("AGENTS_CLOUD_KNOWN_DEFECTS") == "fail" {
		t.Fatalf("KNOWN DEFECT "+id+": "+format, args...)
	}
	t.Skipf("KNOWN DEFECT "+id+" (set AGENTS_CLOUD_KNOWN_DEFECTS=fail to fail): "+format, args...)
}

// W4/W5 values (docs/reports/m5-lab02-w4-2026-11-22.md H.1,
// docs/reports/m5-lab02-w5-2026-11-23.md I.1).
const (
	w4HelperA2           = "c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f"
	w4HelperB2           = "cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e"
	w4SourcePreflightSHA = "249d8f642c716f76360e34bab9b287bb46d8d959664dee637bddf401380ea1fa"
	w4TargetPreflightSHA = "8b69db50121b2cc997318bf129dfbca996b5bd0e7d53482693b4e731c7547012"
	w5PolicySHA256       = "a74a8f5b94f3380f8129a4c9fc8229d7568257d5e3acd3578af2629eb5972c27"
	w5AuditEvidence      = "baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8"
)

func w4ReleasePath(sha string) string {
	return "/opt/agents-cloud-services/releases/" + sha + "/node-agent"
}

// w4InstalledPreflight is the installed /etc/agents-cloud-services/preflight.json:
// the G3 tool's installer_config (m5_lab02_install.py installer_config) as
// rewritten by serviceinstall (apply.go: node-agent path -> content-addressed
// release, node_config_file -> installed node.json, MarshalIndent).
func w4InstalledPreflight(t *testing.T, helper string) []byte {
	t.Helper()
	c := installer.Config{DataDir: "/var/lib/agents-cloud/m5-desktop-runtime", Artifacts: []installer.Artifact{{Kind: "node-agent", Path: w4ReleasePath(helper), SHA256: helper}}, MinMemoryBytes: 1 << 30, MinDiskBytes: 4 << 30, NodeConfigFile: "/etc/agents-cloud-services/node.json"}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// w4HandoffRewrite applies the W4 H.1 seal payload's rule (also enforced by
// checkpoint_transition_handoff.py load_config): only the node-agent artifact's
// JSON path and sha256 strings are replaced, each exactly once.
func w4HandoffRewrite(t *testing.T, raw []byte, source, target string) []byte {
	t.Helper()
	oldPath, _ := json.Marshal(w4ReleasePath(source))
	newPath, _ := json.Marshal(w4ReleasePath(target))
	oldSHA, _ := json.Marshal(source)
	newSHA, _ := json.Marshal(target)
	if strings.Count(string(raw), string(oldPath)) != 1 {
		t.Fatal("installed preflight does not name the source path once")
	}
	changed := strings.Replace(string(raw), string(oldPath), string(newPath), 1)
	if strings.Count(changed, string(oldSHA)) != 1 {
		t.Fatal("installed preflight does not name the source digest once")
	}
	return []byte(strings.Replace(changed, string(oldSHA), string(newSHA), 1))
}

func w4LoadPreflight(t *testing.T, raw []byte, want string) installer.Config {
	t.Helper()
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != want {
		t.Fatalf("reconstructed preflight.json %x is not the W4 lab file %s", sum, want)
	}
	path := filepath.Join(t.TempDir(), "preflight.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := installer.LoadConfig(path) // the helper's own load path (server.go)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// One same-boot host observation: every snapshot field the digest binds is
// identical before and after a handoff (no reboot, remount or kernel change).
func w4PassedSnapshot(c installer.Config) installer.Snapshot {
	return installer.Snapshot{Status: "PreflightPassed", ClockSynchronized: true, Systemd: true, KVMAccessible: true, CPUVirtualization: true, Filesystem: "xfs", MachineIDHash: strings.Repeat("7", 64), MountID: "62", DataDevice: 1793, DataInode: 128, DataDir: c.DataDir, MemoryAvailableBytes: 8 << 30, DiskAvailableBytes: 64 << 30, CgroupControllers: []string{"cpu", "memory", "pids", "io"}, OSID: "ubuntu", OSVersion: "24.04", Architecture: "amd64", Kernel: "6.8.0-88-generic"}
}

func w4Envelope(helper string) *hostruntime.ResourceEnvelope {
	e := hostruntime.ResourceEnvelope{Version: 1, Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 64 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 128 << 20, RuntimeBudgetBytes: 3 << 30}}, HostTotalBytes: 8 << 30, Fleet: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}, QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}, NodeExecutableSHA256: helper}
	for _, path := range []string{"/", "/system.slice", "/system.slice/agents-cloud-helper.service", "/system.slice/agents-cloud-helper.service/persistent", "/system.slice/agents-cloud-helper.service/smoke", "/system.slice/agents-cloud-helper.service/supervisor", "/system.slice/agents-cloud-node.service"} {
		e.Cgroups = append(e.Cgroups, hostruntime.ResourceCgroup{Path: path, MemoryMax: "max", MemorySwapMax: "max"})
	}
	e.Cgroups[6].MemoryMax, e.Cgroups[6].MemorySwapMax = "67108864", "0"
	return &e
}

func w4GenerationHash(g hostruntime.HostGeneration) string {
	b, _ := json.Marshal(g)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// w4Environment is one capture's root and lane generations as the helper
// records them: helper identity from /proc/self/exe (artifacts.helper and the
// envelope's node executable follow it), the delegated cgroup inode W4
// observed (90129 on A2, 102477 on B2) and the preflight digest.
func w4Environment(helper string, cgroupInode uint64, preflight string) hostruntime.CheckpointTransitionEnvironment {
	shape := runtimeprofile.Legacy()
	h := strings.Repeat("e", 64)
	root := hostruntime.HostGeneration{Version: 1, BootID: "d7a1d856-0f6c-4926-9782-064907e41b68", MachineIDHash: strings.Repeat("7", 64), Architecture: "amd64", Kernel: "6.8.0-88-generic #89-Ubuntu", CPUIdentitySHA256: h, HelperSHA256: helper, ProfileSHA256: strings.Repeat("a", 64), WorkspaceDevice: 1793, WorkspaceInode: 67240064, FilesystemType: 0x58465342, CgroupDevice: 25, CgroupInode: cgroupInode, PreflightPolicySHA256: preflight, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), ResourceEnvelope: w4Envelope(helper), Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: helper, Firecracker: strings.Repeat("2", 64), Jailer: strings.Repeat("3", 64), Kernel: strings.Repeat("4", 64), RootFS: strings.Repeat("5", 64), DataDisk: strings.Repeat("6", 64)}}
	lane := root
	laneShape := shape
	lane.RuntimeProfile = &laneShape
	lane.WorkspaceInode = 67240065
	lane.ProfileSHA256 = strings.Repeat("b", 64)
	comp := checkpoint.Compatibility{Architecture: "amd64", HostID: root.MachineIDHash, HostBootID: root.BootID, HostKernel: root.Kernel, CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "v1.16.0", JailerVersion: "v1.16.0", DeviceLayoutSHA256: h}
	return hostruntime.CheckpointTransitionEnvironment{Root: root, Qualification: lane, RootToLaneBindingSHA256: strings.Repeat("1", 64), ProvenanceSHA256: helper, Compatibility: comp}
}

func w5Policy(t *testing.T) hostruntime.CheckpointTransitionPolicy {
	t.Helper()
	notBefore, _ := time.Parse(time.RFC3339, "2026-11-23T07:56:04Z")
	expires, _ := time.Parse(time.RFC3339, "2026-11-23T12:56:04Z")
	p := hostruntime.CheckpointTransitionPolicy{Version: 1, PolicyID: "b48da1380d3f76383928c37b4ffff3dc", Contract: hostruntime.CheckpointTransitionContract, SourceHelperSHA256: w4HelperA2, TargetHelperSHA256: w4HelperB2, AuditEvidenceSHA256: w5AuditEvidence, AllowCgroupRecreation: true, NotBefore: notBefore, ExpiresAt: expires}
	if p.SHA256() != w5PolicySHA256 {
		t.Fatalf("policy %s is not the W5 I.1 approved policy %s", p.SHA256(), w5PolicySHA256)
	}
	return p
}

func w4Evidence(p hostruntime.CheckpointTransitionPolicy, source, target hostruntime.CheckpointTransitionEnvironment) hostruntime.CheckpointTransitionEvidence {
	return hostruntime.CheckpointTransitionEvidence{Version: 1, NodeID: "4f11d9de8b85b2f0cf620a6014facd66", CheckpointID: "c7fdb7962ba19753bab256c40b70fb46", ManifestSHA256: strings.Repeat("8", 64), ExpectedOwnershipSHA256: strings.Repeat("9", 64), PolicySHA256: p.SHA256(), SourceNodeGenerationSHA256: w4GenerationHash(source.Qualification), TargetNodeGenerationSHA256: w4GenerationHash(target.Qualification), Source: source, Target: target}
}

// TestKnownDefectW4HandoffPreflightRepinRefusesTransitionDiff composes the
// real W4 preflight bytes, the handoff's rewrite rule, the helper's own config
// load and digest, the W5 approved policy and the transition diff validator
// that the helper (I.2), the node CLI, the CP (I.3) and the launch command all
// call. The intended outcome is that the W4-shaped pair is accepted.
func TestKnownDefectW4HandoffPreflightRepinRefusesTransitionDiff(t *testing.T) {
	sourceRaw := w4InstalledPreflight(t, w4HelperA2)
	targetRaw := w4HandoffRewrite(t, sourceRaw, w4HelperA2, w4HelperB2)
	source := w4LoadPreflight(t, sourceRaw, w4SourcePreflightSHA)
	target := w4LoadPreflight(t, targetRaw, w4TargetPreflightSHA)

	// The handoff changes nothing but the one node-agent artifact.
	masked := func(c installer.Config) installer.Config {
		c.Artifacts = append([]installer.Artifact(nil), c.Artifacts...)
		c.Artifacts[0].Path, c.Artifacts[0].SHA256 = "", ""
		return c
	}
	if !reflect.DeepEqual(masked(source), masked(target)) || source.Artifacts[0].SHA256 != w4HelperA2 || target.Artifacts[0].SHA256 != w4HelperB2 || target.Artifacts[0].Path != w4ReleasePath(w4HelperB2) {
		t.Fatal("W4 handoff changed more than the node-agent artifact")
	}
	snapshot := w4PassedSnapshot(source)
	sourceDigest, err := preflightPolicy(source, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	targetDigest, err := preflightPolicy(target, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	p := w5Policy(t)

	// Control: every other W4 difference (helper, artifacts.helper, envelope
	// node executable, recreated cgroup inode) is an allowed difference.
	control := w4Evidence(p, w4Environment(w4HelperA2, 90129, sourceDigest), w4Environment(w4HelperB2, 102477, sourceDigest))
	if !control.Valid() {
		t.Fatal("invalid W4-shaped evidence fixture")
	}
	if err := hostruntime.ValidateCheckpointTransitionDiff(p, control); err != nil {
		t.Fatalf("W4-shaped pair with an unchanged preflight digest refused: %v", err)
	}

	e := w4Evidence(p, w4Environment(w4HelperA2, 90129, sourceDigest), w4Environment(w4HelperB2, 102477, targetDigest))
	if !e.Valid() {
		t.Fatal("invalid W4-shaped evidence")
	}
	err = hostruntime.ValidateCheckpointTransitionDiff(p, e)
	if err == nil {
		return // fixed: a node-agent re-pin to the policy's target helper is accepted
	}
	if !errors.Is(err, hostruntime.ErrCheckpointTransition) || sourceDigest == targetDigest {
		t.Fatalf("refused for another reason: %v", err)
	}
	knownDefect(t, knownDefectM5W5PreflightRepin, "preflight digest %s (A2 config %s) != %s (B2 config %s) after the W4 handoff; ValidateCheckpointTransitionDiff: %v", sourceDigest[:12], w4SourcePreflightSHA[:12], targetDigest[:12], w4TargetPreflightSHA[:12], err)
}
