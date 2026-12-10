package localhelper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// M5 W5 I.2 (docs/m5-transition-preflight-digest.md): the same-boot handoff
// re-pins preflight.json's node-agent artifact to the target helper's release.
// The version 1 digest hashed that pin literally, so ValidateCheckpointTransitionDiff
// (which requires the digest to be equal) refused every W4-shaped pair. The
// version 2 digest binds the pin relative to the running helper: a self pin
// is a fixed marker, every other pin is literal. These tests compose the real
// W4 bytes with the helper's digest and the unchanged validator.
//
// TestW4HandoffSelfRepinPassesTransitionDiff is #583's known-defect
// reproduction (TestKnownDefectW4HandoffPreflightRepinRefusesTransitionDiff)
// with the fix applied as #583 prescribed: it passes A2 for the source config
// and B2 for the target to preflightPolicy, requires equal digests, and has no
// knownDefect skip (SHAPEBOX_KNOWN_DEFECTS no longer affects it).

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
	s := installer.Snapshot{Status: "PreflightPassed", ClockSynchronized: true, Systemd: true, KVMAccessible: true, CPUVirtualization: true, Filesystem: "xfs", MachineIDHash: strings.Repeat("7", 64), MountID: "62", DataDevice: 1793, DataInode: 128, DataDir: c.DataDir, MemoryAvailableBytes: 8 << 30, DiskAvailableBytes: 64 << 30, CgroupControllers: []string{"cpu", "memory", "pids", "io"}, OSID: "ubuntu", OSVersion: "24.04", Architecture: "amd64", Kernel: "6.8.0-88-generic"}
	// Observe records each pinned artifact it hashed (safePath: no symlink in
	// any component, a regular file); a passed snapshot has every pin's digest.
	for _, a := range c.Artifacts {
		s.Artifacts = append(s.Artifacts, installer.ArtifactObservation{Kind: a.Kind, Path: a.Path, SHA256: a.SHA256, SizeBytes: 1})
	}
	return s
}

func w4Envelope(helper string) *hostruntime.ResourceEnvelope {
	e := hostruntime.ResourceEnvelope{Version: 1, Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 64 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 128 << 20, RuntimeBudgetBytes: 3 << 30}}, HostTotalBytes: 8 << 30, Fleet: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}, QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}, NodeExecutableSHA256: helper}
	for _, path := range []string{"/", "/system.slice", "/system.slice/shapebox-helper.service", "/system.slice/shapebox-helper.service/persistent", "/system.slice/shapebox-helper.service/smoke", "/system.slice/shapebox-helper.service/supervisor", "/system.slice/shapebox-node.service"} {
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

// preflightPolicyV1 is the version 1 preimage, frozen as REV_S2 (49a1a075)
// shipped it: every artifact pin hashed literally. Every capture the A2 helper
// wrote on lab02 binds a digest of this form. It exists only to prove that the
// version 2 digest never equals it.
func preflightPolicyV1(t *testing.T, c installer.Config, s installer.Snapshot) string {
	t.Helper()
	controllers := append([]string(nil), s.CgroupControllers...)
	sort.Strings(controllers)
	policy := struct {
		Version       int              `json:"version"`
		Config        installer.Config `json:"config"`
		MachineIDHash string           `json:"machine_id_hash"`
		OSID          string           `json:"os_id"`
		OSVersion     string           `json:"os_version"`
		Architecture  string           `json:"architecture"`
		Kernel        string           `json:"kernel"`
		Filesystem    string           `json:"filesystem"`
		MountID       string           `json:"mount_id"`
		DataDevice    uint64           `json:"data_device"`
		DataInode     uint64           `json:"data_inode"`
		Controllers   []string         `json:"controllers"`
	}{1, c, s.MachineIDHash, s.OSID, s.OSVersion, s.Architecture, s.Kernel, s.Filesystem, s.MountID, s.DataDevice, s.DataInode, controllers}
	b, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// The version 1 digests #583 computed for the W4 A2 and B2 configs with this
// snapshot (docs/m5-transition-preflight-digest.md §2.2: d0b945bf…, 46c4e86a…),
// and the version 2 digest of both. Each preimage was recomputed independently
// (Python json, compact separators, same field order) from the documented
// preimage shape; a change to either preimage breaks these values.
const (
	w4SourceDigestV1 = "d0b945bf03e4d101921781b3929ec63eac24b6d374a7291c3fe56b3046470b94"
	w4TargetDigestV1 = "46c4e86ac9989f55eaeeedbd534c30787995081dafda65f1b9f310806b1fdc9c"
	w4SelfDigestV2   = "c242fd58b8bd387fa4056a02a1c48b560dce27f5fc757e1b5db5f2fd1923e804"
	// The A2 config observed under B2 (a stale pin, "literal"), and a config
	// with only a firecracker pin ("none"), recomputed the same way. The
	// literal value binds the A2 pin's path; since the on-host rename (rename
	// slice R8) that is the live /opt/shapebox-services release, so it was
	// re-measured (4ffe87a6… for the recorded pre-rename path).
	w4StaleDigestV2   = "a6516394cefaa32298290deadd2b2299afea20adb57598f9becfabd5213db15b"
	w4NoAgentDigestV2 = "3a7a19eb4d1ceec36798832c405948b1e3e473e17970f6bc6af80bd1a81724ec"
)

// w4Configs are the W4 A2 and B2 preflight configs. recordedSource and
// recordedTarget are the lab02 files as recorded (pre-rename paths; the
// version 1 references bind them). source and target are the same configs
// translated to the live layout (rename slice R8): the node-agent pin is the
// running helper's own release under the renamed service root, the only
// field the version 2 digest resolves against the live product. Everything
// else is as recorded.
type w4Configs struct {
	source, target                 installer.Config
	recordedSource, recordedTarget installer.Config
}

func w4HandoffConfigs(t *testing.T) w4Configs {
	t.Helper()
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
	live := func(c installer.Config) installer.Config {
		c.Artifacts = append([]installer.Artifact(nil), c.Artifacts...)
		c.Artifacts[0].Path = installer.SelfNodeAgentPath(c.Artifacts[0].SHA256)
		return c
	}
	return w4Configs{live(source), live(target), source, target}
}

func w4Digest(t *testing.T, c installer.Config, helper string) string {
	t.Helper()
	d, err := preflightPolicy(c, w4PassedSnapshot(c), helper)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func w4Policy(t *testing.T, source, target string) hostruntime.CheckpointTransitionPolicy {
	t.Helper()
	p := w5Policy(t)
	p.SourceHelperSHA256, p.TargetHelperSHA256 = source, target
	return p
}

// TestW4HandoffSelfRepinPassesTransitionDiff composes the real W4 preflight
// bytes, the handoff's rewrite rule, the helper's own config load and digest,
// the W5 approved policy and the transition diff validator that the helper
// (I.2), the node CLI, the CP (I.3) and the launch command all call. It was
// the #583 known-defect reproduction; with the version 2 digest it passes.
func TestW4HandoffSelfRepinPassesTransitionDiff(t *testing.T) {
	cfg := w4HandoffConfigs(t)
	if v1 := preflightPolicyV1(t, cfg.recordedSource, w4PassedSnapshot(cfg.recordedSource)); v1 != w4SourceDigestV1 {
		t.Fatalf("frozen version 1 reference drifted: %s", v1)
	}
	if v1 := preflightPolicyV1(t, cfg.recordedTarget, w4PassedSnapshot(cfg.recordedTarget)); v1 != w4TargetDigestV1 {
		t.Fatalf("frozen version 1 reference drifted: %s", v1)
	}
	sourceDigest := w4Digest(t, cfg.source, w4HelperA2)
	targetDigest := w4Digest(t, cfg.target, w4HelperB2)
	if sourceDigest != w4SelfDigestV2 {
		t.Fatalf("version 2 preimage drifted: %s", sourceDigest)
	}
	if sourceDigest != targetDigest {
		t.Fatalf("self re-pin A2->B2 changed the preflight digest: %s != %s", sourceDigest, targetDigest)
	}
	p := w5Policy(t)
	e := w4Evidence(p, w4Environment(w4HelperA2, 90129, sourceDigest), w4Environment(w4HelperB2, 102477, targetDigest))
	if !e.Valid() {
		t.Fatal("invalid W4-shaped evidence")
	}
	if err := hostruntime.ValidateCheckpointTransitionDiff(p, e); err != nil {
		t.Fatalf("W4 handoff pair refused: %v", err)
	}
}

// A pin that is not the running helper's own release (the handoff did not
// re-pin, or pinned a foreign release) still changes the digest, so the
// unchanged validator still refuses it.
func TestW4StaleOrForeignPreflightPinStillRefused(t *testing.T) {
	cfg := w4HandoffConfigs(t)
	p := w5Policy(t)
	sourceDigest := w4Digest(t, cfg.source, w4HelperA2)
	foreign := strings.Repeat("f0", 32)
	foreignCfg := cfg.source
	foreignCfg.Artifacts = []installer.Artifact{{Kind: "node-agent", Path: installer.SelfNodeAgentPath(foreign), SHA256: foreign}}
	cases := map[string]installer.Config{
		"stale: target still pins the source release": cfg.source,
		"foreign: target pins a third release":        foreignCfg,
	}
	for name, target := range cases {
		t.Run(name, func(t *testing.T) {
			targetDigest := w4Digest(t, target, w4HelperB2)
			if targetDigest == sourceDigest {
				t.Fatal("a non-self pin kept the digest")
			}
			e := w4Evidence(p, w4Environment(w4HelperA2, 90129, sourceDigest), w4Environment(w4HelperB2, 102477, targetDigest))
			if err := hostruntime.ValidateCheckpointTransitionDiff(p, e); !errors.Is(err, hostruntime.ErrCheckpointTransition) {
				t.Fatalf("non-self pin accepted: %v", err)
			}
		})
	}
	// The same literal pin on both sides is "preflight unchanged" (the (c)
	// contract): it keeps the digest, because nothing in the preflight moved.
	if w4Digest(t, foreignCfg, w4HelperA2) != w4Digest(t, foreignCfg, w4HelperB2) {
		t.Fatal("a literal pin depends on the running helper")
	}
}

// A self re-pin A->B hides nothing about the helper: HelperSHA256 (and the
// generation hashes) still change, and only the policy's exact pair passes.
func TestW4SelfRepinHelperChangeStaysGatedByPolicyPair(t *testing.T) {
	cfg := w4HandoffConfigs(t)
	digest := w4Digest(t, cfg.source, w4HelperA2)
	if w4Digest(t, cfg.target, w4HelperB2) != digest {
		t.Fatal("self re-pin changed the digest")
	}
	source, target := w4Environment(w4HelperA2, 90129, digest), w4Environment(w4HelperB2, 102477, digest)
	if source.Qualification.HelperSHA256 == target.Qualification.HelperSHA256 || w4GenerationHash(source.Qualification) == w4GenerationHash(target.Qualification) || w4GenerationHash(source.Root) == w4GenerationHash(target.Root) {
		t.Fatal("the helper change is not visible in the generations")
	}
	other := strings.Repeat("d4", 32)
	refused := map[string]struct {
		policy         hostruntime.CheckpointTransitionPolicy
		source, target hostruntime.CheckpointTransitionEnvironment
	}{
		"policy targets another helper":    {w4Policy(t, w4HelperA2, other), source, target},
		"policy from another helper":       {w4Policy(t, other, w4HelperB2), source, target},
		"policy pair reversed":             {w4Policy(t, w4HelperB2, w4HelperA2), source, target},
		"target runs a third self release": {w5Policy(t), source, w4Environment(other, 102477, digest)},
		"target still runs the source":     {w5Policy(t), source, w4Environment(w4HelperA2, 102477, digest)},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			e := w4Evidence(tc.policy, tc.source, tc.target)
			if err := hostruntime.ValidateCheckpointTransitionDiff(tc.policy, e); !errors.Is(err, hostruntime.ErrCheckpointTransition) {
				t.Fatalf("helper change outside the exact policy pair accepted: %v", err)
			}
		})
	}
	// A third helper's self re-pin has the same digest too: only the policy
	// pair, never the digest, decides which helper may take over.
	if w4Digest(t, installer.Config{DataDir: cfg.source.DataDir, Artifacts: []installer.Artifact{{Kind: "node-agent", Path: installer.SelfNodeAgentPath(other), SHA256: other}}, MinMemoryBytes: cfg.source.MinMemoryBytes, MinDiskBytes: cfg.source.MinDiskBytes, NodeConfigFile: cfg.source.NodeConfigFile}, other) != digest {
		t.Fatal("self marker depends on which helper is running")
	}
}

// A capture written by a version 1 helper (every A2 capture on lab02) never
// compares equal to a version 2 digest of the same configuration.
func TestPreflightDigestVersion1And2NeverCompare(t *testing.T) {
	cfg := w4HandoffConfigs(t)
	p := w5Policy(t)
	foreign := strings.Repeat("f0", 32)
	noAgent := cfg.source
	noAgent.Artifacts = []installer.Artifact{{Kind: "firecracker", Path: "/opt/firecracker/firecracker", SHA256: foreign}}
	for name, tc := range map[string]struct {
		c      installer.Config
		helper string
	}{"self pin": {cfg.source, w4HelperA2}, "literal pin": {cfg.source, w4HelperB2}, "no node-agent pin": {noAgent, w4HelperA2}} {
		t.Run(name, func(t *testing.T) {
			if preflightPolicyV1(t, tc.c, w4PassedSnapshot(tc.c)) == w4Digest(t, tc.c, tc.helper) {
				t.Fatal("version 1 and version 2 digests compare equal")
			}
		})
	}
	if got := w4Digest(t, cfg.source, w4HelperB2); got != w4StaleDigestV2 {
		t.Fatalf("version 2 literal preimage drifted: %s", got)
	}
	if got := w4Digest(t, noAgent, w4HelperA2); got != w4NoAgentDigestV2 {
		t.Fatalf("version 2 no-pin preimage drifted: %s", got)
	}
	v1Source := preflightPolicyV1(t, cfg.recordedSource, w4PassedSnapshot(cfg.recordedSource))
	v2Target := w4Digest(t, cfg.target, w4HelperB2)
	e := w4Evidence(p, w4Environment(w4HelperA2, 90129, v1Source), w4Environment(w4HelperB2, 102477, v2Target))
	if err := hostruntime.ValidateCheckpointTransitionDiff(p, e); !errors.Is(err, hostruntime.ErrCheckpointTransition) {
		t.Fatalf("version 1 source capture paired with a version 2 target: %v", err)
	}
}

// The helper's real observer (server.go) binds the digest to the helper digest
// policyGeneration passes it, never to the config's own pin: the W4 source
// config is the self pin under A2 and a stale literal pin under B2.
func TestHelperPreflightObserverBindsTheGenerationHelper(t *testing.T) {
	cfg := w4HandoffConfigs(t)
	var observed []installer.Config
	var validated []installer.Snapshot
	observe := func(_ context.Context, c installer.Config) (installer.Snapshot, error) {
		observed = append(observed, c)
		return w4PassedSnapshot(c), nil
	}
	workspace := func(s installer.Snapshot) error {
		validated = append(validated, s)
		return nil
	}
	policy := helperPreflightObserver(cfg.source, observe, workspace)
	for _, tc := range []struct{ helper, want string }{{w4HelperA2, w4SelfDigestV2}, {w4HelperB2, w4StaleDigestV2}} {
		if got, err := policy(context.Background(), tc.helper); err != nil || got != tc.want {
			t.Fatalf("observer under helper %s: %s %v, want %s", tc.helper[:8], got, err, tc.want)
		}
	}
	if got, err := helperPreflightObserver(cfg.target, observe, workspace)(context.Background(), w4HelperB2); err != nil || got != w4SelfDigestV2 {
		t.Fatal("target self pin under B2", got, err)
	}
	if len(observed) != 3 || !reflect.DeepEqual(observed[0], cfg.source) || len(validated) != 3 || !reflect.DeepEqual(validated[0], w4PassedSnapshot(cfg.source)) {
		t.Fatal("observer did not observe and validate the configured preflight", len(observed), len(validated))
	}
	if _, err := policy(context.Background(), ""); err == nil {
		t.Fatal("observer accepted a missing helper digest")
	}
	failure := errors.New("injected")
	if got, err := helperPreflightObserver(cfg.source, func(context.Context, installer.Config) (installer.Snapshot, error) {
		return installer.Snapshot{}, failure
	}, workspace)(context.Background(), w4HelperA2); !errors.Is(err, failure) || got != "" {
		t.Fatal("observation failure not returned", got, err)
	}
	if got, err := helperPreflightObserver(cfg.source, observe, func(installer.Snapshot) error { return failure })(context.Background(), w4HelperA2); !errors.Is(err, failure) || got != "" {
		t.Fatal("workspace failure not returned", got, err)
	}
}
