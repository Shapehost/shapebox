package machines

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func sealRestartReceipt(t *testing.T, r *hostruntime.Receipt) ([]byte, string) {
	t.Helper()
	raw, e := json.Marshal(r.HostGeneration)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	r.GenerationSHA256 = hex.EncodeToString(sum[:])
	r.ProfileSHA256 = r.HostGeneration.ProfileSHA256
	raw, e = json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	sum = sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}
func restartReceiptFixture(t *testing.T) hostruntime.Receipt {
	t.Helper()
	h := strings.Repeat("a", 64)
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	artifacts := &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: h, Firecracker: h, Jailer: h, Kernel: h, RootFS: h, DataDisk: h}
	g := &hostruntime.HostGeneration{Version: 1, BootID: boot, MachineIDHash: h, Architecture: "amd64", Kernel: "test-kernel", CPUIdentitySHA256: h, HelperSHA256: h, ProfileSHA256: h, WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3, CgroupDevice: 4, CgroupInode: 5, Artifacts: artifacts, PreflightPolicySHA256: h}
	network := &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}}
	storage := &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}
	r := hostruntime.Receipt{HostGeneration: g, Version: 2, Scope: "linux_smoke_only", OperationID: strings.Repeat("a", 32), StartedAt: time.Now().UTC().Add(-time.Minute), CompletedAt: time.Now().UTC(), Success: true, Evidence: hostruntime.Evidence{Storage: storage, Network: network, GuestReady: true, BlockProbeVerified: true, CleanupVerified: true, VMState: "Running", GuestBootID: boot, RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}}}
	sealRestartReceipt(t, &r)
	if !r.ValidQualificationEvidence() {
		t.Fatal("invalid qualification fixture")
	}
	return r
}
func TestRestartGenerationOnlyDelegatedInodeMayChange(t *testing.T) {
	before := *restartReceiptFixture(t).HostGeneration
	next := before
	next.CgroupInode++
	if !restartCgroupInodeCompatible(before, next) {
		t.Fatal("inode-only replacement refused")
	}
	changes := map[string]func(*hostruntime.HostGeneration){
		"boot":             func(g *hostruntime.HostGeneration) { g.BootID = "11234567-89ab-cdef-0123-456789abcdef" },
		"machine":          func(g *hostruntime.HostGeneration) { g.MachineIDHash = strings.Repeat("b", 64) },
		"kernel":           func(g *hostruntime.HostGeneration) { g.Kernel += "changed" },
		"cpu":              func(g *hostruntime.HostGeneration) { g.CPUIdentitySHA256 = strings.Repeat("b", 64) },
		"helper":           func(g *hostruntime.HostGeneration) { g.HelperSHA256 = strings.Repeat("b", 64) },
		"profile":          func(g *hostruntime.HostGeneration) { g.ProfileSHA256 = strings.Repeat("b", 64) },
		"policy":           func(g *hostruntime.HostGeneration) { g.PreflightPolicySHA256 = strings.Repeat("b", 64) },
		"workspace_inode":  func(g *hostruntime.HostGeneration) { g.WorkspaceInode++ },
		"workspace_device": func(g *hostruntime.HostGeneration) { g.WorkspaceDevice++ },
		"filesystem":       func(g *hostruntime.HostGeneration) { g.FilesystemType++ },
		"cgroup_device":    func(g *hostruntime.HostGeneration) { g.CgroupDevice++ },
		"absent_inode":     func(g *hostruntime.HostGeneration) { g.CgroupInode = 0 },
		"same_inode":       func(g *hostruntime.HostGeneration) { g.CgroupInode = before.CgroupInode },
		"artifacts": func(g *hostruntime.HostGeneration) {
			copy := *g.Artifacts
			copy.RootFS = strings.Repeat("b", 64)
			g.Artifacts = &copy
		},
		"explicit_shape": func(g *hostruntime.HostGeneration) {
			shape := runtimeprofile.Legacy()
			g.RuntimeProfile = &shape
			g.RuntimeProfileSHA256 = shape.SHA256()
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			bad := next
			change(&bad)
			if restartCgroupInodeCompatible(before, bad) {
				t.Fatal("incompatible generation accepted")
			}
		})
	}
}
func TestRestartQualificationRequiresStrictCompleteHashBoundReceipt(t *testing.T) {
	r := restartReceiptFixture(t)
	raw, digest := sealRestartReceipt(t, &r)
	if _, e := restartQualificationGeneration(raw, digest, r.GenerationSHA256, r.OperationID); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		raw                []byte
		digest, generation string
	}{
		{raw, strings.Repeat("f", 64), r.GenerationSHA256},
		{raw, digest, strings.Repeat("f", 64)},
		{append(append([]byte{}, raw...), []byte("{}")...), digest, r.GenerationSHA256},
		{[]byte(strings.Replace(string(raw), `"version":2`, `"unexpected":1,"version":2`, 1)), digest, r.GenerationSHA256},
	} {
		if _, e := restartQualificationGeneration(tc.raw, tc.digest, tc.generation, r.OperationID); e == nil {
			t.Fatal("invalid qualification accepted")
		}
	}
	r.Evidence.CleanupVerified = false
	raw, digest = sealRestartReceipt(t, &r)
	if _, e := restartQualificationGeneration(raw, digest, r.GenerationSHA256, r.OperationID); e == nil {
		t.Fatal("incomplete receipt accepted")
	}
}

// TestRestartPriorGenerationOneRule (docs/qualification-anchor-retention.md
// §1.2, §5 item 4): a prior generation's stored host_generation, live or
// compacted, is honoured only if it decodes strictly, hashes to the recorded
// generation and passes today's host-generation predicate. The prior
// receipt's smoke evidence is not re-checked, so a receipt that fails today's
// smoke predicate still passes its integrity checks.
func TestRestartPriorGenerationOneRule(t *testing.T) {
	r := restartReceiptFixture(t)
	g := *r.HostGeneration
	raw, e := json.Marshal(g)
	if e != nil {
		t.Fatal(e)
	}
	got, e := restartPriorHostGeneration(raw, r.GenerationSHA256)
	if e != nil || got.SHA256() != r.GenerationSHA256 {
		t.Fatal("valid prior generation refused", e)
	}
	seal := func(g hostruntime.HostGeneration) ([]byte, string) {
		b, e := json.Marshal(g)
		if e != nil {
			t.Fatal(e)
		}
		return b, g.SHA256()
	}
	for name, tc := range map[string]func() ([]byte, string){
		"hash_mismatch": func() ([]byte, string) { return raw, strings.Repeat("f", 64) },
		"unknown_field": func() ([]byte, string) {
			return []byte(strings.Replace(string(raw), `"version":1`, `"unexpected":1,"version":1`, 1)), r.GenerationSHA256
		},
		"trailing_value": func() ([]byte, string) { return append(append([]byte{}, raw...), []byte("{}")...), r.GenerationSHA256 },
		"empty":          func() ([]byte, string) { return nil, r.GenerationSHA256 },
		"null":           func() ([]byte, string) { return []byte("null"), r.GenerationSHA256 },
		"oversized": func() ([]byte, string) {
			return append(append([]byte{}, raw...), []byte(strings.Repeat(" ", 65536))...), r.GenerationSHA256
		},
		"no_preflight_digest": func() ([]byte, string) {
			bad := g
			bad.PreflightPolicySHA256 = ""
			return seal(bad)
		},
		"no_artifacts": func() ([]byte, string) {
			bad := g
			bad.Artifacts = nil
			return seal(bad)
		},
		"not_amd64": func() ([]byte, string) {
			bad := g
			bad.Architecture = "arm64"
			return seal(bad)
		},
		"invalid_generation": func() ([]byte, string) {
			bad := g
			bad.BootID = "not-a-boot-id"
			return seal(bad)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, generation := tc()
			if _, e := restartPriorHostGeneration(b, generation); e == nil {
				t.Fatal("prior generation accepted")
			}
		})
	}
	// Integrity of a live receipt: strict decode, operation ID, generation and
	// receipt hash. No smoke predicate.
	receipt, digest := sealRestartReceipt(t, &r)
	if e := restartReceiptIntegrity(receipt, digest, r.GenerationSHA256, r.OperationID); e != nil {
		t.Fatal(e)
	}
	smoke := r
	smoke.Evidence.CleanupVerified = false
	smoke.Evidence.SeccompMode = 0
	smokeRaw, smokeDigest := sealRestartReceipt(t, &smoke)
	if smoke.ValidQualificationEvidence() {
		t.Fatal("fixture still passes the smoke predicate")
	}
	if e := restartReceiptIntegrity(smokeRaw, smokeDigest, smoke.GenerationSHA256, smoke.OperationID); e != nil {
		t.Fatal("integrity applied the smoke predicate", e)
	}
	for name, tc := range map[string]struct {
		raw                    []byte
		digest, generation, id string
	}{
		"digest":        {receipt, strings.Repeat("f", 64), r.GenerationSHA256, r.OperationID},
		"generation":    {receipt, digest, strings.Repeat("f", 64), r.OperationID},
		"operation":     {receipt, digest, r.GenerationSHA256, strings.Repeat("b", 32)},
		"unknown_field": {[]byte(strings.Replace(string(receipt), `"version":2`, `"unexpected":1,"version":2`, 1)), digest, r.GenerationSHA256, r.OperationID},
		"trailing":      {append(append([]byte{}, receipt...), []byte("{}")...), digest, r.GenerationSHA256, r.OperationID},
		"empty":         {nil, digest, r.GenerationSHA256, r.OperationID},
	} {
		t.Run("integrity_"+name, func(t *testing.T) {
			if e := restartReceiptIntegrity(tc.raw, tc.digest, tc.generation, tc.id); e == nil {
				t.Fatal("receipt integrity accepted")
			}
		})
	}
}
