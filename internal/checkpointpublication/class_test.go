package checkpointpublication

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/networkprofile"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func classFixtureHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func classFixtureManifest() checkpoint.Manifest {
	id := strings.Repeat("a", 32)
	hash := classFixtureHash
	shape := runtimeprofile.Legacy()
	return checkpoint.Manifest{
		Kind: "execution", Durability: "local-only", SnapshotType: "full", Version: 1,
		CheckpointID: id, CreatedAt: time.Unix(1_800_000_000, 0).UTC(), Resources: shape,
		Source: checkpoint.Source{
			DiskOwnerOperationID: id, ArtifactPolicyID: "policy", NetworkMode: "isolated_no_nic",
			ProjectID: id, MachineID: id, Generation: 1, AssignmentID: id, AssignmentEpoch: 1,
			NodeID: "node-1", NodeGenerationSHA256: hash("generation"),
			StartOperationID: id, StartCommandSHA256: hash("start"),
			SuspendOperationID: strings.Repeat("b", 32), SuspendCommandSHA256: hash("suspend"),
			ProfileSHA256: hash("profile"), RuntimeProfileSHA256: shape.SHA256(),
			KernelSHA256: hash("kernel"), RootFSSHA256: hash("root"), DataDiskSHA256: hash("data"),
			FirecrackerSHA256: hash("firecracker"), JailerSHA256: hash("jailer"),
			GuestBootID: "12345678-1234-1234-1234-123456789abc",
		},
		Compatibility: checkpoint.Compatibility{
			Architecture: "amd64", HostID: "host-1", HostBootID: "12345678-1234-1234-1234-123456789abd",
			HostKernel: "6.8.0 test", CPUFingerprintSHA256: hash("cpu"), MicrocodeFingerprintSHA256: hash("microcode"),
			FirecrackerVersion: "v1.12.0", JailerVersion: "v1.12.1", DeviceLayoutSHA256: hash("layout"),
		},
		Artifacts: checkpoint.Artifacts{
			Root:   checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash("root-image")},
			Data:   checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash("data-image")},
			Memory: checkpoint.Artifact{Bytes: shape.MemoryMiB << 20, SHA256: hash("memory")},
			State:  checkpoint.Artifact{Bytes: 4096, SHA256: hash("state")},
		},
	}
}

func TestClassTuple(t *testing.T) {
	m := classFixtureManifest()
	kvm := classFixtureHash("platform")
	base, err := ClassFor(m, kvm)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(base)
	if err != nil || base.SHA256() != classFixtureHash("checkpoint-class-v1\x00"+string(raw)) {
		t.Fatal("class domain or encoding", err)
	}
	if got := base.SHA256(); got != "9b5b5020898d7a1567d665cd69b87d3b6ec163aef5c9b10759ac24380b54a265" {
		t.Errorf("class v1 digest changed: %s", got)
	}
	diff := classFixtureHash("changed")
	for name, mutate := range map[string]func(*checkpoint.Manifest){
		"architecture":        func(m *checkpoint.Manifest) { m.Compatibility.Architecture = "arm64" },
		"host kernel":         func(m *checkpoint.Manifest) { m.Compatibility.HostKernel += " updated" },
		"cpu":                 func(m *checkpoint.Manifest) { m.Compatibility.CPUFingerprintSHA256 = diff },
		"microcode":           func(m *checkpoint.Manifest) { m.Compatibility.MicrocodeFingerprintSHA256 = diff },
		"firecracker version": func(m *checkpoint.Manifest) { m.Compatibility.FirecrackerVersion = "v1.13.0" },
		"jailer version":      func(m *checkpoint.Manifest) { m.Compatibility.JailerVersion = "v1.13.0" },
		"firecracker hash":    func(m *checkpoint.Manifest) { m.Source.FirecrackerSHA256 = diff },
		"jailer hash":         func(m *checkpoint.Manifest) { m.Source.JailerSHA256 = diff },
		"device layout":       func(m *checkpoint.Manifest) { m.Compatibility.DeviceLayoutSHA256 = diff },
		"guest kernel":        func(m *checkpoint.Manifest) { m.Source.KernelSHA256 = diff },
		"guest root":          func(m *checkpoint.Manifest) { m.Source.RootFSSHA256 = diff },
		"guest data":          func(m *checkpoint.Manifest) { m.Source.DataDiskSHA256 = diff },
		"guest initrd":        func(m *checkpoint.Manifest) { m.Source.InitrdSHA256 = diff },
		"profile":             func(m *checkpoint.Manifest) { m.Source.ProfileSHA256 = diff },
		"resources and runtime profile": func(m *checkpoint.Manifest) {
			m.Resources.VCPUs++
			m.Source.RuntimeProfileSHA256 = m.Resources.SHA256()
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := m
			mutate(&changed)
			got, err := ClassFor(changed, kvm)
			if err != nil || got == base || got.SHA256() == "" || got.SHA256() == base.SHA256() {
				t.Fatal("valid tuple change did not change digest", err)
			}
		})
	}
	if other, err := ClassFor(m, diff); err != nil || other.KVMPlatformSHA256 != diff || other.SHA256() == base.SHA256() {
		t.Fatal("KVM platform not bound", err)
	}
	m.Compatibility.HostID = "host-2"
	m.Compatibility.HostBootID = "12345678-1234-1234-1234-123456789abe"
	m.Source.NodeID = "node-2"
	m.Source.NodeGenerationSHA256 = diff
	if other, err := ClassFor(m, kvm); err != nil || other != base || other.SHA256() != base.SHA256() {
		t.Fatal("class bound to instance identity", err)
	}
}

func TestClassRefusesUnknownPlatformOrUnsupportedManifest(t *testing.T) {
	m := classFixtureManifest()
	check := func(m checkpoint.Manifest, platform string) {
		t.Helper()
		if got, err := ClassFor(m, platform); err == nil || got != (Class{}) || got.SHA256() != "" {
			t.Fatal("returned a class for unsupported inputs", err)
		}
	}
	for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("g", 64), strings.Repeat("1", 63), strings.Repeat("2", 65)} {
		check(m, bad)
	}
	kvm := classFixtureHash("platform")
	bad := m
	bad.Source.RuntimeProfileSHA256 = classFixtureHash("mismatch")
	check(bad, kvm)
	bad = m
	bad.Resources.VCPUs++
	check(bad, kvm)
	m.Source.NetworkMode = "restricted_ipv4_egress"
	m.Network = &checkpoint.NetworkSnapshot{
		AgentEpoch: strings.Repeat("f", 32), IfIndex: 2,
		Config: networkprofile.NetworkConfig{Slot: 1, GuestCIDR: "10.252.0.6/30", Gateway: "10.252.0.5",
			MAC: "06:00:fc:00:01:02", GatewayMAC: "02:00:00:00:00:01"},
	}
	if !m.Valid() {
		t.Fatal("restricted network fixture must be a valid local checkpoint")
	}
	check(m, kvm)
}
