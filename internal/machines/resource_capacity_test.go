package machines

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

func resourceEnvelopeFixture() *hostruntime.ResourceEnvelope {
	r := &hostruntime.ResourceEnvelope{Version: 1, HostTotalBytes: 16 << 30, Fleet: hostruntime.FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}, QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}, NodeExecutableSHA256: strings.Repeat("a", 64), Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 256 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 2 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 256 << 20, RuntimeBudgetBytes: 8 << 30}}}
	for _, path := range []string{"/", "/system.slice", "/system.slice/agents-cloud-helper.service", "/system.slice/agents-cloud-helper.service/persistent", "/system.slice/agents-cloud-helper.service/smoke", "/system.slice/agents-cloud-helper.service/supervisor", "/system.slice/agents-cloud-node.service"} {
		r.Cgroups = append(r.Cgroups, hostruntime.ResourceCgroup{Path: path, MemoryMax: "max", MemorySwapMax: "max"})
	}
	r.Cgroups[6].MemoryMax = "268435456"
	r.Cgroups[6].MemorySwapMax = "0"
	return r
}
func resourceGenerationFixture(r *hostruntime.ResourceEnvelope) hostruntime.HostGeneration {
	return hostruntime.HostGeneration{Version: 1, BootID: "11111111-1111-1111-1111-111111111111", MachineIDHash: strings.Repeat("1", 64), Architecture: "amd64", Kernel: "test", CPUIdentitySHA256: strings.Repeat("2", 64), HelperSHA256: r.NodeExecutableSHA256, ProfileSHA256: strings.Repeat("7", 64), WorkspaceInode: 1, FilesystemType: 1, PreflightPolicySHA256: strings.Repeat("f", 64), ResourceEnvelope: r}
}
func resourceGenerationBytes(g hostruntime.HostGeneration) ([]byte, string) {
	raw, _ := json.Marshal(g)
	h := sha256.Sum256(raw)
	return raw, hex.EncodeToString(h[:])
}
func TestResourceCapacityLegacyAndExactEnvelope(t *testing.T) {
	c := Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}
	legacy, _ := json.Marshal(c)
	if string(legacy) != `{"vcpus":4,"memory_mib":4096,"disk_mib":4096,"maintenance":false}` {
		t.Fatal("legacy capacity bytes changed")
	}
	if e := validateResourceCapacity(c, nil, "", false); e != nil {
		t.Fatal("legacy bootstrap", e)
	}
	r := resourceEnvelopeFixture()
	raw, generation := resourceGenerationBytes(resourceGenerationFixture(r))
	pin := r.PolicySHA256()
	for _, bound := range []*string{nil, &pin} {
		c.ResourcePolicySHA256 = bound
		if e := validateResourceCapacity(c, raw, generation, true); e != nil {
			t.Fatal("valid envelope", e)
		}
		for _, change := range []func(*Capacity){func(c *Capacity) { c.VCPUs++ }, func(c *Capacity) { c.MemoryMiB++ }, func(c *Capacity) { c.DiskMiB++ }} {
			over := c
			change(&over)
			if !errors.Is(validateResourceCapacity(over, raw, generation, true), ErrNoCapacity) {
				t.Fatal("overcapacity accepted")
			}
		}
	}
	for _, input := range []struct {
		raw        []byte
		generation string
		current    bool
	}{{nil, generation, true}, {[]byte(`{"resource_envelope":null}`), generation, true}, {raw, generation, false}, {raw, strings.Repeat("0", 64), true}} {
		if !errors.Is(validateResourceCapacity(c, input.raw, input.generation, input.current), ErrNoCapacity) {
			t.Fatal("missing/stale evidence accepted")
		}
	}
	wrong := strings.Repeat("0", 64)
	c.ResourcePolicySHA256 = &wrong
	if !errors.Is(validateResourceCapacity(c, raw, generation, true), ErrNoCapacity) {
		t.Fatal("wrong pin accepted")
	}
	for _, body := range []string{`{"vcpus":4}`, `{"vcpus":4,"resource_policy_sha256":null}`} {
		var v Capacity
		if json.Unmarshal([]byte(body), &v) != nil || v.ResourcePolicySHA256 != nil {
			t.Fatal("omission semantics")
		}
	}
	var explicit Capacity
	if json.Unmarshal([]byte(`{"resource_policy_sha256":""}`), &explicit) != nil || explicit.ResourcePolicySHA256 == nil {
		t.Fatal("explicit empty lost")
	}
}
