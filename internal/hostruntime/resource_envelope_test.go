package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func envelopeFixture() ResourceEnvelope {
	r := ResourceEnvelope{Version: 1, Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 64 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 128 << 20, RuntimeBudgetBytes: 3 << 30}}, HostTotalBytes: 8 << 30, Fleet: FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}, QualificationReserve: &QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}, NodeExecutableSHA256: strings.Repeat("a", 64)}
	for _, path := range resourceCgroupPaths {
		r.Cgroups = append(r.Cgroups, ResourceCgroup{path, "max", "max"})
	}
	r.Cgroups[6].MemoryMax = strconv.FormatUint(r.Policy.Node.MemoryMaxBytes, 10)
	r.Cgroups[6].MemorySwapMax = "0"
	return r
}
func TestResourceEnvelopeCapacityAndAncestors(t *testing.T) {
	r := envelopeFixture()
	if !r.Valid() || !r.AllowsCapacity(2, 1536, 3072) {
		t.Fatal("valid envelope refused")
	}
	for _, c := range [][3]int64{{3, 1536, 3072}, {2, 1537, 3072}, {2, 1536, 3073}, {0, 1, 1}, {1, -1, 1}} {
		if r.AllowsCapacity(c[0], c[1], c[2]) {
			t.Fatal("capacity escapes initialized fleet", c)
		}
	}
	for name, mutate := range map[string]func(*ResourceEnvelope){"total": func(r *ResourceEnvelope) { r.HostTotalBytes = 1 << 30 }, "overflow": func(r *ResourceEnvelope) { r.Policy.Host.RuntimeBudgetBytes = ^uint64(0) }, "TplusQ": func(r *ResourceEnvelope) { r.Policy.Host.RuntimeBudgetBytes = 2 << 30 }, "shared": func(r *ResourceEnvelope) { r.Cgroups[1].MemoryMax = "4294967296" }, "helper": func(r *ResourceEnvelope) { r.Cgroups[2].MemoryMax = strconv.FormatUint((3<<30)+(256<<20)-1, 10) }, "tenant": func(r *ResourceEnvelope) { r.Cgroups[3].MemoryMax = strconv.Itoa((1536 << 20) - 1) }, "qualification": func(r *ResourceEnvelope) { r.Cgroups[4].MemoryMax = strconv.Itoa((768 << 20) - 1) }, "supervisor": func(r *ResourceEnvelope) { r.Cgroups[5].MemoryMax = strconv.Itoa((256 << 20) - 1) }, "node": func(r *ResourceEnvelope) { r.Cgroups[6].MemoryMax = "max" }, "swap": func(r *ResourceEnvelope) { r.Cgroups[6].MemorySwapMax = "1" }, "duplicate": func(r *ResourceEnvelope) { r.Cgroups[2].Path = r.Cgroups[1].Path }, "root": func(r *ResourceEnvelope) { r.Cgroups[0].MemoryMax = "100" }} {
		t.Run(name, func(t *testing.T) {
			r := envelopeFixture()
			mutate(&r)
			if r.Valid() {
				t.Fatal("invalid envelope accepted")
			}
		})
	}
	r.Policy.Host.RuntimeBudgetBytes = uint64(r.Fleet.MemoryMiB+r.QualificationReserve.MemoryMiB) << 20
	if !r.Valid() {
		t.Fatal("qualification was counted twice")
	}
}
func TestResourceEnvelopeFreshBracketAndRestartStableHash(t *testing.T) {
	r := envelopeFixture()
	cfg := resourceEnvelopeConfig{r.Policy, r.Fleet, r.QualificationReserve}
	a := resourceRead{Node: resourceProcessIdentity{PID: 123, Start: "1", ExecutableDevice: 2, ExecutableInode: 3}, CgroupIdentities: [][2]uint64{{4, 5}}, Cgroups: r.Cgroups, HostTotal: r.HostTotalBytes}
	observe := func(v resourceRead) (*ResourceEnvelope, error) {
		return checkedResourceEnvelope(context.Background(), cfg, r.NodeExecutableSHA256, func(context.Context) (resourceRead, error) { return v, nil })
	}
	old, e := observe(a)
	if e != nil {
		t.Fatal(e)
	}
	a.Node.PID = 124
	a.Node.Start = "2"
	a.CgroupIdentities[0][1] = 6
	fresh, e := observe(a)
	if e != nil || !reflect.DeepEqual(old, fresh) {
		t.Fatal("transient identity entered envelope", e)
	}
	first := true
	_, e = checkedResourceEnvelope(context.Background(), cfg, r.NodeExecutableSHA256, func(context.Context) (resourceRead, error) {
		v := a
		if first {
			first = false
		} else {
			v.Node.Start = "3"
		}
		return v, nil
	})
	if e == nil {
		t.Fatal("node changed within observation accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e = checkedResourceEnvelope(ctx, cfg, r.NodeExecutableSHA256, func(context.Context) (resourceRead, error) { return a, nil })
	if !errors.Is(e, context.Canceled) {
		t.Fatal("cancellation lost", e)
	}
	b, _ := json.Marshal(old)
	if strings.Contains(string(b), "pid") || strings.Contains(string(b), "inode") {
		t.Fatal("transient identity leaked")
	}
	hash := old.PolicySHA256()
	old.HostTotalBytes++
	if old.PolicySHA256() != hash {
		t.Fatal("host total entered policy-only hash")
	}
	old.Policy.Host.HelperReserveBytes++
	if old.PolicySHA256() == hash {
		t.Fatal("policy drift not hashed")
	}
}
func TestResourceEnvelopeNilQualificationCannotRunSmoke(t *testing.T) {
	r := envelopeFixture()
	ctx := WithResourceEnvelope(context.Background(), r.Policy, r.Fleet, nil)
	if resourceQualificationAllowed(ctx) {
		t.Fatal("unbudgeted qualification allowed")
	}
	if !resourceQualificationAllowed(context.Background()) {
		t.Fatal("legacy qualification changed")
	}
	_, e := RunWithPolicy(ctx, Profile{}, strings.Repeat("a", 32), func(context.Context, string) (string, error) {
		t.Fatal("unbudgeted smoke observed policy")
		return "", nil
	})
	if !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
}
func TestResourceEnvelopeLegacyGenerationJSON(t *testing.T) {
	g := HostGeneration{}
	raw, _ := json.Marshal(g)
	if strings.Contains(string(raw), "resource_envelope") {
		t.Fatal("legacy JSON changed")
	}
	expected := `{"version":0,"boot_id":"","machine_id_hash":"","architecture":"","kernel":"","cpu_identity_sha256":"","helper_sha256":"","profile_sha256":"","workspace_device":0,"workspace_inode":0,"filesystem_type":0}`
	if string(raw) != expected {
		t.Fatal("legacy generation bytes drifted", string(raw))
	}
	if g.hash() != "16c31bcd9ec8850ba9f07ad10826ed8ec317fab5ce08587e0005bbf7b24ad317" {
		t.Fatal("legacy hash changed", g.hash())
	}
	g.ResourceEnvelope = &ResourceEnvelope{}
	if g.valid() {
		t.Fatal("invalid envelope accepted")
	}
}

func TestResourceEnvelopeGenerationSemanticHash(t *testing.T) {
	r := envelopeFixture()
	g := HostGeneration{ResourceEnvelope: &r}
	base := g.hash()
	for name, change := range map[string]func(*ResourceEnvelope){
		"limit":  func(r *ResourceEnvelope) { r.Cgroups[1].MemoryMax = "8589934592" },
		"policy": func(r *ResourceEnvelope) { r.Policy.Host.SystemReserveBytes++ },
		"fleet":  func(r *ResourceEnvelope) { r.Fleet.VCPUs++ },
	} {
		t.Run(name, func(t *testing.T) {
			r := envelopeFixture()
			change(&r)
			if (HostGeneration{ResourceEnvelope: &r}).hash() == base {
				t.Fatal("semantic change did not change generation")
			}
		})
	}
}
