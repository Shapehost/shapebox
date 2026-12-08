package serviceinstall

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"strings"
	"testing"
)

func TestOptionalMemoryUnit(t *testing.T) {
	p := fixturePlan()
	oldNode, oldHelper := renderUnits(p)
	b, _ := json.Marshal(p.Config)
	if strings.Contains(string(b), "resource_policy") {
		t.Fatal("legacy config changed")
	}
	p.Snapshot.MemoryTotalBytes = 1 << 30
	p.Config.ResourcePolicy = &resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 123456, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1, HelperReserveBytes: 1, NodeReserveBytes: 123456, RuntimeBudgetBytes: 1}}
	n, h := renderUnits(p)
	if h != oldHelper || n != strings.Replace(oldNode, "MemoryDenyWriteExecute=yes", "MemoryDenyWriteExecute=yes\nMemoryMax=123456\nMemorySwapMax=0", 1) {
		t.Fatal("unexpected policy unit changes")
	}
	p.NodeUnit = n
	p.HelperUnit = h
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	p.Config.ResourcePolicy.Node.SwapMaxBytes = 1
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	if ValidatePlan(p) == nil {
		t.Fatal("invalid swap accepted")
	}
}
func TestMemoryEffectiveReadback(t *testing.T) {
	good := "MainPID=123\nControlGroup=" + nodeMemoryCgroup + "\nMemoryMax=123456\nMemorySwapMax=0\n"
	for _, bad := range []string{"", "max", "1"} {
		t.Run("limit-"+bad, func(t *testing.T) {
			read := func(p string) ([]byte, error) {
				if strings.HasSuffix(p, "memory.max") {
					return []byte(bad), nil
				}
				if strings.HasSuffix(p, "memory.swap.max") {
					return []byte("0"), nil
				}
				return []byte("0::" + nodeMemoryCgroup), nil
			}
			if verifyMemoryValues([]byte(good), 123, 123456, read) == nil {
				t.Fatal("wrong effective limit accepted")
			}
		})
	}
	read := func(p string) ([]byte, error) {
		if strings.HasSuffix(p, "memory.max") {
			return []byte("123456\n"), nil
		}
		if strings.HasSuffix(p, "memory.swap.max") {
			return []byte("0\n"), nil
		}
		return []byte("0::" + nodeMemoryCgroup + "\n"), nil
	}
	if e := verifyMemoryValues([]byte(good), 123, 123456, read); e != nil {
		t.Fatal(e)
	}
	for _, b := range []string{good + "MainPID=123\n", strings.Replace(good, "MainPID=123", "MainPID=124", 1), strings.Replace(good, nodeMemoryCgroup, "/foreign", 1), strings.Replace(good, "MemoryMax=123456", "MemoryMax=infinity", 1)} {
		if verifyMemoryValues([]byte(b), 123, 123456, read) == nil {
			t.Fatal("changed unit accepted")
		}
	}
	if verifyMemoryValues([]byte(good), 123, 123456, func(p string) ([]byte, error) {
		if strings.HasPrefix(p, "/proc/") {
			return []byte("0::/foreign"), nil
		}
		return read(p)
	}) == nil {
		t.Fatal("foreign process membership accepted")
	}
}
func TestHostMemoryTotal(t *testing.T) {
	if n, e := memoryTotal([]byte("MemTotal: 1024 kB\nMemAvailable: 2 kB\n")); e != nil || n != 1048576 {
		t.Fatal(n, e)
	}
	for _, s := range []string{"", "MemTotal: 0 kB", "MemTotal: 4 MB", "MemTotal: 1 kB\nMemTotal: 2 kB", "MemTotal: 18446744073709551615 kB"} {
		if _, e := memoryTotal([]byte(s)); e == nil {
			t.Fatal(s)
		}
	}
}

func TestRuntimePolicyBindings(t *testing.T) {
	p := fixturePlan()
	p.Config.ResourcePolicy = &resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 1 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 20, HelperReserveBytes: 1 << 20, NodeReserveBytes: 1 << 20, RuntimeBudgetBytes: 1 << 30}}
	c := nodeclient.Config{RuntimeReconciliation: true}
	if validateRuntimeNode(p, c) == nil {
		t.Fatal("unknown runtime treated as zero")
	}
	p.Config.Runtime = &RuntimeConfig{TrustFile: "/etc/runtime-trust.json", Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}}
	if e := validateRuntimeNode(p, c); e != nil {
		t.Fatal(e)
	}
	if e := validateMemoryBudget(p, 2<<30); e != nil {
		t.Fatal(e)
	}
	p.Config.Runtime.QualificationReserve = &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}
	if validateMemoryBudget(p, 2<<30) == nil {
		t.Fatal("runtime plus qualification exceeds budget")
	}
	if validateRuntimeNode(p, c) == nil {
		t.Fatal("reserve without qualification accepted")
	}
	c.AutoQualification = true
	if e := validateRuntimeNode(p, c); e != nil {
		t.Fatal(e)
	}
	p.SmokeProfile = &Pin{Path: "/etc/profile.json", SHA256: strings.Repeat("a", 64)}
	p.RuntimeTrust = &Pin{Path: p.Config.Runtime.TrustFile, SHA256: strings.Repeat("b", 64)}
	if e := validateRuntimePlan(p); e != nil {
		t.Fatal(e)
	}
	p.RuntimeTrust.Path = "/etc/foreign.json"
	if validateRuntimePlan(p) == nil {
		t.Fatal("trust path mismatch accepted")
	}
	p.Config.Runtime = nil
	if validateRuntimePlan(p) == nil {
		t.Fatal("orphan pin accepted")
	}
}

func TestGeneratedRuntimeTrustAndReplay(t *testing.T) {
	p := fixturePlan()
	legacy := generatedHelperConfig(p)
	if _, ok := legacy["runtime_trust_file"]; ok {
		t.Fatal("legacy runtime changed")
	}
	p.Config.Runtime = &RuntimeConfig{TrustFile: "/etc/source/trust.json", Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}, QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}}
	p.RuntimeTrust = &Pin{p.Config.Runtime.TrustFile, strings.Repeat("b", 64)}
	b, e := json.Marshal(generatedHelperConfig(p))
	if e != nil {
		t.Fatal(e)
	}
	var cfg struct {
		Trust    string                           `json:"runtime_trust_file"`
		Capacity hostruntime.FleetLimits          `json:"runtime_capacity"`
		Reserve  hostruntime.QualificationReserve `json:"qualification_reserve"`
	}
	if json.Unmarshal(b, &cfg) != nil || cfg.Trust != configRoot+"/runtime-trust.json" || cfg.Capacity != p.Config.Runtime.Capacity || cfg.Reserve != *p.Config.Runtime.QualificationReserve {
		t.Fatal("helper did not receive exact planned runtime")
	}
	owned := runtimeTrustFile([]byte("exact pinned trust"))
	if owned.path != cfg.Trust || owned.mode != 0600 || owned.ticket || string(owned.data) != "exact pinned trust" {
		t.Fatal("trust installation boundary changed")
	}
	if !expectedInstalledFiles(p)[cfg.Trust] {
		t.Fatal("replay could omit trust")
	}
	r := record{Path: cfg.Trust, SHA256: p.RuntimeTrust.SHA256, Mode: 0600, UID: 0}
	if e := validateFileRecord(p, r); e != nil {
		t.Fatal(e)
	}
	for _, mut := range []func(*record){func(r *record) { r.SHA256 = "" }, func(r *record) { r.SHA256 = strings.Repeat("c", 64) }, func(r *record) { r.Mode = 0644 }, func(r *record) { r.UID = UID }} {
		bad := r
		mut(&bad)
		if validateFileRecord(p, bad) == nil {
			t.Fatal("tampered trust accepted")
		}
	}
	p.RuntimeTrust = nil
	if validateFileRecord(p, r) == nil {
		t.Fatal("trust without plan pin accepted")
	}
	if expectedInstalledFiles(p)[cfg.Trust] {
		t.Fatal("unplanned trust inventory")
	}
}
func TestMemoryProcessCredentials(t *testing.T) {
	good := "Uid:\t61002 61002 61002 61002\nGid:\t61002 61002 61002 61002\n"
	if e := verifyMemoryCredentials([]byte(good)); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"", strings.Replace(good, "61002", "0", 1), good + "Uid: 61002 61002 61002 61002\n", strings.Split(good, "Gid:")[0]} {
		if verifyMemoryCredentials([]byte(s)) == nil {
			t.Fatal("invalid process identity accepted")
		}
	}
}
func TestRuntimeTrustRequiresReservedNode(t *testing.T) {
	id := strings.Repeat("a", 32)
	b := []byte(`{"node_id":"` + id + `","public_key":"operator-key"}`)
	if e := runtimeTrustMatchesExpected(b, id); e != nil {
		t.Fatal(e)
	}
	for _, expected := range []string{"", strings.Repeat("b", 32)} {
		if runtimeTrustMatchesExpected(b, expected) == nil {
			t.Fatal("missing/mismatched expected identity accepted")
		}
	}
	p := fixturePlan()
	if e := validateRuntimeTrustNode(p, nodeclient.Config{}); e != nil {
		t.Fatal("legacy runtime absent changed", e)
	}
	p.Config.Runtime = &RuntimeConfig{}
	if validateRuntimeTrustNode(p, nodeclient.Config{}) == nil {
		t.Fatal("runtime with no reserved identity accepted")
	}
}
