package serviceinstall

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

// INS-04: the helper unit bound is an explicit opt-in on top of the
// resource envelope. Absent, the helper unit has no MemoryMax and the plan no
// helper_memory_limit key; present, the helper unit gets MemoryMax = H + R
// next to the OOMPolicy=continue every helper unit carries (INS-37), and the
// plan validates only with the envelope.
func TestHelperMemoryLimitExplicitOptIn(t *testing.T) {
	p := publicationPlanFixture(t)
	p.Config.ResourcePolicy = &resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 256 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 256 << 20, RuntimeBudgetBytes: 3 << 30}}
	p.Snapshot.MemoryTotalBytes = 8 << 30
	p.Config.ResourceEnvelope = true
	node, helper := renderUnits(p)
	if strings.Contains(helper, "MemoryMax") || strings.Count(helper, "OOMPolicy") != 1 || !strings.Contains(helper, "\nOOMPolicy=continue\n") {
		t.Fatal("helper unit bound without opt-in, or default OOMPolicy missing")
	}
	p.NodeUnit, p.HelperUnit = node, helper
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), "helper_memory_limit") {
		t.Fatal("false opt-in changed plan bytes")
	}
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}

	p.Config.HelperMemoryLimit = true
	n, h := renderUnits(p)
	want := strings.Replace(helper, "TimeoutStopSec=40s\n", "TimeoutStopSec=40s\nMemoryMax=3489660928\n", 1)
	if n != node || h != want || strings.Count(h, "OOMPolicy") != 1 {
		t.Fatalf("unexpected unit change:\n%s", h)
	}
	// The opted-in unit is byte-identical to the one the earlier installer
	// rendered (its MemoryMax + OOMPolicy insertion into the earlier default
	// unit), so an opted-in plan made before the default changed still
	// validates (TestOOMPolicyDefaultKeepsOptedInPlans pins the digest).
	if earlier := strings.Replace(preOOMPolicyHelperUnit(t, helper), "TimeoutStopSec=40s", "TimeoutStopSec=40s\nMemoryMax=3489660928\nOOMPolicy=continue", 1); h != earlier {
		t.Fatalf("opted-in helper unit differs from the earlier installer's:\n%s", h)
	}
	// The stale unit of a plan made before opting in does not validate.
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	if ValidatePlan(p) == nil {
		t.Fatal("stale helper unit accepted")
	}
	p.NodeUnit, p.HelperUnit = n, h
	p.Digest = planHash(p)
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(strings.Join(p.ProposedActions, "\n"), "OOMPolicy=continue") {
		t.Fatal("opt-in action missing")
	}
	p.Config.ResourceEnvelope = false
	p.NodeUnit, p.HelperUnit = renderUnits(p)
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	if ValidatePlan(p) == nil {
		t.Fatal("helper memory limit without the envelope accepted")
	}
	p.Config.ResourcePolicy = nil
	if _, ok := helperMemoryLimit(p); ok {
		t.Fatal("limit without a policy")
	}
}

func TestVerifyHelperMemoryValues(t *testing.T) {
	const limit = 3489660928
	good := "MainPID=77\nControlGroup=" + helperMemoryCgroup + "\nMemoryMax=3489660928\nOOMPolicy=continue\n"
	kernel := func(value string) func(string) ([]byte, error) {
		return func(path string) ([]byte, error) {
			if path != "/sys/fs/cgroup"+helperMemoryCgroup+"/memory.max" {
				return nil, errors.New("unexpected path " + path)
			}
			return []byte(value), nil
		}
	}
	if e := verifyHelperMemoryValues([]byte(good), 77, limit, kernel("3489660928\n")); e != nil {
		t.Fatal(e)
	}
	for name, props := range map[string]string{
		"pid":       strings.Replace(good, "MainPID=77", "MainPID=78", 1),
		"cgroup":    strings.Replace(good, helperMemoryCgroup, "/system.slice/other.service", 1),
		"limit":     strings.Replace(good, "MemoryMax=3489660928", "MemoryMax=3489660929", 1),
		"unlimited": strings.Replace(good, "MemoryMax=3489660928", "MemoryMax=infinity", 1),
		"stop":      strings.Replace(good, "OOMPolicy=continue", "OOMPolicy=stop", 1),
		"kill":      strings.Replace(good, "OOMPolicy=continue", "OOMPolicy=kill", 1),
		"missing":   strings.Replace(good, "OOMPolicy=continue\n", "", 1),
		"duplicate": good + "OOMPolicy=continue\n",
		"unknown":   good + "MemoryHigh=1\n",
		"malformed": good + "junk\n",
		"oversized": good + strings.Repeat("x", 4096),
	} {
		if verifyHelperMemoryValues([]byte(props), 77, limit, kernel("3489660928\n")) == nil {
			t.Fatal("accepted", name)
		}
	}
	if verifyHelperMemoryValues([]byte(good), 0, limit, kernel("3489660928\n")) == nil {
		t.Fatal("missing main PID accepted")
	}
	for _, value := range []string{"max\n", "3489660929\n", ""} {
		if verifyHelperMemoryValues([]byte(good), 77, limit, kernel(value)) == nil {
			t.Fatalf("kernel limit %q accepted", value)
		}
	}
	failure := errors.New("unreadable")
	if e := verifyHelperMemoryValues([]byte(good), 77, limit, func(string) ([]byte, error) { return nil, failure }); !errors.Is(e, failure) {
		t.Fatal("read failure accepted", e)
	}
}
