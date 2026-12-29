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
	const root = "0::" + helperMemoryCgroup
	const supervisor = root + "/supervisor\n"
	const maxBytes = "3489660928\n"
	kernel := func(value, membership string) func(string) ([]byte, error) {
		return func(path string) ([]byte, error) {
			switch path {
			case "/sys/fs/cgroup" + helperMemoryCgroup + "/memory.max":
				return []byte(value), nil
			case "/proc/77/cgroup":
				return []byte(membership), nil
			default:
				return nil, errors.New("unexpected path " + path)
			}
		}
	}
	if e := verifyHelperMemoryValues([]byte(good), 77, limit, kernel(maxBytes, supervisor)); e != nil {
		t.Fatal(e)
	}
	for _, membership := range []string{
		"", root + "\n", "0::/system.slice/other.service/supervisor\n",
		root + "/persistent\n", root + "/smoke\n", root + "/supervisor/child\n",
		root + "/supervisor \n", helperMemoryCgroup + "/supervisor\n", supervisor + supervisor,
	} {
		if verifyHelperMemoryValues([]byte(good), 77, limit, kernel(maxBytes, membership)) == nil {
			t.Fatalf("helper membership %q accepted", membership)
		}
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
		if verifyHelperMemoryValues([]byte(props), 77, limit, kernel(maxBytes, supervisor)) == nil {
			t.Fatal("accepted", name)
		}
	}
	if verifyHelperMemoryValues([]byte(good), 0, limit, kernel(maxBytes, supervisor)) == nil {
		t.Fatal("missing main PID accepted")
	}
	for _, value := range []string{"max\n", "3489660929\n", ""} {
		if verifyHelperMemoryValues([]byte(good), 77, limit, kernel(value, supervisor)) == nil {
			t.Fatalf("kernel limit %q accepted", value)
		}
	}
	failure := errors.New("unreadable")
	for _, unreadable := range []string{"/proc/77/cgroup", "/sys/fs/cgroup" + helperMemoryCgroup + "/memory.max"} {
		read := func(path string) ([]byte, error) {
			if path == unreadable {
				return nil, failure
			}
			return kernel(maxBytes, supervisor)(path)
		}
		if e := verifyHelperMemoryValues([]byte(good), 77, limit, read); !errors.Is(e, failure) {
			t.Fatalf("expected read failure for %s, got %v", unreadable, e)
		}
	}
}

func TestHelperPolicyWithoutMemoryLimit(t *testing.T) {
	const good = "ControlGroup=" + helperMemoryCgroup + "\nOOMPolicy=continue\nMainPID=77\n"
	for name, raw := range map[string]string{
		"continue":         good,
		"stop":             strings.Replace(good, "continue", "stop", 1),
		"kill":             strings.Replace(good, "continue", "kill", 1),
		"missing":          strings.Replace(good, "OOMPolicy=continue\n", "", 1),
		"duplicate":        good + "OOMPolicy=continue\n",
		"other_pid":        strings.Replace(good, "77", "78", 1),
		"other_group":      strings.Replace(good, helperMemoryCgroup, nodeMemoryCgroup, 1),
		"unexpected_limit": good + "MemoryMax=1\n",
		"truncated":        strings.TrimSuffix(good, "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if err := verifyHelperMemoryValues([]byte(raw), 77, 0, nil); (err == nil) != (name == "continue") {
				t.Fatalf("default helper readback: %v", err)
			}
		})
	}
}
