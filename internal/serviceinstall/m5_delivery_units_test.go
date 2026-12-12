package serviceinstall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

// m5DeliveryUnitsDir holds the exact units this installer emitted for an
// M5-shaped installation (forwarding on, resource policy on, no publication)
// before the on-host rename (docs/design/rename-shapebox.md §4.4, slice R8).
// The disposable-systemd test of the M5 delivery and handoff payloads
// (scripts/lab/test_m5_delivery_systemd.py, a pinned M5 record) installs these
// bytes, replacing only the placeholder agent digest with its fake agent's
// digest. They are frozen with the M5 track: the installer now emits the
// shapebox names, and this test checks that its units are the goldens with
// exactly the R8 names changed and, in the node unit, RestrictSUIDSGID=yes
// replaced by the INS-45 and INS-42 lines, and nothing else.
const m5DeliveryUnitsDir = "../../scripts/lab/testdata/m5_delivery_units"

// m5DeliveryUnitRenames maps the frozen M5 spelling to the live one, with the
// number of times each occurs across the three units, so a lost or added name
// fails too.
var m5DeliveryUnitRenames = []struct {
	old, new string
	count    int
}{
	{"Agents Cloud", "Shapebox", 3},
	{"/var/lib/agents-cloud/", "/var/lib/shapebox/", 1},
	{"agents-cloud-", "shapebox-", 18},
}

// m5DeliveryUnitGoldens maps each live unit name to its frozen M5 golden.
var m5DeliveryUnitGoldens = map[string]string{
	nodeUnitName:    "agents-cloud-node.service",
	helperUnitName:  "agents-cloud-helper.service",
	networkUnitName: "agents-cloud-network.service",
}

func m5DeliveryUnitPlan() Plan {
	p := fixturePlan()
	p.Config.Installer.DataDir = "/var/lib/shapebox"
	p.Config.ResourcePolicy = &resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 256 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 256 << 20, RuntimeBudgetBytes: 3 << 30}}
	p.Config.ResourceEnvelope = true
	p.Forwarding = &ForwardingPlan{Unit: networkUnit(p)}
	p.NodeUnit, p.HelperUnit = renderUnits(p)
	return p
}

func TestM5DeliveryUnitGoldensAreInstallerOutput(t *testing.T) {
	p := m5DeliveryUnitPlan()
	if p.Agent.SHA256 != strings.Repeat("a", 64) {
		t.Fatal("placeholder agent digest changed; the systemd test substitutes exactly this value")
	}
	units := map[string]string{nodeUnitName: p.NodeUnit, helperUnitName: p.HelperUnit, networkUnitName: p.Forwarding.Unit}
	counts := map[string]int{}
	for name, want := range units {
		golden := m5DeliveryUnitGoldens[name]
		b, e := os.ReadFile(filepath.Join(m5DeliveryUnitsDir, golden))
		if e != nil {
			t.Fatal(e)
		}
		got := string(b)
		if strings.Contains(got, "shapebox") {
			t.Fatalf("%s carries a shapebox name; the M5 goldens are frozen pre-rename records", golden)
		}
		for _, r := range m5DeliveryUnitRenames {
			counts[r.old] += strings.Count(got, r.old)
			got = strings.ReplaceAll(got, r.old, r.new)
		}
		if strings.Contains(got, "agents-cloud-") {
			t.Fatalf("%s keeps an old name the R8 map does not cover", golden)
		}
		// INS-42 replaced the node unit's RestrictSUIDSGID=yes line with a
		// comment and NoExecPaths=/ ExecPaths=<agent> after the M5 track froze;
		// the frozen golden keeps the line.
		if name == nodeUnitName {
			if strings.Count(got, "\nRestrictSUIDSGID=yes\n") != 1 {
				t.Fatalf("%s lost its frozen RestrictSUIDSGID=yes line", golden)
			}
			// INS-45 then put ReadOnlyPaths=/run, with its comment, in
			// front of them.
			got = strings.Replace(got, "\nRestrictSUIDSGID=yes\n", nodeUnitRunLines+ins42NodeUnitLines(releaseRoot+"/releases/"+p.Agent.SHA256+"/node-agent"), 1)
		}
		if got != want {
			t.Fatalf("%s differs from the installer's %s beyond the R8 renames; the installer's units changed, so the M5 systemd test no longer covers them", golden, name)
		}
	}
	for _, r := range m5DeliveryUnitRenames {
		if counts[r.old] != r.count {
			t.Fatalf("the M5 goldens hold %q %d times, want %d", r.old, counts[r.old], r.count)
		}
	}
	// The facts the delivery and handoff wrappers were qualified against.
	for _, fact := range []struct{ unit, line string }{
		{p.NodeUnit, "\nSuccessExitStatus=77\n"}, {p.NodeUnit, "\nRestartPreventExitStatus=77\n"},
		{p.NodeUnit, "\nRestart=on-failure\n"}, {p.NodeUnit, "\nStartLimitBurst=5\n"},
		{p.HelperUnit, "\nRequires=" + networkUnitName + "\n"}, {p.HelperUnit, "\nType=notify\n"},
		{p.HelperUnit, "\nRestart=on-failure\n"},
	} {
		if strings.Count(fact.unit, fact.line) != 1 {
			t.Fatalf("unit no longer has exactly one %q", strings.TrimSpace(fact.line))
		}
	}
}
