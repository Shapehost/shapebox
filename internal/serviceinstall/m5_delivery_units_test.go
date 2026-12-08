package serviceinstall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

// m5DeliveryUnitsDir holds the exact units this installer emits for an M5-shaped
// installation (forwarding on, resource policy on, no publication). The
// disposable-systemd test of the M5 delivery and handoff payloads
// (scripts/lab/test_m5_delivery_systemd.py) installs these bytes, replacing only
// the placeholder agent digest with its fake agent's digest. When the
// installer's units change, this test fails and the goldens must be
// regenerated (AGENTS_CLOUD_UPDATE_M5_UNITS=1) and the systemd test rerun.
const m5DeliveryUnitsDir = "../../scripts/lab/testdata/m5_delivery_units"

func m5DeliveryUnitPlan() Plan {
	p := fixturePlan()
	p.Config.Installer.DataDir = "/var/lib/agents-cloud"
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
	for name, want := range units {
		path := filepath.Join(m5DeliveryUnitsDir, name)
		if os.Getenv("AGENTS_CLOUD_UPDATE_M5_UNITS") == "1" {
			if e := os.WriteFile(path, []byte(want), 0644); e != nil {
				t.Fatal(e)
			}
		}
		got, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if string(got) != want {
			t.Fatalf("%s differs from the installer's unit; regenerate the goldens and rerun the M5 systemd test", name)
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
