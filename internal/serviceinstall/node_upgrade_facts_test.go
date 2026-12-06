package serviceinstall

import (
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// TestUpgradeFactHelperRestartEndsMicroVMs pins §1.4.1 and §1.4.2 of
// docs/design/node-service-upgrade.md (slice U0) at the unit level; the behaviour
// under a real systemd is U3's disposable-container test.
//
//   - Every microVM runs below the helper's own unit cgroup (the delegated root).
//   - The helper unit sets no KillMode, so systemd's default control-group applies:
//     stopping the helper, or its main process exiting before Restart=on-failure,
//     kills every process in that cgroup, Firecracker included.
//   - OOMPolicy=continue (INS-37): systemd does not stop the unit when the
//     kernel OOM-kills one VMM below it; an OOM kill of the helper's main
//     process is still a main-process failure, so the whole unit stops.
//   - The node unit Requires= the helper, so a helper restart also restarts the node,
//     while a node-unit restart alone leaves the helper (and its microVMs) alone.
//   - Both units run the same content-addressed executable.
func TestUpgradeFactHelperRestartEndsMicroVMs(t *testing.T) {
	p := m5DeliveryUnitPlan()
	for _, variant := range []string{"m5", "minimal"} {
		t.Run(variant, func(t *testing.T) {
			if variant == "minimal" {
				p = fixturePlan()
			}
			node, helper := renderUnits(p)
			if hostruntime.DelegatedCgroupRoot != "/sys/fs/cgroup/system.slice/agents-cloud-helper.service" {
				t.Fatal("microVMs no longer live in the helper unit's cgroup", hostruntime.DelegatedCgroupRoot)
			}
			lines := func(unit string) map[string][]string {
				out := map[string][]string{}
				for _, l := range strings.Split(unit, "\n") {
					if k, v, ok := strings.Cut(l, "="); ok {
						out[k] = append(out[k], v)
					}
				}
				return out
			}
			h, n := lines(helper), lines(node)
			if _, set := h["KillMode"]; set {
				t.Fatal("helper unit sets KillMode; the control-group default no longer applies")
			}
			if got := h["Delegate"]; len(got) != 1 || got[0] != "cpu memory pids" {
				t.Fatal("helper delegation changed", got)
			}
			if got := h["Restart"]; len(got) != 1 || got[0] != "on-failure" {
				t.Fatal("helper restart policy changed", got)
			}
			// INS-37: a VMM's OOM kill below the unit does not stop it.
			if got := h["OOMPolicy"]; len(got) != 1 || got[0] != "continue" {
				t.Fatal("helper OOM policy changed", got)
			}
			if got := n["Requires"]; len(got) != 1 || got[0] != "agents-cloud-helper.service" {
				t.Fatal("node unit no longer requires the helper", got)
			}
			binary := releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent"
			if hs, ns := h["ExecStart"], n["ExecStart"]; len(hs) != 1 || len(ns) != 1 || !strings.HasPrefix(hs[0], binary+" helper ") || !strings.HasPrefix(ns[0], binary+" run ") {
				t.Fatal("units no longer share one executable", hs, ns)
			}
		})
	}
}
