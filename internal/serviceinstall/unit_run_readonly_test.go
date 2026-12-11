package serviceinstall

import (
	"encoding/json"
	"strings"
	"testing"
)

// INS-45: ProtectKernelTunables= and ProtectControlGroups= imply
// MountAPIVFS=, which leaves /run read-write in the node unit's namespace
// despite ProtectSystem=strict. The node unit sets ReadOnlyPaths=/run, with a
// comment that says why. TestNodeAgentUnitsKeepOtherHardening requires the
// line; TestNodeUnitRunIsReadOnly (unit_openat2_systemd_linux_test.go) checks
// under a real systemd that /run is read-only and that the agent still
// reaches the helper socket and its credentials.

// preINS45NodeUnit is a split-service node unit as installers before INS-45
// rendered it: without the ReadOnlyPaths=/run lines.
func preINS45NodeUnit(t *testing.T, unit string) string {
	t.Helper()
	if strings.Count(unit, nodeUnitRunLines+"\n") != 1 || strings.Count(unit, "\nReadOnlyPaths=") != 1 {
		t.Fatal("not a current node unit: want the INS-45 lines exactly once")
	}
	return strings.Replace(unit, nodeUnitRunLines+"\n", "\n", 1)
}

// The deterministic fixtures of retirement_policy_test.go as the installer
// rendered them before INS-45 (the values TestRetirementPolicyAbsentKeepsInstallBytes
// pinned until then, after INS-42).
const (
	preINS45LegacyPlanBytesSHA   = "ca7942b962b118e966cc9672d7fae0060697ea051881ab02017c34c83f4c0f4d"
	preINS45LegacyPlanDigest     = "d61b8484c11ca146225cb194aa84a9114604fb72e3edf2979bbbfd78072ffdd7"
	preINS45LegacyNodeUnitSHA    = "1b20634863c21a8f966c9a7cb4831efbf74ebb7f2959fb8d2a712eccd6d75dc4"
	preINS45EnvelopePlanBytesSHA = "da62316da124fa027364d9ff9d27b832e0805eeaef592af73e5ca96d1f518286"
	preINS45EnvelopePlanDigest   = "ccd3e3a1e3879610dd9b8b8b9b33013f3a7098e2943aa9f649adb14fc371d2d2"
	preINS45EnvelopeNodeUnitSHA  = "4191ca8c5a2d63c7d49a604db7c370111b35fb118a11a06f1355d2c9d6195e1d"
)

// Like INS-37 and INS-42, INS-45 is a unit template change: ValidatePlan (and
// so LoadPlan, service-apply's replay and the teardown planner) refuses every
// plan an earlier installer wrote as a unit template change, and the earlier
// node unit's bytes no longer match a new plan's file record. Installs from
// such a plan are replayed and torn down with their own release's shapebox.
func TestINS45InvalidatesEarlierPlans(t *testing.T) {
	for _, tc := range []struct {
		name                string
		plan                Plan
		bytes, digest, unit string
	}{
		{"legacy", sealFixture(fixturePlan()), preINS45LegacyPlanBytesSHA, preINS45LegacyPlanDigest, preINS45LegacyNodeUnitSHA},
		{"envelope", envelopeFixture(), preINS45EnvelopePlanBytesSHA, preINS45EnvelopePlanDigest, preINS45EnvelopeNodeUnitSHA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.plan
			earlier := p
			earlier.NodeUnit = preINS45NodeUnit(t, p.NodeUnit)
			earlier.Digest = planHash(earlier)
			raw, _ := json.Marshal(earlier)
			if hash(raw) != tc.bytes || earlier.Digest != tc.digest || hash([]byte(earlier.NodeUnit)) != tc.unit {
				t.Fatalf("not the earlier plan: bytes=%s digest=%s nodeunit=%s", hash(raw), earlier.Digest, hash([]byte(earlier.NodeUnit)))
			}
			var decoded Plan
			if e := decode(raw, &decoded); e != nil {
				t.Fatal("earlier plan no longer decodes", e)
			}
			if e := ValidatePlan(decoded); e == nil || e.Error() != "unit template mismatch" {
				t.Fatal("earlier plan not refused as a unit template change", e)
			}
			if sealed := SealPlan(earlier); sealed.NodeUnit != p.NodeUnit || ValidatePlan(sealed) != nil {
				t.Fatal("re-sealed plan differs from the new rendering")
			}
			unit := record{Path: unitPath(nodeUnitName), SHA256: hash([]byte(earlier.NodeUnit)), Mode: 0644, UID: 0}
			if validateFileRecord(p, unit) == nil {
				t.Fatal("earlier node unit bytes accepted on replay of a new plan")
			}
			unit.SHA256 = hash([]byte(p.NodeUnit))
			if e := validateFileRecord(p, unit); e != nil {
				t.Fatal(e)
			}
		})
	}
}

// Only the node unit changes: the helper and network units keep their bytes,
// and every node unit shape carries the lines once, after
// ProtectControlGroups=yes.
func TestINS45OnlyTheNodeUnit(t *testing.T) {
	for _, p := range []Plan{sealFixture(fixturePlan()), envelopeFixture(), optInFixture(), m5DeliveryUnitPlan()} {
		if !strings.Contains(p.NodeUnit, "\nProtectControlGroups=yes"+nodeUnitRunLines+"\n") {
			t.Fatalf("node unit lacks the INS-45 lines after ProtectControlGroups=yes:\n%s", p.NodeUnit)
		}
		for _, other := range []string{p.HelperUnit, networkUnit(p)} {
			if strings.Contains(other, "ReadOnlyPaths=") {
				t.Fatalf("INS-45 lines outside the node unit:\n%s", other)
			}
		}
	}
}
