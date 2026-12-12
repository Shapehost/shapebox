package serviceinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// INS-45: ProtectKernelTunables= and ProtectControlGroups= imply
// MountAPIVFS=, which leaves /run read-write in the node unit's namespace
// despite ProtectSystem=strict. The node unit sets ReadOnlyPaths=/run, with a
// comment that says why. TestNodeAgentUnitsKeepOtherHardening requires the
// line; TestNodeUnitRunIsReadOnly (unit_run_readonly_systemd_linux_test.go)
// checks under a real systemd that /run is read-only and that the agent still
// reaches the helper socket and its credentials. The packaged control-plane
// units set the same line (TestSandboxedUnitsKeepRunReadOnly,
// TestPackagedUnitsRunIsReadOnly).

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

// Of the installed units only the node unit changes: the helper and network
// units keep their bytes, and every node unit shape carries the lines once,
// after ProtectControlGroups=yes.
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

// Every unit this repository installs or ships either has a file-system
// sandbox, and then keeps all of /run read-only, or has none at all:
//
//   - With ProtectSystem= (the node unit and the packaged control-plane and
//     backup units) the unit sets ReadOnlyPaths=/run exactly once, with the
//     INS-45 comment, and nothing it owns lies below /run: no
//     RuntimeDirectory=, and no ReadWritePaths= or BindPaths= there. A unit
//     that later needs a path below /run must name it here and in the
//     real-systemd tests, which then prove the exception.
//   - The helper and network units run as root with every capability and no
//     file-system sandbox (no ProtectSystem=, no MountAPIVFS= implication):
//     /run is writable for them by design, not by a gap in a sandbox. The
//     helper writes below /run: /run/shapebox-helper (RuntimeDirectory=, its
//     socket), the network namespaces in /run/netns and its locks
//     /run/shapebox-helper-network.lock and /run/shapebox-fleet-identity.lock.
//     The network unit writes IPv4 sysctls and its records below the data
//     directory. ReadOnlyPaths=/run would break the helper and would confine
//     nothing that root with every capability (it can remount) could not
//     undo. If either unit gains ProtectSystem=, the first rule applies.
func TestSandboxedUnitsKeepRunReadOnly(t *testing.T) {
	sandboxed := 0
	for _, u := range shippedUnits(t) {
		got := map[string][]string{}
		for _, d := range parseUnit(u.text) {
			if d.section == "[Service]" {
				got[d.key] = append(got[d.key], d.value)
			}
		}
		if _, ok := got["ProtectSystem"]; !ok {
			if !strings.Contains(u.name, "-helper") && !strings.HasSuffix(u.name, "-network") {
				t.Errorf("%s: an unreviewed unit without a file-system sandbox", u.name)
			}
			if got["User"] == nil || got["User"][0] != "root" {
				t.Errorf("%s: a unit without ProtectSystem= is expected to be one of the root units, have User=%q", u.name, got["User"])
			}
			for _, k := range []string{"ProtectKernelTunables", "ProtectControlGroups", "MountAPIVFS", "ReadOnlyPaths", "CapabilityBoundingSet"} {
				if _, ok := got[k]; ok {
					t.Errorf("%s: %s= without ProtectSystem=: review it against INS-45", u.name, k)
				}
			}
			continue
		}
		sandboxed++
		if got["ProtectSystem"][0] != "strict" {
			t.Errorf("%s: ProtectSystem=%s, want strict", u.name, got["ProtectSystem"][0])
		}
		if len(got["ReadOnlyPaths"]) != 1 || got["ReadOnlyPaths"][0] != "/run" {
			t.Errorf("%s: want exactly ReadOnlyPaths=/run (INS-45), have %q", u.name, got["ReadOnlyPaths"])
		}
		if strings.Count(u.text, "\n# ReadOnlyPaths=/run (INS-45): ProtectKernelTunables= and ProtectControlGroups=\n# imply MountAPIVFS=, which keeps /run writable under ProtectSystem=strict.\n") != 1 {
			t.Errorf("%s: the INS-45 comment is missing or repeated", u.name)
		}
		if _, ok := got["RuntimeDirectory"]; ok {
			t.Errorf("%s: RuntimeDirectory= below the read-only /run: review it against INS-45", u.name)
		}
		for _, k := range []string{"ReadWritePaths", "BindPaths"} {
			for _, v := range got[k] {
				for _, f := range strings.Fields(v) {
					f = strings.TrimLeft(f, "-+")
					for _, side := range strings.Split(f, ":") {
						if side == "/run" || strings.HasPrefix(side, "/run/") || side == "/var/run" || strings.HasPrefix(side, "/var/run/") {
							t.Errorf("%s: %s=%s is below /run: review it against INS-45", u.name, k, v)
						}
					}
				}
			}
		}
	}
	// Three node unit shapes and the two packaged units.
	if sandboxed != 5 {
		t.Fatalf("%d sandboxed units, want 5", sandboxed)
	}
}

// packagedRunLines are the INS-45 lines of the packaged control-plane units,
// after ProtectControlGroups=yes.
const packagedRunLines = `# ReadOnlyPaths=/run (INS-45): ProtectKernelTunables= and ProtectControlGroups=
# imply MountAPIVFS=, which keeps /run writable under ProtectSystem=strict.
# The service writes nothing below /run; connecting to a Unix socket there (a
# local PostgreSQL) works on a read-only mount.
ReadOnlyPaths=/run
`

// The packaged units' SHA-256 before INS-45 (release archives up to then
// ship these bytes as share/systemd/...).
var preINS45PackagedUnitSHA = map[string]string{
	"shapebox-control-plane.service":        "1540e7880953e7c8811b1a0329dd3332bd6435909d6972219eb87ed888028de0",
	"shapebox-control-plane-backup.service": "d25afa40329542c9c1c34d539fb62644bccb463ff042a41284d9b3c755294bbb",
}

// INS-45 changes the packaged units only by its lines (and, in the control
// plane's header, the words "/run included"): without them each file has its
// earlier bytes.
func TestINS45PackagedUnitsChangeOnlyTheRunLines(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	for name, want := range preINS45PackagedUnitSHA {
		b, e := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "packaging", "systemd", name))
		if e != nil {
			t.Fatal(e)
		}
		unit := string(b)
		if strings.Count(unit, "\nProtectControlGroups=yes\n"+packagedRunLines) != 1 {
			t.Fatalf("%s: want the INS-45 lines once, after ProtectControlGroups=yes", name)
		}
		earlier := strings.Replace(unit, packagedRunLines, "", 1)
		earlier = strings.Replace(earlier, `# all state is in PostgreSQL. The whole file system, /run included, is
# therefore read-only for the service and no ReadWritePaths= are granted.`, `# all state is in PostgreSQL. The whole file system is therefore read-only for
# the service and no ReadWritePaths= are granted.`, 1)
		if got := hash([]byte(earlier)); got != want {
			t.Errorf("%s without the INS-45 lines has SHA-256 %s, want the earlier %s", name, got, want)
		}
	}
}
