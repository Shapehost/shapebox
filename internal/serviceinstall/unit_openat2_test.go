package serviceinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/installer"
)

// INS-42 (R8 fresh-install drill, Ubuntu 24.04, systemd 255): the node unit
// set RestrictSUIDSGID=yes. systemd enforces that setting with a seccomp
// filter that answers every openat2 with ENOSYS (it cannot inspect the mode
// in struct open_how), and since SEC-86 the node agent opens its lock,
// journals and state records only with openat2. shapebox-node.service
// restart-looped with "openat2 /var/lib/shapebox-node/lock: function not
// implemented" and service-apply failed. Nothing ran the units under
// systemd, so no test saw it. TestNodeAgentUnitsAllowOpenat2 is the cheap
// static guard; TestShippedUnitSandboxesAllowOpenat2
// (unit_openat2_systemd_linux_test.go) runs an openat2 probe under each
// unit's sandbox with a real systemd.

// unitBinaryOpenat2 lists, by the base name of ExecStart's executable, every
// binary that a unit this repository installs or ships runs, and whether that
// binary opens files with openat2. Keep it explicit and small: a unit that runs
// an unlisted binary fails TestNodeAgentUnitsAllowOpenat2 until someone
// decides. Checked on 1ca5ee0e8 by disassembly: node-agent links
// golang.org/x/sys/unix.openat2 (nodeclient, hostruntime and serviceinstall
// journals); control-plane and control-plane-recovery link no openat2 call,
// although they import packages that have some.
// TestUnitBinaryOpenat2MatchesBinaries keeps the list true.
var unitBinaryOpenat2 = map[string]bool{
	"node-agent":             true,
	"control-plane":          false,
	"control-plane-recovery": false,
}

// shippedUnit is one unit file as this repository installs or ships it.
type shippedUnit struct{ name, text string }

// shippedUnits renders every unit the installers write and reads every unit
// the release archive ships: the split-service node, helper and network
// units (in the plan shapes that change them), the inventory-agent unit of
// `shapebox node install --apply-plan`, and packaging/systemd/*.service.
func shippedUnits(t *testing.T) []shippedUnit {
	t.Helper()
	minimal := sealFixture(fixturePlan())
	envelope := envelopeFixture()
	publication := sealFixture(publicationPlanFixture(t))
	forwarding := m5DeliveryUnitPlan()
	units := []shippedUnit{
		{"serviceinstall-node-minimal", minimal.NodeUnit},
		{"serviceinstall-node-envelope", envelope.NodeUnit},
		{"serviceinstall-node-publication", publication.NodeUnit},
		{"serviceinstall-helper", minimal.HelperUnit},
		{"serviceinstall-helper-optin", optInFixture().HelperUnit},
		{"serviceinstall-network", forwarding.Forwarding.Unit},
	}
	legacy, e := installer.NodeUnit(installer.ApplyPlan{Version: 2, Agent: installer.Artifact{Kind: "node-agent", SHA256: strings.Repeat("a", 64)}, Config: installer.Config{DataDir: "/var/lib/test-inventory-data"}})
	if e != nil {
		t.Fatal(e)
	}
	units = append(units, shippedUnit{"installer-node", string(legacy)})
	_, file, _, _ := runtime.Caller(0)
	packaged, e := filepath.Glob(filepath.Join(filepath.Dir(file), "..", "..", "packaging", "systemd", "*.service"))
	if e != nil || len(packaged) == 0 {
		t.Fatal("no packaged service units", e)
	}
	sort.Strings(packaged)
	for _, path := range packaged {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		units = append(units, shippedUnit{"packaging-" + strings.TrimSuffix(filepath.Base(path), ".service"), string(b)})
	}
	return units
}

// unitDirective is one key=value line of a unit section.
type unitDirective struct{ section, key, value string }

func parseUnit(text string) []unitDirective {
	var out []unitDirective
	section := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line[0] == '#' || line[0] == ';':
		case line[0] == '[':
			section = line
		default:
			k, v, _ := strings.Cut(line, "=")
			out = append(out, unitDirective{section, strings.TrimSpace(k), strings.TrimSpace(v)})
		}
	}
	return out
}

// unitExecBinary is the base name of the executable of the unit's single
// ExecStart (systemd prefixes such as "-" or "+" stripped).
func unitExecBinary(t *testing.T, u shippedUnit) string {
	t.Helper()
	var execs []string
	for _, d := range parseUnit(u.text) {
		if d.section == "[Service]" && d.key == "ExecStart" {
			execs = append(execs, d.value)
		}
	}
	if len(execs) != 1 {
		t.Fatalf("%s: want exactly one ExecStart, have %d", u.name, len(execs))
	}
	argv := strings.Fields(strings.TrimLeft(execs[0], "-+!@:"))
	if len(argv) == 0 {
		t.Fatalf("%s: empty ExecStart", u.name)
	}
	return filepath.Base(argv[0])
}

func unitBoolTrue(v string) bool {
	switch strings.ToLower(v) {
	case "1", "yes", "y", "true", "t", "on":
		return true
	}
	return false
}

func TestNodeAgentUnitsAllowOpenat2(t *testing.T) {
	seen := map[string]bool{}
	for _, u := range shippedUnits(t) {
		binary := unitBinaryOpenat2Lookup(t, u)
		seen[binary] = true
		if !unitBinaryOpenat2[binary] {
			continue
		}
		for _, d := range parseUnit(u.text) {
			if d.key == "RestrictSUIDSGID" && unitBoolTrue(d.value) {
				t.Errorf("%s runs %s, which opens files with openat2, but sets RestrictSUIDSGID=%s: systemd's filter for it fails every openat2 with ENOSYS (INS-42)", u.name, binary, d.value)
			}
		}
	}
	for binary := range unitBinaryOpenat2 {
		if !seen[binary] {
			t.Errorf("unitBinaryOpenat2 lists %s, which no shipped unit runs; drop it", binary)
		}
	}
}

func unitBinaryOpenat2Lookup(t *testing.T, u shippedUnit) string {
	t.Helper()
	binary := unitExecBinary(t, u)
	if _, ok := unitBinaryOpenat2[binary]; !ok {
		t.Fatalf("%s runs %s, which unitBinaryOpenat2 does not list: decide whether it opens files with openat2 (INS-42) and add it", u.name, binary)
	}
	return binary
}

// Dropping RestrictSUIDSGID= must leave every other hardening line of both
// node-agent units in place, and the unit itself says why the setting is
// absent. In its place both units forbid executing anything but the agent's
// own binary (NoExecPaths= / and every writable mount, ExecPaths= the
// ExecStart executable), so a set-ID file the agent writes cannot be
// executed, even through a passed descriptor; BindReadOnlyPaths= keeps that
// one exec mount read-only.
func TestNodeAgentUnitsKeepOtherHardening(t *testing.T) {
	want := map[string]string{
		"UMask": "0077", "NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "yes",
		"PrivateTmp": "yes", "PrivateDevices": "yes", "ProtectKernelTunables": "yes", "ProtectKernelModules": "yes",
		"ProtectKernelLogs": "yes", "ProtectControlGroups": "yes", "LockPersonality": "yes", "MemoryDenyWriteExecute": "yes",
		"RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6", "CapabilityBoundingSet": "", "AmbientCapabilities": "",
	}
	for _, u := range shippedUnits(t) {
		if !strings.HasSuffix(u.name, "-node") && !strings.Contains(u.name, "-node-") {
			continue
		}
		got := map[string][]string{}
		for _, d := range parseUnit(u.text) {
			if d.section == "[Service]" {
				got[d.key] = append(got[d.key], d.value)
			}
		}
		for k, v := range want {
			if len(got[k]) != 1 || got[k][0] != v {
				t.Errorf("%s: want exactly %s=%s, have %q", u.name, k, v, got[k])
			}
		}
		if _, ok := got["RestrictSUIDSGID"]; ok {
			t.Errorf("%s sets RestrictSUIDSGID= (INS-42)", u.name)
		}
		exec := strings.Fields(got["ExecStart"][0])[0]
		if len(got["ReadWritePaths"]) != 1 {
			t.Fatalf("%s: want one ReadWritePaths=, have %q", u.name, got["ReadWritePaths"])
		}
		noexec := nodeUnitNoExecPaths(got["ReadWritePaths"][0])
		if len(got["NoExecPaths"]) != 1 || got["NoExecPaths"][0] != noexec || len(got["ExecPaths"]) != 1 || got["ExecPaths"][0] != exec || len(got["BindReadOnlyPaths"]) != 1 || got["BindReadOnlyPaths"][0] != exec {
			t.Errorf("%s: want exactly NoExecPaths=%s, ExecPaths=%s and BindReadOnlyPaths=%s, have %q, %q and %q", u.name, noexec, exec, exec, got["NoExecPaths"], got["ExecPaths"], got["BindReadOnlyPaths"])
		}
		if strings.Count(u.text, "\n# RestrictSUIDSGID= is deliberately absent (INS-42)") != 1 {
			t.Errorf("%s lost its INS-42 comment", u.name)
		}
	}
}

// nodeUnitNoExecPaths is the NoExecPaths= of a node unit whose writable state
// directory is state: "/" alone does not reach the separate mounts systemd
// makes for the state directory, the private /tmp and /var/tmp and the API
// mounts PrivateDevices= binds into the private /dev (/dev/shm,
// /dev/hugepages, /dev/mqueue: each only if the namespace has it), so each is
// listed.
func nodeUnitNoExecPaths(state string) string {
	return "/ " + state + " /tmp /var/tmp -/dev/shm -/dev/hugepages -/dev/mqueue"
}

// ins42NodeUnitLines is what INS-42 put where a split-service node unit had
// RestrictSUIDSGID=yes: the comment and the exec restriction to binary.
func ins42NodeUnitLines(binary string) string {
	return "\n" + nodeUnitOpenat2Note + "\nNoExecPaths=" + nodeUnitNoExecPaths("/var/lib/shapebox-node") + "\nExecPaths=" + binary + "\nBindReadOnlyPaths=" + binary + "\n"
}

// preINS42NodeUnit is a split-service node unit as installers before INS-42
// rendered it: RestrictSUIDSGID=yes where the comment and the exec
// restriction now stand.
func preINS42NodeUnit(t *testing.T, unit string) string {
	t.Helper()
	lines := ""
	for _, d := range parseUnit(unit) {
		if d.key == "ExecStart" {
			lines = ins42NodeUnitLines(strings.Fields(d.value)[0])
		}
	}
	if lines == "" || strings.Count(unit, lines) != 1 {
		t.Fatal("not a current node unit")
	}
	return strings.Replace(unit, lines, "\nRestrictSUIDSGID=yes\n", 1)
}

// The deterministic fixtures of retirement_policy_test.go as the installer
// rendered them before INS-42 (the values TestRetirementPolicyAbsentKeepsInstallBytes
// pinned on 1ca5ee0e8).
const (
	preINS42LegacyPlanBytesSHA   = "adb42352d4350ddfcdeb7838aba915a2afe5b96d3068ec0155f61790a44e1d97"
	preINS42LegacyPlanDigest     = "5863f82fe809687a6b8f776f5b71aaae614c7bdc8566ef0dd45941bb08be4a6f"
	preINS42LegacyNodeUnitSHA    = "3b6f4c5c5166852aca7d2dfd8db95258fc19c4201b5927380b21cc7d8677a38b"
	preINS42EnvelopePlanBytesSHA = "b61edefd13a5393c22028fea54acf882ac13f4540fe06e8363e5ac8bba2232f3"
	preINS42EnvelopePlanDigest   = "dca6b7cd671704e4256bed3906bc6e45cc0202e04579c14d072fb25c9689c8d9"
	preINS42EnvelopeNodeUnitSHA  = "905f783fdb46bbddd1bc8e0f85832b2170f875dd0f20af0ab7baf2cb050d5db4"
)

// Like any unit template change (INS-37), INS-42 invalidates every plan an
// earlier installer wrote: ValidatePlan (and so LoadPlan, service-apply's
// replay and the teardown planner) refuses it as a unit template change, and
// the earlier node unit's bytes no longer match a new plan's file record.
// Installs from such a plan are replayed and torn down with their own
// release's shapebox, as after INS-37.
func TestINS42InvalidatesEarlierPlans(t *testing.T) {
	for _, tc := range []struct {
		name                string
		plan                Plan
		bytes, digest, unit string
	}{
		{"legacy", sealFixture(fixturePlan()), preINS42LegacyPlanBytesSHA, preINS42LegacyPlanDigest, preINS42LegacyNodeUnitSHA},
		{"envelope", envelopeFixture(), preINS42EnvelopePlanBytesSHA, preINS42EnvelopePlanDigest, preINS42EnvelopeNodeUnitSHA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.plan
			earlier := p
			earlier.NodeUnit = preINS42NodeUnit(t, p.NodeUnit)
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
