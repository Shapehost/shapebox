package m3teardown

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// labCPID is the control-plane account's UID and GID in both installations'
// cp-prepare receipts (systemd-sysusers' allocation on lab02), written out
// literally rather than taken from the code under test.
const labCPID = 987

// installations are every installation the package knows, in the order
// TestMain runs the package for them.
var installations = []*Installation{Install20261118, Install20261119}

// TestMain runs every test once per installation: the 18 November shape that
// r2 tore down stays tested next to the 19 November fresh installation that
// this revision binds. Each pass prints its installation first.
func TestMain(m *testing.M) {
	code := 0
	for _, in := range installations {
		Use(in)
		fmt.Printf("m3teardown: tests for installation %s\n", in.Name)
		if c := m.Run(); c != 0 {
			fmt.Printf("m3teardown: installation %s failed\n", in.Name)
			code = c
		}
	}
	Use(Current)
	os.Exit(code)
}

// useInstall switches to another installation for one test and restores the
// pass's installation afterwards.
func useInstall(t *testing.T, in *Installation) {
	t.Helper()
	prev := selected
	Use(in)
	t.Cleanup(func() { Use(prev) })
}

// TestCurrentIsTheFreshInstallation: the command binds the 19 November
// installation, exactly as the fresh-install report recorded it.
func TestCurrentIsTheFreshInstallation(t *testing.T) {
	in := Current
	if in != Install20261119 || in.ReservedNodeID != "fb235e48527d8c1a2f7c2796216921b7" || in.DatabaseName != "ac_m3_dcaab8a3b8ff" || in.DatabaseRole != "ac_m3_0efe0a077c80" {
		t.Fatalf("current installation %+v", in)
	}
	if in.ToolSHA256 != "f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee" || in.ToolTestSHA256 != "13386d66164db140dd30b2ce2953c3ae6a9a9b65666349a505bc96c079ef2589" {
		t.Fatal("current installation does not bind the P-7 tool and its tests")
	}
	if in.ToolSHA256 == Install20261118.ToolSHA256 || in.ToolTestSHA256 == Install20261118.ToolTestSHA256 || in.Stage == Install20261118.Stage || in.Name == Install20261118.Name {
		t.Fatal("the fresh installation reuses the 18 November tool, stage or anchors")
	}
	if !in.SSHActive || in.RelayProjectPercent != 50 || in.ToolKeyMode != 0o400 || in.BootID != "d7a1d856-0f6c-4926-9782-064907e41b68" {
		t.Fatal("fresh installation route, relay, key or boot differs from the install report")
	}
	if Install20261118.SSHActive || Install20261118.RelayProjectPercent != 0 || Install20261118.ToolKeyMode != 0o666 {
		t.Fatal("18 November installation shape changed")
	}
	// The guest start times the install payloads printed (D evidence).
	if !reflect.DeepEqual(in.CommandStarts, map[string]string{"route-account": "11:42:39", "cp-prepare": "11:43:20", "cp-start": "11:43:38", "node-prepare": "11:44:49"}) || len(Install20261118.CommandStarts) != 0 {
		t.Fatal("recorded command starts differ")
	}
	for _, c := range journalCommands {
		if from, to, ok := commandWindow(c); !ok || from.After(to) {
			t.Fatalf("command %s has no window", c)
		}
	}
	// The printed receipt hashes of the 19 November tool runs.
	for name, prefix := range map[string]string{"route-account": "bd40d0f0", "cp-prepare": "05584b0a", "cp-start": "45a49905", "node-prepare": "57e7f3b2"} {
		if !strings.HasPrefix(in.ReceiptPrefixes[name], prefix) || len(in.ReceiptPrefixes[name]) != 64 {
			t.Fatalf("receipt pin %s differs", name)
		}
	}
}

// TestUseBindsEveryValue: Use derives every package value from the
// installation alone, so switching back and forth leaves nothing stale.
func TestUseBindsEveryValue(t *testing.T) {
	snapshot := func() []any {
		return []any{selected, ArchiveID, BootID, ReservedNodeID, DatabaseName, DatabaseRole, Stage, StateDir, DecisionFile, ToolDir,
			ToolSHA256, ToolTestSHA256, CPUnitSHA256, ControlPlaneSHA256, VMCTLSHA256, NodeAgentSHA256, FirecrackerSHA256, JailerSHA256,
			FragmentSHA256, JournalPrefix, ServicePlanPrefix, AuthorizedKeyPrefix, ReceiptPrefixes, Anchors, LeftInPlace,
			preservedListings(), ownedText(), catalogSQL(), ExpectedJournal(), Allowlist()}
	}
	prev := selected
	defer Use(prev)
	got := map[string][]any{}
	for _, in := range installations {
		Use(in)
		got[in.Name] = snapshot()
	}
	for _, in := range []*Installation{Install20261119, Install20261118, Install20261119} {
		Use(in)
		if !reflect.DeepEqual(snapshot(), got[in.Name]) {
			t.Fatalf("switching installations left a stale value for %s", in.Name)
		}
	}
	a, b := got["m3-20261118"], got["m3-20261119"]
	// Every per-installation value differs between the two, except the boot
	// and the shared unit, Firecracker, jailer and fragment pins.
	same := map[int]bool{2: true, 12: true, 16: true, 17: true, 18: true}
	for i := range a {
		if same[i] != reflect.DeepEqual(a[i], b[i]) {
			t.Errorf("value %d: equal=%v between installations", i, reflect.DeepEqual(a[i], b[i]))
		}
	}
	Use(Install20261119)
	if !strings.Contains(ownedText()[12], "m3-install-f18bcf15-20261119") || !strings.Contains(catalogSQL(), "'ac_m3_dcaab8a3b8ff'") || strings.Contains(catalogSQL(), "fc288b41952c") {
		t.Fatal("guarded text or catalog SQL not rebound")
	}
}

func TestValidCPAccount(t *testing.T) {
	for _, id := range []uint32{987, 986, 100, 998} {
		if !validCPAccount(cpAccount(id, id)) || !fixedAccount(cpAccount(id, id)) {
			t.Fatalf("system ID %d refused", id)
		}
	}
	bad := map[string]AccountSpec{
		"root":                     {CPUser, 0, 0, CPGecos, NoHome, NoLogin},
		"object store 61003":       cpAccount(ObjectStoreU, ObjectStoreU),
		"node 61002":               cpAccount(NodeUID, NodeGID),
		"smoke 61001":              cpAccount(SmokeUID, SmokeUID),
		"forwarding uid":           cpAccount(ForwardUID, 987),
		"forwarding gid":           cpAccount(987, ForwardGID),
		"regular user":             cpAccount(1000, 1000),
		"below system range":       cpAccount(99, 99),
		"runtime range":            cpAccount(RuntimeUIDBase, RuntimeUIDBase),
		"other name":               {"agents-cloud-cp2", 987, 987, CPGecos, NoHome, NoLogin},
		"other gecos":              {CPUser, 987, 987, "", NoHome, NoLogin},
		"home":                     {CPUser, 987, 987, CPGecos, "/var/lib/agents-cloud-cp", NoLogin},
		"shell":                    {CPUser, 987, 987, CPGecos, NoHome, "/bin/bash"},
		"gid outside system range": cpAccount(987, 1001),
	}
	for name, a := range bad {
		if validCPAccount(a) || fixedAccount(a) {
			t.Errorf("%s accepted", name)
		}
	}
	if fixedAccount(AccountSpec{ForwardUser, ForwardUID, ForwardGID, "", ForwardHome, "/bin/sh"}) || fixedAccount(AccountSpec{NodeUser, 61003, 61003, "", NoHome, NoLogin}) || fixedAccount(AccountSpec{Name: "root"}) {
		t.Fatal("look-alike fixed account accepted")
	}
	if fixedAccountName("root") || !fixedAccountName(CPUser) {
		t.Fatal("fixed account names differ")
	}
}

// TestRevokedNodeDownForms: only the exact no-process forms are a revoked,
// stopped node unit, only for the node, and only when the plan says revoked.
func TestRevokedNodeDownForms(t *testing.T) {
	u := func(active, sub string, pid int) UnitState {
		return UnitState{LoadState: "loaded", ActiveState: active, SubState: sub, MainPID: pid}
	}
	for _, s := range []UnitState{u("failed", "failed", 0), u("inactive", "dead", 0), u("activating", "auto-restart", 0)} {
		if !revokedNodeDown(s) || !installUnitAccepted(NodeUnit, s, true) {
			t.Fatalf("revoked node form refused: %+v", s)
		}
		if installUnitAccepted(NodeUnit, s, false) {
			t.Fatalf("down node accepted without revocation: %+v", s)
		}
		if s.ActiveState != "inactive" && installUnitAccepted(HelperUnit, s, true) {
			t.Fatalf("helper accepted in the node's revoked form: %+v", s)
		}
		if installUnitAccepted(CPUnit, s, true) {
			t.Fatalf("control plane accepted down: %+v", s)
		}
	}
	for _, s := range []UnitState{
		u("failed", "failed", 3002), u("inactive", "dead", 3002), u("activating", "auto-restart", 3002),
		u("failed", "dead", 0), u("failed", "exited", 0), u("inactive", "failed", 0), u("activating", "start", 0),
		u("activating", "start-pre", 0), u("deactivating", "stop-sigterm", 0), u("reloading", "reload", 0),
		u("active", "exited", 0), u("active", "auto-restart", 0), u("maintenance", "dead", 0), u("", "", 0),
	} {
		if revokedNodeDown(s) || installUnitAccepted(NodeUnit, s, true) {
			t.Fatalf("look-alike node state accepted: %+v", s)
		}
	}
	if !installUnitAccepted(NodeUnit, u("active", "running", 3002), false) || !installUnitAccepted(HelperUnit, u("inactive", "dead", 0), false) || installUnitAccepted(NetworkUnit, u("active", "running", 1), true) {
		t.Fatal("running or cleanly stopped forms differ")
	}
}

// TestRevocationIsObservedReadOnly: the revoked path never revokes; plan and
// the recheck read the node row in one read-only snapshot.
func TestRevocationIsObservedReadOnly(t *testing.T) {
	if !strings.HasPrefix(controlPlaneSQL, "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n") || !strings.Contains(controlPlaneQuery, "'revoked',revoked_at IS NOT NULL") {
		t.Fatal("control-plane snapshot is not the read-only revocation observation")
	}
	for _, w := range []string{"INSERT", "UPDATE", "DELETE", "REVOKE", "ALTER", "DROP", "CREATE", "GRANT", "TRUNCATE", "CALL", "nextval", "pg_advisory"} {
		if strings.Contains(strings.SplitN(controlPlaneSQL, "\n", 2)[1], w) {
			t.Fatalf("control-plane snapshot contains %s", w)
		}
	}
	var b bytes.Buffer
	PrintAllowlist(&b)
	if !strings.Contains(b.String(), "observed Revoked in that snapshot; no revocation step") {
		t.Fatal("allowlist does not state the observed revocation")
	}
}

func TestPrintAllowlistNamesTheInstallation(t *testing.T) {
	var b bytes.Buffer
	PrintAllowlist(&b)
	out := b.String()
	for _, want := range []string{"installation: " + selected.Name, ReservedNodeID, DatabaseName, ToolDir, ToolSHA256, Stage, selected.Inputs[0], selected.Inputs[1], "uid and gid from the cp-prepare receipt"} {
		if !strings.Contains(out, want) {
			t.Fatalf("allowlist omits %s", want)
		}
	}
	for _, other := range installations {
		if other != selected && (strings.Contains(out, other.ReservedNodeID) || strings.Contains(out, other.ToolDir) || strings.Contains(out, other.Name)) {
			t.Fatalf("allowlist of %s names %s", selected.Name, other.Name)
		}
	}
	if strings.Contains(out, "uid 987") || strings.Contains(out, "uid 61003") {
		t.Fatal("allowlist assumes a control-plane ID")
	}
}

// TestOwnedReasonControlPlaneGID: a process holding only the receipt-bound
// control-plane GID is owned even when that GID differs from the UID (the
// lab02 account is 987/987, so the fixture cannot tell the two apart).
func TestOwnedReasonControlPlaneGID(t *testing.T) {
	cp := cpAccount(986, 985)
	p := Process{PID: 5302, UIDs: []uint32{1500, 1500, 1500, 1500}, GIDs: []uint32{1500, 985, 1500, 1500}, Exe: "/usr/bin/sleep", Cgroup: "/system.slice/other.service"}
	if r := ownedReason(p, false, cp); r != "installation or runtime gid" {
		t.Fatalf("control-plane gid not owned: %q", r)
	}
	if r := ownedReason(p, false, AccountSpec{}); r != "" {
		t.Fatalf("unrelated process owned before the account is known: %q", r)
	}
}
