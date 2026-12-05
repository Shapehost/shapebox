package m3teardown

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// TestM5PendingValuesAreTheOnlyStandIns: for each M5 installation, every
// value a later window gives is listed in M5Spec.Pending and holds a
// stand-in. No other value does, and no value is left from the synthetic
// draft. The r4 pin PR is complete exactly when the bound installation's
// Pending is empty and this test still passes: since the W6 r4 pin PR (REV_S5
// step 13) the W2⁗ install (InstallM520261204) has nothing pending. The first
// install (InstallM520261120), the W2′ install (InstallM520261122), the W2″
// install (InstallM520261127) and the W2‴ install (InstallM520261130) are
// records that are never pinned further. Their pending sets stay as they
// were.
func TestM5PendingValuesAreTheOnlyStandIns(t *testing.T) {
	byInstall := map[*Installation]map[string]bool{}
	for _, c := range []struct {
		in         *Installation
		transition TransitionState
		// The only fields that may be pending: what the later windows give.
		// The pin PR only removes entries.
		allowed []string
	}{
		{InstallM520261120, m5SuccessTransition, []string{"M5.FaultCheckpoint", "M5.FaultOwner", "M5.HandoffConfigSHA256", "M5.HandoffReceiptSHA256", "M5.HandoffStage", "M5.HandoffWork",
			"M5.TargetHelperUnitSHA256", "M5.TargetNodeUnitSHA256", "M5.TargetPreflightSHA256", "M5.Transition"}},
		// The W2′ reinstall: the first part of the W6 r4 pin PR filled the
		// W3′ and W4 values (TestM5W3pW4RecordedValues), so only W5's counts
		// may still be pending.
		{InstallM520261122, m5RerunSuccessTransition, []string{"M5.Transition"}},
		// The W2″ reinstall (CurrentM5 from REV_S3 step 9 to REV_S4 step 9;
		// M-C tore it down): every W3″, W4″ and W5″ value stays pending.
		{InstallM520261127, m5RerunSuccessTransition, []string{"M5.DeliveryStage", "M5.FaultCheckpoint", "M5.FaultOwner", "M5.HandoffConfigSHA256", "M5.HandoffReceiptSHA256",
			"M5.HandoffStage", "M5.HandoffWork", "M5.TargetHelperUnitSHA256", "M5.TargetNodeUnitSHA256", "M5.TargetPreflightSHA256", "M5.Transition"}},
		// The W2‴ reinstall (CurrentM5 from REV_S4 step 9 to REV_S5 step 9):
		// the M-D PR filled the W3‴ and W4‴ values
		// (TestM5W3pppW4pppRecordedValues), so only W5‴'s counts are pending
		// (for good: W5‴ stopped at I.5, and M-D tore it down).
		{InstallM520261130, m5RerunSuccessTransition, []string{"M5.Transition"}},
		// The W2⁗ reinstall (CurrentM5 since REV_S5 step 9): the W6 r4 pin PR
		// (REV_S5 step 13) filled every W3⁗, W4⁗ and W5⁗ value
		// (TestM5W3ppppW5ppppRecordedValues), so nothing may be pending.
		{InstallM520261204, m5RerunSuccessTransition, nil},
	} {
		t.Run(c.in.Name, func(t *testing.T) {
			byInstall[c.in] = checkPendingStandIns(t, c.in, c.transition, c.allowed)
		})
	}
	used := map[string]bool{}
	for _, u := range byInstall {
		for v := range u {
			used[v] = true
		}
	}
	for v, tag := range standIns {
		if !used[v] {
			t.Errorf("stand-in %s (%q) is no longer used: remove it", tag, v)
		}
	}
	// No two installations share a stand-in, so filling one never hides
	// another's.
	owner := map[string]string{}
	for in, u := range byInstall {
		for v := range u {
			if o, ok := owner[v]; ok {
				t.Errorf("stand-in %q (%s) is used by both %s and %s", v, standIns[v], o, in.Name)
			}
			owner[v] = in.Name
		}
	}
}

// checkPendingStandIns checks one installation's pending list against its
// stand-ins and returns the stand-in values it uses.
func checkPendingStandIns(t *testing.T, in *Installation, transition TransitionState, allowed []string) map[string]bool {
	t.Helper()
	pending := map[string]bool{}
	for _, p := range in.M5.Pending {
		if pending[p.Field] || p.Window == "" || p.Source == "" {
			t.Fatalf("pending entry %+v is a duplicate or names no window or source", p)
		}
		pending[p.Field] = true
	}
	values := map[string]string{}
	m5StringValues("", reflect.ValueOf(in).Elem(), values)
	delete(values, "M5.Pending") // the list itself (its strings are paths)
	for k := range values {
		if strings.HasPrefix(k, "M5.Pending[") {
			delete(values, k)
		}
	}
	used := map[string]bool{}
	for path, v := range values {
		if strings.Contains(strings.ToUpper(v), "SYNTHETIC") || strings.Contains(v, "5YNTH") || strings.Contains(v, "5a5a5a5a") || strings.Contains(v, "5b5b5b5b") {
			t.Errorf("%s still holds a synthetic draft value %q", path, v)
		}
		if tag, ok := standIns[v]; ok {
			used[v] = true
			if !pending[path] {
				t.Errorf("%s holds the stand-in %q (%s) but is not listed as pending", path, v, tag)
			}
		} else if pending[path] {
			t.Errorf("%s is listed as pending but holds %q, not a stand-in: drop it from Pending", path, v)
		}
	}
	for field := range pending {
		if field == "M5.Transition" {
			continue
		}
		if _, ok := values[field]; !ok {
			t.Errorf("pending field %s does not exist", field)
		}
	}
	// The counts are pending as a whole while they are the runbook's
	// expected success path; the pin PR replaces them with W5's observed
	// counts and drops the entry.
	if pending["M5.Transition"] && in.M5.Transition != transition {
		t.Errorf("M5.Transition is pending but is not the expected success path: %+v", in.M5.Transition)
	}
	// The proof's G4 checkpoint and owner come from the same record.
	if pending["M5.FaultCheckpoint"] != pending["M5.FaultOwner"] {
		t.Error("the proof's G4 checkpoint and owner come from the same record")
	}
	got := make([]string, 0, len(pending))
	for f := range pending {
		got = append(got, f)
	}
	sort.Strings(got)
	for _, f := range got {
		if !contains(allowed, f) {
			t.Errorf("%s became pending: recorded values are never pending again", f)
		}
	}
	return used
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// TestM5RecordedValues binds every recorded value to the evidence it was
// copied from: the W2 report (D receipts and outputs) and the W3b report (F.0
// stage, the settled G4 record). A value in the spec that the report does not
// state verbatim refuses.
func TestM5RecordedValues(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	w2 := read("../../docs/reports/m5-lab02-w2-2026-11-21.md")
	w3b := read("../../docs/reports/m5-lab02-w3b-2026-11-21.md")
	in, s := InstallM520261120, InstallM520261120.M5
	for _, c := range []struct {
		name, value, report string
	}{
		{"Day", "`" + in.Day + "`", w2},
		{"BootID", in.BootID, w2},
		{"ReservedNodeID", in.ReservedNodeID, w2},
		{"DatabaseName", in.DatabaseName, w2},
		{"DatabaseRole", in.DatabaseRole, w2},
		{"ToolDir", in.ToolDir, w2},
		{"ToolSHA256", in.ToolSHA256, w2},
		{"ToolTestSHA256", in.ToolTestSHA256, w2},
		{"ToolKeySHA256", in.ToolKeySHA256, w2},
		{"CPUnitSHA256", in.CPUnitSHA256, w2},
		{"ControlPlaneSHA256", in.ControlPlaneSHA256, w2},
		{"VMCTLSHA256", in.VMCTLSHA256, w2},
		{"NodeAgentSHA256", in.NodeAgentSHA256, w2},
		{"FragmentSHA256", in.FragmentSHA256, w2},
		{"ServicePlanPrefix", in.ServicePlanPrefix, w2},
		{"AuthorizedKeyPrefix", in.AuthorizedKeyPrefix, w2},
		{"M5.HelperA", s.HelperA, w2},
		{"M5.HelperB", s.HelperB, w2},
		{"M5.CandidateName", s.CandidateName, w2},
		{"M5.RootSHA256", s.RootSHA256, w2},
		{"M5.DataSHA256", s.DataSHA256, w2},
		{"M5.LoopDevice", "**`" + s.LoopDevice + "`**", w2},
		{"M5.LabMountID", "`mount_id`, `super_options` | **`" + s.LabMountID + "`**", w2},
		{"M5.DataMountID/DataDevice", "device `" + s.DataDevice + "`, mount ID " + s.DataMountID, w2},
		{"M5.Image", s.Image, w2},
		{"M5.ImageBytes", "`image_bytes` | `/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs`, 68,719,476,736", w2},
		{"Layout.ForwardUID/GID", fmt.Sprintf("UID **%d** / GID **%d**", in.Layout.ForwardUID, in.Layout.ForwardGID), w2},
		{"M5.DeliveryStage", s.DeliveryStage, w3b},
		{"M5.DeliveryToolSHA256", s.DeliveryToolSHA256, w3b},
		{"M5.FaultState", s.FaultState + "/bd04633b", w3b},
	} {
		if c.value == "" || !strings.Contains(c.report, c.value) {
			t.Errorf("%s = %q is not stated in its window report", c.name, c.value)
		}
	}
	if s.ImageBytes != 68719476736 {
		t.Errorf("image bytes %d", s.ImageBytes)
	}
	// The five receipts with each command's start, one table row each.
	for name, sha := range in.ReceiptPrefixes {
		if len(sha) != 64 {
			t.Errorf("receipt %s is bound by a prefix only: %s", name, sha)
		}
		row := fmt.Sprintf("| `%s.json` | `%s` | %s |", name, sha, in.CommandStarts[name])
		if !strings.Contains(w2, row) {
			t.Errorf("W2 report has no receipt row %s", row)
		}
	}
	if len(in.ReceiptPrefixes) != 5 || len(in.CommandStarts) != 5 || in.JournalPrefix != "" {
		t.Error("the W2 journal binding is five receipts, five command starts and no journal hash (PR #529)")
	}
	if in.JournalFrom > in.CommandStarts["data-fs"] || in.CommandStarts["node-prepare"] > in.JournalTo {
		t.Errorf("journal window %s-%s does not contain the command starts", in.JournalFrom, in.JournalTo)
	}
	for i, want := range []string{"/opt/agents-cloud-lab/release-m3-188b31a0-20261121", "/opt/agents-cloud-lab/release-m3-da882443-20261121",
		"/var/lib/agents-cloud/linux-images/candidate-aXSTmFd4", "/opt/agents-cloud-lab/release-v1.16.0-x86_64"} {
		if in.Inputs[i] != want || !strings.Contains(w2, want) {
			t.Errorf("input %d: %s, W2 report names %s", i, in.Inputs[i], want)
		}
	}
	if in.FragmentSHA256 != "5be9bc9875e945ccc61862c2d780ea949371cf7e3faaa1e40bfead15281377e4" {
		t.Errorf("the M5 fragment text no longer hashes to route-account's fragment_sha256: %s", in.FragmentSHA256)
	}
	for _, r := range s.FaultSettled {
		if !strings.Contains(w3b, r.Checkpoint) || !strings.Contains(w3b, r.Owner) {
			t.Errorf("settled G4 record %+v not in the W3b report", r)
		}
	}
}

// TestM5PinChecklistNamesEveryPendingValue: runbook M.0's r4 pin PR checklist
// names every pending field of the bound installation (CurrentM5), so the
// post-W5 PR is mechanical.
func TestM5PinChecklistNamesEveryPendingValue(t *testing.T) {
	b, err := os.ReadFile("../../docs/runbooks/m5-lab02-installed-transition.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	i := strings.Index(text, "#### r4 pin PR checklist")
	if i < 0 {
		t.Fatal("runbook M.0 has no r4 pin PR checklist")
	}
	j := strings.Index(text[i+1:], "\n#### ")
	if j < 0 {
		t.Fatal("checklist section not terminated")
	}
	list := text[i : i+1+j]
	for _, p := range CurrentM5.M5.Pending {
		if !strings.Contains(list, "`"+p.Field+"`") {
			t.Errorf("checklist omits %s", p.Field)
		}
	}
}

// TestM5UnpinnedRefusesAtPlanAndApply: plan and apply both refuse while any
// value is pending, and still refuse when Pending is emptied but a stand-in
// is left (the runtime guard does not rely on the pin PR's tests having run).
// Both refuse before touching the host or the state directory: the Env has
// no Host, and its empty Root stays empty (a guard that let them on would
// fail on the nil Host or write only under that directory). It holds for the
// bound W2⁗ installation, whose W3⁗-W5⁗ values are all filled (a pending
// entry or a stand-in put back refuses again), for the W2‴
// record, whose W3‴ and W4‴ values are filled and only W5‴'s counts are
// pending, for the W2″
// record, whose W3″-W5″ values stay pending, for the W2′ record, whose W3′
// and W4 values are filled and only W5's counts are pending, and for the
// first install's record.
func TestM5UnpinnedRefusesAtPlanAndApply(t *testing.T) {
	for _, c := range []struct {
		in *Installation
		// the plan refusal with Pending as recorded, and the sorted
		// stand-in fields once Pending is emptied ("" when none is left)
		pending, standIns string
	}{
		{InstallM520261204, "", ""},
		{InstallM520261130, "1 M5 installation values are still pending (M5.Transition)", ""},
		{InstallM520261127, "11 M5 installation values are still pending (M5.DeliveryStage, M5.FaultCheckpoint, ",
			"M5.DeliveryStage, M5.FaultCheckpoint, M5.FaultOwner, M5.HandoffConfigSHA256, M5.HandoffReceiptSHA256, M5.HandoffStage, M5.HandoffWork, M5.TargetHelperUnitSHA256, M5.TargetNodeUnitSHA256, M5.TargetPreflightSHA256 still hold stand-ins"},
		{InstallM520261122, "1 M5 installation values are still pending (M5.Transition)", ""},
		{InstallM520261120, "still pending (M5.FaultCheckpoint, M5.FaultOwner, ",
			"M5.FaultCheckpoint, M5.FaultOwner, M5.HandoffConfigSHA256, M5.HandoffReceiptSHA256, M5.HandoffStage, M5.HandoffWork, M5.TargetHelperUnitSHA256, M5.TargetNodeUnitSHA256, M5.TargetPreflightSHA256 still hold stand-ins"},
	} {
		t.Run(c.in.Name, func(t *testing.T) { checkUnpinnedRefuses(t, c.in, c.pending, c.standIns) })
	}
}

func checkUnpinnedRefuses(t *testing.T, base *Installation, pendingErr, standInErr string) {
	ctx := context.Background()
	root := t.TempDir()
	refuse := func(want string) {
		t.Helper()
		if _, _, err := (&Env{Root: root}).Plan(ctx, PlanOptions{BootID: BootID, Revocation: RevocationRevoked, Database: DatabaseDrop}); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("plan: %v, want %q", err, want)
		}
		if _, err := (&Env{Root: root}).Apply(ctx, strings.Repeat("a", 64)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("apply: %v, want %q", err, want)
		}
		if left, _ := os.ReadDir(root); len(left) != 0 {
			t.Fatalf("plan or apply wrote %v", left)
		}
	}
	useInstall(t, base)
	if len(base.M5.Pending) != 0 {
		refuse(pendingErr)
	} else if pendingErr != "" {
		t.Fatalf("%s has nothing pending: no pending refusal %q", base.Name, pendingErr)
	}

	// Pending emptied, values left.
	in := *base
	spec := *in.M5
	spec.Pending = nil
	in.M5 = &spec
	useInstall(t, &in)
	if len(base.M5.Pending) == 0 {
		// The bound W2⁗ installation (the W6 r4 pin PR): a pending entry
		// put back refuses again, before any stand-in check.
		spec.Pending = []PendingValue{{"M5.Transition", "W5⁗ I-K", "put back"}}
		refuse("1 M5 installation values are still pending (M5.Transition)")
		spec.Pending = nil
	}
	if standInErr == "" {
		// The W2′ installation (and the W2‴ and W2⁗ ones) holds no stand-in
		// any more: emptying Pending alone passes the guard (the counts left at the expected success
		// path must then equal the live database at plan, which fails
		// closed). A stand-in put back into a filled value refuses again,
		// the delivery stage path included.
		if left := standInFields(&in); len(left) != 0 {
			t.Fatalf("stand-ins left %v", left)
		}
		if err := m5Unpinned(); err != nil {
			t.Fatalf("filled spec refused: %v", err)
		}
		first := InstallM520261120.M5
		spec.HandoffReceiptSHA256 = first.HandoffReceiptSHA256
		refuse("M5.HandoffReceiptSHA256 still hold stand-ins")
		spec.HandoffReceiptSHA256 = base.M5.HandoffReceiptSHA256
		spec.DeliveryStage = first.HandoffStage
		refuse("M5.DeliveryStage still hold stand-ins")
		spec.DeliveryStage = base.M5.DeliveryStage
		spec.FaultCheckpoint = first.FaultCheckpoint
		refuse("M5.FaultCheckpoint still hold stand-ins")
		spec.FaultCheckpoint = base.M5.FaultCheckpoint
		if err := m5Unpinned(); err != nil {
			t.Fatalf("restored spec refused: %v", err)
		}
		useInstall(t, Current)
		if err := m5Unpinned(); err != nil {
			t.Fatalf("r3 refused: %v", err)
		}
		return
	}
	// Every stand-in field is named.
	refuse(standInErr)

	// One stand-in left among filled values is enough.
	spec.DeliveryStage = LabRoot + "/m5-delivery-ec0c3532-20261128"
	spec.FaultCheckpoint, spec.FaultOwner = strings.Repeat("1", 32), strings.Repeat("2", 32)
	spec.HandoffStage, spec.HandoffWork = LabRoot+"/m5-handoff-407fc408-20261123", "handoff"
	spec.HandoffConfigSHA256, spec.HandoffReceiptSHA256 = strings.Repeat("3", 64), strings.Repeat("4", 64)
	spec.TargetNodeUnitSHA256, spec.TargetHelperUnitSHA256 = strings.Repeat("5", 64), strings.Repeat("6", 64)
	if got := standInFields(&in); !reflect.DeepEqual(got, []string{"M5.TargetPreflightSHA256"}) {
		t.Fatalf("stand-ins left %v", got)
	}
	refuse("M5.TargetPreflightSHA256 still hold stand-ins")

	// All filled: the guard passes (plan then goes on to its own checks).
	spec.TargetPreflightSHA256 = strings.Repeat("7", 64)
	if err := m5Unpinned(); err != nil {
		t.Fatalf("pinned spec refused: %v", err)
	}
	// r3 has no M5 part: the guard never applies to it.
	useInstall(t, Current)
	if err := m5Unpinned(); err != nil {
		t.Fatalf("r3 refused: %v", err)
	}
}
