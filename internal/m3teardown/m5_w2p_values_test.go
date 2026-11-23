package m3teardown

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The W2′ reinstall's evidence: the W2′ report (part D, 22 November) and
// the W1′ report (releases A2/B2 on lab02).
func w2pReports(t *testing.T) (w2p, w1p string) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return read("../../docs/reports/m5-lab02-w2p-2026-11-22.md"), read("../../docs/reports/m5-lab02-w1p-2026-11-22.md")
}

// m5W2pProblems lists every value of in that the W2′ and W1′ reports do not
// state exactly as bound. Most rows are the W2′ report's "What step 9 needs
// from D" table, rebuilt from the installation's own values, so a changed
// value no longer matches its row. The values that table states only as
// "unchanged" (the candidate, kernel, Firecracker, jailer, the handoff and
// delivery tools) must equal the first install's, and the report must show
// their abbreviated form. It returns nil for the bound installation
// (TestM5W2pRecordedValues), and a mutant of any value is caught
// (TestM5W2pRecordedValuesCatchMutations).
func m5W2pProblems(in *Installation, w2p, w1p string) []string {
	var out []string
	s, first := in.M5, InstallM520261120
	row := func(name, text, report string) {
		if !strings.Contains(report, text) {
			out = append(out, fmt.Sprintf("%s: the report has no %q", name, text))
		}
	}
	short := func(h string) string {
		if len(h) != 64 {
			return "<not 64 hex: " + h + ">"
		}
		return h[:8] + "…" + h[60:]
	}
	same := func(name, got, want string) {
		if got != want {
			out = append(out, fmt.Sprintf("%s = %q, want %q", name, got, want))
		}
	}
	day := strings.ReplaceAll(in.Day, "-", "")
	row("Day", fmt.Sprintf("| `Day` | `%s` |", in.Day), w2p)
	// Name, anchors and stage are this install's own: never the M-A ones.
	same("Name", in.Name, "m5-"+day)
	same("Stage", in.Stage, LabRoot+"/m5-teardown-"+day)
	if in.Name == first.Name || in.Stage == first.Stage {
		out = append(out, "Name or Stage is the first install's: its anchors and stage are M-A's, still on lab02")
	}
	row("BootID", fmt.Sprintf("| `BootID` | `%s` |", in.BootID), w2p)
	row("ReservedNodeID", fmt.Sprintf("| `ReservedNodeID` | `%s` |", in.ReservedNodeID), w2p)
	row("ReservedNodeID (identity)", fmt.Sprintf("**`node_id=%s`**", in.ReservedNodeID), w2p)
	row("DatabaseName/Role", fmt.Sprintf("| `DatabaseName`, `DatabaseRole` | `%s`, `%s` |", in.DatabaseName, in.DatabaseRole), w2p)
	row("DatabaseName/Role (cp-prepare)", fmt.Sprintf("name **`%s`**, role **`%s`**", in.DatabaseName, in.DatabaseRole), w2p)
	row("ToolDir", fmt.Sprintf("| `ToolDir`, `TicketSource` | `%s`, `…/%s` |", in.ToolDir, filepath.Base(in.TicketSource)), w2p)
	row("TicketSource", fmt.Sprintf("`ticket_source_removed` `%s`", in.TicketSource), w2p)
	same("TicketSource", in.TicketSource, in.ToolDir+"/node.ticket")
	row("ToolSHA256", fmt.Sprintf("| `ToolSHA256` | `%s` |", in.ToolSHA256), w2p)
	row("ToolTestSHA256", fmt.Sprintf("the pin is `%s`, and r4's rule is `Optional`", in.ToolTestSHA256), w2p)
	row("ToolKeyMode/SHA256", fmt.Sprintf("| `ToolKeyMode`, `ToolKeySHA256` | `%04o`, `%s` |", in.ToolKeyMode, in.ToolKeySHA256), w2p)
	row("ControlPlane/VMCTL", fmt.Sprintf("`/opt/agents-cloud/bin/control-plane` `%s` (A2), `/opt/agents-cloud/bin/vmctl` `%s` (A2)", in.ControlPlaneSHA256, in.VMCTLSHA256), w2p)
	row("CPUnitSHA256", fmt.Sprintf("| unit | `/etc/systemd/system/agents-cloud-control-plane.service` `%s` |", in.CPUnitSHA256), w2p)
	row("NodeAgentSHA256", fmt.Sprintf("| `guest_agent_sha256`, `node_agent_sha256` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356`, `%s` (`HELPER_A2`) |", in.NodeAgentSHA256), w2p)
	row("M5.HelperA", fmt.Sprintf("| `M5.HelperA` | `%s` (`HELPER_A2`) |", s.HelperA), w2p)
	same("M5.HelperA", s.HelperA, in.NodeAgentSHA256)
	// Release A2's signed rows and HELPER_B2 (W1′ B.2, the audit's A2.2).
	row("ControlPlane (W1′)", fmt.Sprintf("| `bin/control-plane` | `%s` (29,166,218 B) | same |", in.ControlPlaneSHA256), w1p)
	row("VMCTL (W1′)", fmt.Sprintf("| `bin/vmctl` | `%s` (22,224,972 B) | same |", in.VMCTLSHA256), w1p)
	row("HelperA/B (W1′)", fmt.Sprintf("| `HELPER_A2` / `HELPER_B2` (audit A2.2) | `%s` (29,123,550 B) / `%s` (29,124,008 B) |", s.HelperA, s.HelperB), w1p)
	row("FragmentSHA256", fmt.Sprintf("| `FragmentSHA256` | `%s` (= W2) |", in.FragmentSHA256), w2p)
	same("FragmentSHA256", in.FragmentSHA256, "5be9bc9875e945ccc61862c2d780ea949371cf7e3faaa1e40bfead15281377e4")
	row("ServicePlanPrefix", fmt.Sprintf("| `ServicePlanPrefix` | `%s` |", in.ServicePlanPrefix), w2p)
	row("AuthorizedKeyPrefix", fmt.Sprintf("| `AuthorizedKeyPrefix` | `%s` |", in.AuthorizedKeyPrefix), w2p)
	row("SSHActive/RelayProjectPercent", fmt.Sprintf("| `SSHActive`, `RelayProjectPercent` | `%t` (reloaded), `%d` |", in.SSHActive, in.RelayProjectPercent), w2p)
	row("Layout.ForwardUID/GID", fmt.Sprintf("| `Layout.ForwardUID`/`ForwardGID` | `%d`/`%d` |", in.Layout.ForwardUID, in.Layout.ForwardGID), w2p)
	same("JournalPrefix", in.JournalPrefix, "")
	// The five receipts with each command's start, one table row each.
	if len(in.ReceiptPrefixes) != 5 || len(in.CommandStarts) != 5 {
		out = append(out, "the journal binding is five receipts and five command starts")
	}
	prev := in.JournalFrom
	for _, name := range []string{"data-fs", "route-account", "cp-prepare", "cp-start", "node-prepare"} {
		sha, start := in.ReceiptPrefixes[name], in.CommandStarts[name]
		if len(sha) != 64 {
			out = append(out, fmt.Sprintf("receipt %s is bound by a prefix only: %q", name, sha))
		}
		row("receipt "+name, fmt.Sprintf("| `%s.json` | `%s` | %s |", name, sha, start), w2p)
		if start <= prev {
			out = append(out, fmt.Sprintf("command %s starts at %s, not after %s", name, start, prev))
		}
		prev = start
	}
	if prev >= in.JournalTo {
		out = append(out, fmt.Sprintf("journal window ends at %s, before the last command start %s", in.JournalTo, prev))
	}
	// The lab filesystem.
	row("M5.LoopDevice/LabMountID", fmt.Sprintf("| `M5.LoopDevice`, lab mount ID | `%s`, `%s` (the data XFS is mount %s, `%s`) |", s.LoopDevice, s.LabMountID, s.DataMountID, s.DataDevice), w2p)
	row("M5 lab filesystem", fmt.Sprintf("| `M5.ImageBytes`, `ImageDir`, `Image`, `FSLabel`, `SharedSource` | `%d`, `%s`, `…/%s`, `%s`, `%s` |", s.ImageBytes, s.ImageDir, filepath.Base(s.Image), s.FSLabel, s.SharedSource), w2p)
	same("M5.Image", filepath.Dir(s.Image), s.ImageDir)
	row("M5.Image (data-fs)", fmt.Sprintf("| `image`, `image_bytes` | `%s`, 68,719,476,736", s.Image), w2p)
	if s.ImageBytes != 68719476736 {
		out = append(out, fmt.Sprintf("image bytes %d", s.ImageBytes))
	}
	// The candidate is W1's, reused: W2′'s minimal-verify pins are
	// byte-equal to W1's, so the full values are the first install's.
	row("M5.Candidate", fmt.Sprintf("| `M5.CandidateName`, `RootSHA256`, `DataSHA256` | `%s`, `%s`, `%s` |", s.CandidateName, short(s.RootSHA256), short(s.DataSHA256)), w2p)
	same("M5.CandidateName", s.CandidateName, first.M5.CandidateName)
	same("M5.RootSHA256", s.RootSHA256, first.M5.RootSHA256)
	same("M5.DataSHA256", s.DataSHA256, first.M5.DataSHA256)
	row("Firecracker/Jailer/Kernel", fmt.Sprintf("| `FirecrackerSHA256`, `JailerSHA256`, `M5.KernelSHA256` | unchanged (`%s…`, `%s…`, `%s…`) |", in.FirecrackerSHA256[:8], in.JailerSHA256[:8], s.KernelSHA256[:8]), w2p)
	same("FirecrackerSHA256", in.FirecrackerSHA256, first.FirecrackerSHA256)
	same("JailerSHA256", in.JailerSHA256, first.JailerSHA256)
	same("M5.KernelSHA256", s.KernelSHA256, first.M5.KernelSHA256)
	// Inputs: A2, B2, the candidate, Firecracker (W1′ C.2 names the two
	// release directories).
	if len(in.Inputs) != 4 {
		out = append(out, fmt.Sprintf("inputs %v", in.Inputs))
	} else {
		row("Inputs", fmt.Sprintf("| `Inputs` | `%s`, `%s` (B2, W1′), `%s`, `%s`.", in.Inputs[0], in.Inputs[1], in.Inputs[2], in.Inputs[3]), w2p)
		row("Inputs (W1′ C.2)", fmt.Sprintf("| **release dir on lab02** | **`%s`** (`extracted/`) | **`%s`** (`extracted/`) |", in.Inputs[0], in.Inputs[1]), w1p)
		same("Inputs[2]", in.Inputs[2], DataRoot+"/linux-images/"+s.CandidateName)
		same("Inputs[3]", in.Inputs[3], first.Inputs[3])
	}
	// Unchanged by the re-freeze (G12 D6); the frozen copies bind the bytes.
	same("M5.HandoffToolSHA256", s.HandoffToolSHA256, first.M5.HandoffToolSHA256)
	same("M5.DeliveryToolSHA256", s.DeliveryToolSHA256, first.M5.DeliveryToolSHA256)
	same("M5.FaultState", s.FaultState, first.M5.FaultState)
	pending := pendingFieldList(s)
	if contains(pending, "M5.FaultCheckpoint") && len(s.FaultSettled) != 0 {
		out = append(out, "W3′ starts m5-g4-fault empty: no settled record until the pin PR adds an observed one")
	}
	if contains(pending, "M5.Transition") && s.Transition != m5RerunSuccessTransition {
		out = append(out, fmt.Sprintf("pending transition counts are not the rerun's success path: %+v", s.Transition))
	}
	if s.Abandon != nil {
		out = append(out, "the W2′ installation is the success path")
	}
	return out
}

func pendingFieldList(s *M5Spec) []string {
	var out []string
	for _, p := range s.Pending {
		out = append(out, p.Field)
	}
	return out
}

// TestM5W2pRecordedValues binds every recorded value of the W2′ reinstall
// to the evidence it was copied from: the W2′ report (D receipts and
// outputs, its step-9 table) and the W1′ report (release A2/B2).
func TestM5W2pRecordedValues(t *testing.T) {
	w2p, w1p := w2pReports(t)
	for _, p := range m5W2pProblems(InstallM520261122, w2p, w1p) {
		t.Error(p)
	}
}

// TestM5W2pRecordedValuesCatchMutations: changing any one recorded value
// (mostly to the first install's value, the likeliest copy error) is caught.
func TestM5W2pRecordedValuesCatchMutations(t *testing.T) {
	w2p, w1p := w2pReports(t)
	first, f5 := InstallM520261120, InstallM520261120.M5
	for name, mutate := range map[string]func(in *Installation, s *M5Spec){
		"Name":               func(in *Installation, s *M5Spec) { in.Name = first.Name },
		"Stage":              func(in *Installation, s *M5Spec) { in.Stage = first.Stage },
		"Day":                func(in *Installation, s *M5Spec) { in.Day = first.Day },
		"JournalTo":          func(in *Installation, s *M5Spec) { in.JournalTo = "15:06:00" },
		"JournalFrom":        func(in *Installation, s *M5Spec) { in.JournalFrom = "15:03:00" },
		"CommandStarts":      func(in *Installation, s *M5Spec) { in.CommandStarts["cp-start"] = "15:04:24" },
		"BootID":             func(in *Installation, s *M5Spec) { in.BootID = in.BootID[:35] + "9" },
		"ReservedNodeID":     func(in *Installation, s *M5Spec) { in.ReservedNodeID = first.ReservedNodeID },
		"DatabaseName":       func(in *Installation, s *M5Spec) { in.DatabaseName = first.DatabaseName },
		"DatabaseRole":       func(in *Installation, s *M5Spec) { in.DatabaseRole = first.DatabaseRole },
		"ToolDir":            func(in *Installation, s *M5Spec) { in.ToolDir = first.ToolDir },
		"TicketSource":       func(in *Installation, s *M5Spec) { in.TicketSource = first.TicketSource },
		"ToolSHA256":         func(in *Installation, s *M5Spec) { in.ToolSHA256 = first.ToolSHA256 },
		"ToolTestSHA256":     func(in *Installation, s *M5Spec) { in.ToolTestSHA256 = first.ToolTestSHA256 },
		"ToolKeySHA256":      func(in *Installation, s *M5Spec) { in.ToolKeySHA256 = first.ToolKeySHA256 },
		"ToolKeyMode":        func(in *Installation, s *M5Spec) { in.ToolKeyMode = 0o600 },
		"CPUnitSHA256":       func(in *Installation, s *M5Spec) { in.CPUnitSHA256 = strings.Repeat("6", 64) },
		"ControlPlaneSHA256": func(in *Installation, s *M5Spec) { in.ControlPlaneSHA256 = first.ControlPlaneSHA256 },
		"VMCTLSHA256":        func(in *Installation, s *M5Spec) { in.VMCTLSHA256 = first.VMCTLSHA256 },
		"NodeAgentSHA256":    func(in *Installation, s *M5Spec) { in.NodeAgentSHA256 = first.NodeAgentSHA256 },
		"FirecrackerSHA256":  func(in *Installation, s *M5Spec) { in.FirecrackerSHA256 = strings.Repeat("9", 64) },
		"JailerSHA256":       func(in *Installation, s *M5Spec) { in.JailerSHA256 = strings.Repeat("8", 64) },
		"FragmentSHA256": func(in *Installation, s *M5Spec) {
			in.FragmentSHA256 = digest([]byte(fragmentText("M3", "ac-m5-forward")))
		},
		"JournalPrefix":       func(in *Installation, s *M5Spec) { in.JournalPrefix = strings.Repeat("a", 64) },
		"ServicePlanPrefix":   func(in *Installation, s *M5Spec) { in.ServicePlanPrefix = first.ServicePlanPrefix },
		"AuthorizedKeyPrefix": func(in *Installation, s *M5Spec) { in.AuthorizedKeyPrefix = first.AuthorizedKeyPrefix },
		"ReceiptPrefixes": func(in *Installation, s *M5Spec) {
			in.ReceiptPrefixes["node-prepare"] = first.ReceiptPrefixes["node-prepare"]
		},
		"ReceiptPrefixes count": func(in *Installation, s *M5Spec) { delete(in.ReceiptPrefixes, "cp-start") },
		"SSHActive":             func(in *Installation, s *M5Spec) { in.SSHActive = false },
		"RelayProjectPercent":   func(in *Installation, s *M5Spec) { in.RelayProjectPercent = 0 },
		"ForwardUID":            func(in *Installation, s *M5Spec) { l := *in.Layout; l.ForwardUID = 998; in.Layout = &l },
		"Inputs[0]":             func(in *Installation, s *M5Spec) { in.Inputs[0] = first.Inputs[0] },
		"Inputs[1]":             func(in *Installation, s *M5Spec) { in.Inputs[1] = first.Inputs[1] },
		"Inputs[2]":             func(in *Installation, s *M5Spec) { in.Inputs[2] = DataRoot + "/linux-images/candidate-other" },
		"Inputs[3]":             func(in *Installation, s *M5Spec) { in.Inputs[3] = LabRoot + "/release-v1.15.0-x86_64" },
		"Inputs count":          func(in *Installation, s *M5Spec) { in.Inputs = in.Inputs[:3] },
		"M5.HelperA":            func(in *Installation, s *M5Spec) { s.HelperA = f5.HelperA },
		"M5.HelperB":            func(in *Installation, s *M5Spec) { s.HelperB = f5.HelperB },
		"M5.LoopDevice":         func(in *Installation, s *M5Spec) { s.LoopDevice = "/dev/loop0" },
		"M5.LabMountID":         func(in *Installation, s *M5Spec) { s.LabMountID = "63" },
		"M5.DataMountID":        func(in *Installation, s *M5Spec) { s.DataMountID = "47" },
		"M5.DataDevice":         func(in *Installation, s *M5Spec) { s.DataDevice = "253:17" },
		"M5.ImageBytes":         func(in *Installation, s *M5Spec) { s.ImageBytes = 32768 << 20 },
		"M5.ImageDir":           func(in *Installation, s *M5Spec) { s.ImageDir = DataRoot + "/lab-m5-other" },
		"M5.Image":              func(in *Installation, s *M5Spec) { s.Image = s.ImageDir + "/other.xfs" },
		"M5.FSLabel":            func(in *Installation, s *M5Spec) { s.FSLabel = "ac-m5-other" },
		"M5.SharedSource":       func(in *Installation, s *M5Spec) { s.SharedSource = "/dev/vdc" },
		"M5.CandidateName":      func(in *Installation, s *M5Spec) { s.CandidateName = "candidate-other" },
		"M5.RootSHA256": func(in *Installation, s *M5Spec) {
			s.RootSHA256 = s.RootSHA256[:8] + strings.Repeat("0", 52) + s.RootSHA256[60:]
		},
		"M5.DataSHA256":         func(in *Installation, s *M5Spec) { s.DataSHA256 = strings.Repeat("d", 64) },
		"M5.KernelSHA256":       func(in *Installation, s *M5Spec) { s.KernelSHA256 = s.KernelSHA256[:8] + strings.Repeat("0", 56) },
		"M5.HandoffToolSHA256":  func(in *Installation, s *M5Spec) { s.HandoffToolSHA256 = strings.Repeat("4", 64) },
		"M5.DeliveryToolSHA256": func(in *Installation, s *M5Spec) { s.DeliveryToolSHA256 = strings.Repeat("e", 64) },
		"M5.FaultState":         func(in *Installation, s *M5Spec) { s.FaultState = LabRoot + "/m5-g4-fault-2" },
		"M5.FaultSettled":       func(in *Installation, s *M5Spec) { s.FaultSettled = f5.FaultSettled },
		"M5.Transition":         func(in *Installation, s *M5Spec) { s.Transition = m5SuccessTransition },
		"M5.Abandon":            func(in *Installation, s *M5Spec) { s.Abandon = &w3cAbandon },
	} {
		t.Run(name, func(t *testing.T) {
			// These two are bound only while W3′/W5 has not given them;
			// the pin PR binds the observed values instead.
			if p := map[string]string{"M5.FaultSettled": "M5.FaultCheckpoint", "M5.Transition": "M5.Transition"}[name]; p != "" && !contains(pendingFieldList(InstallM520261122.M5), p) {
				t.Skip("pinned")
			}
			in := copyInstallation(InstallM520261122)
			mutate(in, in.M5)
			if len(m5W2pProblems(in, w2p, w1p)) == 0 {
				t.Fatalf("mutant %s passed", name)
			}
		})
	}
	// The copies are independent: the bound installation still passes.
	if p := m5W2pProblems(InstallM520261122, w2p, w1p); len(p) != 0 {
		t.Fatalf("a mutant changed the bound installation: %v", p)
	}
}

// copyInstallation copies in, its M5 spec and every map and slice, so a
// test can change one value without touching the original.
func copyInstallation(in *Installation) *Installation {
	out := *in
	out.CommandStarts, out.ReceiptPrefixes = map[string]string{}, map[string]string{}
	for k, v := range in.CommandStarts {
		out.CommandStarts[k] = v
	}
	for k, v := range in.ReceiptPrefixes {
		out.ReceiptPrefixes[k] = v
	}
	out.Inputs = append([]string(nil), in.Inputs...)
	s := *in.M5
	s.Pending = append([]PendingValue(nil), in.M5.Pending...)
	s.FaultSettled = append([]FaultRecord(nil), in.M5.FaultSettled...)
	out.M5 = &s
	return &out
}

// TestM5CurrentIsTheW2pInstallation: the r4 command binds the W2′
// reinstall, and --abandon binds its W5 shape (runbook M-B). The first
// install and its abandon derivation stay the records M-A ran with: same
// name, stage, database, node and pending set as before.
func TestM5CurrentIsTheW2pInstallation(t *testing.T) {
	if CurrentM5 != InstallM520261122 || CurrentM5Abandon != InstallM5W5Abandon {
		t.Fatal("r4 binds the W2′ reinstall, and --abandon binds its W5 shape")
	}
	if w := InstallM5W5Abandon; w.Name != CurrentM5.Name || w.Stage != CurrentM5.Stage || w.DatabaseName != CurrentM5.DatabaseName || w.ReservedNodeID != CurrentM5.ReservedNodeID ||
		w.M5.Abandon == nil || w.M5.Abandon.Name != "w5-i2" || w.M5.HandoffReceiptSHA256 != CurrentM5.M5.HandoffReceiptSHA256 {
		t.Fatal("the W5 abandon binding is not the W2′ installation")
	}
	in := CurrentM5
	if in.Name != "m5-20261122" || in.Stage != "/opt/agents-cloud-lab/m5-teardown-20261122" || in.ReservedNodeID != "4f11d9de8b85b2f0cf620a6014facd66" ||
		in.DatabaseName != "ac_m5_77b353e6872a" || in.DatabaseRole != "ac_m5_0e7cff70c615" || in.M5.Abandon != nil {
		t.Fatalf("current M5 installation %+v", in)
	}
	useInstall(t, in)
	for i, want := range []string{"/etc/.agents-cloud-recovery-m5-20261122", "/opt/.agents-cloud-recovery-m5-20261122",
		"/var/lib/.agents-cloud-recovery-m5-20261122", "/var/lib/agents-cloud/.recovery-m5-20261122"} {
		if Anchors[i] != want {
			t.Fatalf("anchor %d: %s", i, Anchors[i])
		}
	}
	// The records M-A ran with are unchanged (their r4 bindings and the
	// purge's part L read them).
	old := InstallM520261120
	if old.Name != "m5-20261120" || old.Stage != "/opt/agents-cloud-lab/m5-teardown-20261120" || old.ReservedNodeID != "d4d897aca240313ebe2c3c7a0cba4947" ||
		old.DatabaseName != "ac_m5_bb603515607b" || old.ToolSHA256 != "273c19d54d901aacd29976558852251e2fbe75d37c37bad07a6d04bdaaa604a3" ||
		len(old.M5.Pending) != 10 || old.M5.Transition != m5SuccessTransition {
		t.Fatalf("the first install's record changed: %+v", old)
	}
	a := InstallM5W3cAbandon
	if a.Name != old.Name || a.Stage != old.Stage || a.DatabaseName != old.DatabaseName || a.M5.Abandon == nil || a.M5.Abandon.Name != "w3c-f4" {
		t.Fatal("the abandon record is not the first install's")
	}
	for _, other := range []*Installation{old, a} {
		if in.Name == other.Name || in.Stage == other.Stage || in.DatabaseName == other.DatabaseName || in.ReservedNodeID == other.ReservedNodeID || in.ToolDir == other.ToolDir {
			t.Fatal("the W2′ installation shares an identity with the first install")
		}
	}
}

// TestM5PayloadsNameTheStageOnlyOncePinned: the G10 payloads (pinned bytes)
// name one stage and one set of anchors. The W2′ installation's are new
// (m5-20261122), and the first install's (m5-20261120) were M-A's. While
// both CurrentM5 and its abandon binding are pending the payloads stay on
// the M-A stage; once either has nothing pending (the M-B abandon binding
// since the M-B PR) they must name CurrentM5's stage and anchors and no
// longer the first install's.
func TestM5PayloadsNameTheStageOnlyOncePinned(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile("../../scripts/lab/m5_lab02/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	stage, run, observe := read("teardown-stage.sh"), read("teardown-run.sh"), read("teardown-observe.sh")
	names := func(in *Installation) []bool {
		return []bool{
			strings.Contains(stage, "\nS="+in.Stage+"\n"),
			strings.Contains(run, "\nT="+in.Stage+"/teardown-r4/lab-m5-teardown\n"),
			strings.Contains(observe, "/var/lib/agents-cloud/.recovery-"+in.Name+"/lab-fs"),
			strings.Contains(observe, in.Stage+"/state/database.dump"),
		}
	}
	all := func(b []bool, want bool) bool {
		for _, v := range b {
			if v != want {
				return false
			}
		}
		return true
	}
	cur, old := names(CurrentM5), names(InstallM520261120)
	// The M-B abandon binding of the W2′ install has nothing pending, so the
	// payloads already name the W2′ stage and anchors (M-B runs with them),
	// although CurrentM5's own W5 counts stay pending for good.
	if len(CurrentM5.M5.Pending) != 0 && len(CurrentM5Abandon.M5.Pending) != 0 {
		if !all(old, true) || !all(cur, false) {
			t.Fatalf("while CurrentM5 is pending the payloads stay as pinned (M-A's stage): first install %v, W2′ %v", old, cur)
		}
		return
	}
	if CurrentM5Abandon.Stage != CurrentM5.Stage || CurrentM5Abandon.Name != CurrentM5.Name {
		t.Fatal("the abandon binding and CurrentM5 name different stages")
	}
	if !all(cur, true) || !all(old, false) {
		t.Fatalf("the payloads must name %s and %s: W2′ %v, first install %v", CurrentM5.Stage, CurrentM5.Name, cur, old)
	}
}
