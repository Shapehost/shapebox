package m3teardown

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The W2″ reinstall's evidence: the W2″ report (part D, re-run r3, 27
// November) and the W1″ report (releases A3/B3 on lab02, C.2 r3).
func w2ppReports(t *testing.T) (w2pp, w1pp string) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return read("../../docs/reports/m5-lab02-w2pp-2026-11-27.md"), read("../../docs/reports/m5-lab02-w1pp-2026-11-27.md")
}

// m5W2ppProblems lists every value of in that the W2″ and W1″ reports do
// not state exactly as bound. Most rows are the W2″ report's "What step 9
// needs from D" table and its D receipt tables, rebuilt from the
// installation's own values, so a changed value no longer matches its row.
// The values that table states only as "unchanged" (the candidate, kernel,
// Firecracker, jailer, the handoff and delivery tools) must equal the first
// install's, and the report must show their abbreviated form. It returns nil
// for the bound installation (TestM5W2ppRecordedValues), and a mutant of any
// value is caught (TestM5W2ppRecordedValuesCatchMutations).
func m5W2ppProblems(in *Installation, w2pp, w1pp string) []string {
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
	row("Day", fmt.Sprintf("| `Day` | `%s` |", in.Day), w2pp)
	// Name, anchors and stage are this install's own: never M-A's or M-B's.
	same("Name", in.Name, "m5-"+day)
	same("Stage", in.Stage, LabRoot+"/m5-teardown-"+day)
	for _, old := range []*Installation{first, InstallM520261122} {
		if in.Name == old.Name || in.Stage == old.Stage {
			out = append(out, "Name or Stage is "+old.Name+"'s: its anchors and stage were torn down and are still on lab02")
		}
	}
	row("BootID", fmt.Sprintf("| `BootID` | `%s` |", in.BootID), w2pp)
	row("BootID (data-fs)", fmt.Sprintf("| `boot_id` | `%s` |", in.BootID), w2pp)
	row("BootID (W1″)", fmt.Sprintf("accepted boot `%s`", in.BootID), w1pp)
	row("ReservedNodeID", fmt.Sprintf("| `ReservedNodeID` | `%s` |", in.ReservedNodeID), w2pp)
	row("ReservedNodeID (identity)", fmt.Sprintf("**`node_id=%s`**", in.ReservedNodeID), w2pp)
	row("DatabaseName/Role", fmt.Sprintf("| `DatabaseName`, `DatabaseRole` | `%s`, `%s` |", in.DatabaseName, in.DatabaseRole), w2pp)
	row("DatabaseName/Role (cp-prepare)", fmt.Sprintf("name **`%s`**, role **`%s`**", in.DatabaseName, in.DatabaseRole), w2pp)
	row("ToolDir", fmt.Sprintf("| `ToolDir`, `TicketSource` | `%s`, `…/%s` |", in.ToolDir, filepath.Base(in.TicketSource)), w2pp)
	row("TicketSource", fmt.Sprintf("`ticket_source_removed` `%s`", in.TicketSource), w2pp)
	same("TicketSource", in.TicketSource, in.ToolDir+"/node.ticket")
	same("ToolDir", in.ToolDir, LabRoot+"/m5-install-"+in.ToolSHA256[:8]+"-"+day)
	row("ToolSHA256", fmt.Sprintf("| `ToolSHA256` | `%s` |", in.ToolSHA256), w2pp)
	row("ToolTestSHA256", fmt.Sprintf("the pin is `%s`, and r4's rule is `Optional`", in.ToolTestSHA256), w2pp)
	row("ToolKeyMode/SHA256", fmt.Sprintf("| `ToolKeyMode`, `ToolKeySHA256` | `%04o`, `%s` |", in.ToolKeyMode, in.ToolKeySHA256), w2pp)
	row("ToolKeySHA256 (upload)", fmt.Sprintf("| uploaded `m5-forward.pub` | `%s`: a **new** key", in.ToolKeySHA256), w2pp)
	row("ControlPlane/VMCTL", fmt.Sprintf("`/opt/agents-cloud/bin/control-plane` `%s` (A3), `/opt/agents-cloud/bin/vmctl` `%s` (A3)", in.ControlPlaneSHA256, in.VMCTLSHA256), w2pp)
	row("CPUnitSHA256", fmt.Sprintf("| unit | `/etc/systemd/system/agents-cloud-control-plane.service` `%s` |", in.CPUnitSHA256), w2pp)
	row("NodeAgentSHA256", fmt.Sprintf("| `guest_agent_sha256`, `node_agent_sha256` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356`, `%s` (`HELPER_A3`) |", in.NodeAgentSHA256), w2pp)
	row("M5.HelperA", fmt.Sprintf("| `M5.HelperA` | `%s` (`HELPER_A3`) |", s.HelperA), w2pp)
	same("M5.HelperA", s.HelperA, in.NodeAgentSHA256)
	// Release A3's signed rows and HELPER_B3 (W1″ release bindings, the
	// audit's A3.2).
	row("ControlPlane (W1″)", fmt.Sprintf("| `bin/control-plane` | `%s` | `%[1]s` (29,167,570 B): **equal** |", in.ControlPlaneSHA256), w1pp)
	row("VMCTL (W1″)", fmt.Sprintf("| `bin/vmctl` | `%s` | `%[1]s` (22,229,960 B): **equal** |", in.VMCTLSHA256), w1pp)
	row("HelperA/B (W1″)", fmt.Sprintf("| `HELPER_A3` / `HELPER_B3` (audit A3.2) | `%s` (29,197,403 B) / `%s` (29,197,573 B) |", s.HelperA, s.HelperB), w1pp)
	row("FragmentSHA256", fmt.Sprintf("| `FragmentSHA256` | `%s` |", in.FragmentSHA256), w2pp)
	same("FragmentSHA256", in.FragmentSHA256, "5be9bc9875e945ccc61862c2d780ea949371cf7e3faaa1e40bfead15281377e4")
	row("ServicePlanPrefix", fmt.Sprintf("| `ServicePlanPrefix` | `%s` |", in.ServicePlanPrefix), w2pp)
	row("ServicePlanPrefix (receipts)", fmt.Sprintf("| `/etc/agents-cloud-input/service-plan.json` (`PLAN_SHA`) | `%s` (", in.ServicePlanPrefix), w2pp)
	row("AuthorizedKeyPrefix", fmt.Sprintf("| `AuthorizedKeyPrefix` | `%s` |", in.AuthorizedKeyPrefix), w2pp)
	row("AuthorizedKeyPrefix (route-account)", fmt.Sprintf("| `authorized_key_sha256` | `%s` |", in.AuthorizedKeyPrefix), w2pp)
	// The SSH fields from r3's route-account receipt (not W2′'s): the report
	// says step 9 must bind them from it.
	was := map[bool]string{true: "active", false: "inactive"}[in.SSHActive]
	row("SSHActive/RelayProjectPercent", fmt.Sprintf("| `SSHActive`, `RelayProjectPercent` | **`route-account` printed `ssh_service_was: %s`, `reloaded: %t`, `run_sshd_created: %t`** (W2′: `active`, `true`), so **`SSHActive` = `%t`** (r4's inactive shape, as for the M3 18 November install), not W2′'s `true`; `%d` |",
		was, in.SSHActive, !in.SSHActive, in.SSHActive, in.RelayProjectPercent), w2pp)
	row("SSHActive (route-account)", fmt.Sprintf("| `ssh_service_was`, `reloaded`, `run_sshd_created` | **`%s`, `%t`, `%t`**", was, in.SSHActive, !in.SSHActive), w2pp)
	row("RelayProjectPercent (node-prepare)", fmt.Sprintf("| `relay_project_percent` | %d |", in.RelayProjectPercent), w2pp)
	row("Layout.ForwardUID/GID", fmt.Sprintf("| `Layout.ForwardUID`/`ForwardGID` | `%d`/`%d` |", in.Layout.ForwardUID, in.Layout.ForwardGID), w2pp)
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
		row("receipt "+name, fmt.Sprintf("| `%s.json` | `%s` | %s |", name, sha, start), w2pp)
		if start <= prev {
			out = append(out, fmt.Sprintf("command %s starts at %s, not after %s", name, start, prev))
		}
		prev = start
	}
	row("CommandStarts", fmt.Sprintf("| `CommandStarts` | `data-fs %s`, `route-account %s`, `cp-prepare %s`, `cp-start %s`, `node-prepare %s` |",
		in.CommandStarts["data-fs"], in.CommandStarts["route-account"], in.CommandStarts["cp-prepare"], in.CommandStarts["cp-start"], in.CommandStarts["node-prepare"]), w2pp)
	// node-prepare's output ends at 16:13:17 (the D send table): the window
	// must hold that too.
	if in.JournalTo <= "16:13:17" {
		out = append(out, fmt.Sprintf("journal window ends at %s, before node-prepare ended (16:13:17)", in.JournalTo))
	}
	row("node-prepare end", "D.5 `STEP=node-prepare NODE=0eabb6ed…` | `854fdc29c43305d698dd59f52f1585567f8ace39592a5a7fad247dbb6394f473` | 16:13:14–16:13:17 |", w2pp)
	// The lab filesystem.
	row("M5.LoopDevice/LabMountID", fmt.Sprintf("| `M5.LoopDevice`, lab mount ID | **`%s`**, **`%s`** (the data XFS is mount %s, `%s`) |", s.LoopDevice, s.LabMountID, s.DataMountID, s.DataDevice), w2pp)
	row("M5.LoopDevice (data-fs)", fmt.Sprintf("| **`loop_device`** | **`%s`**;", s.LoopDevice), w2pp)
	row("M5.LabMountID (data-fs)", fmt.Sprintf("| **`mount_id`**, `super_options` | **`%s`**;", s.LabMountID), w2pp)
	row("M5.DataMountID/DataDevice (data-fs)", fmt.Sprintf("| `image_filesystem` | `%s` XFS at `%s`, device `%s`, mount ID %s |", s.SharedSource, DataRoot, s.DataDevice, s.DataMountID), w2pp)
	row("M5 lab filesystem", fmt.Sprintf("| `M5.ImageBytes`, `ImageDir`, `Image`, `FSLabel`, `SharedSource` | `%d`, `%s`, `…/%s`, `%s`, `%s` |", s.ImageBytes, s.ImageDir, filepath.Base(s.Image), s.FSLabel, s.SharedSource), w2pp)
	same("M5.Image", filepath.Dir(s.Image), s.ImageDir)
	row("M5.Image (data-fs)", fmt.Sprintf("| `image`, `image_bytes` | `%s`, 68,719,476,736", s.Image), w2pp)
	if s.ImageBytes != 68719476736 {
		out = append(out, fmt.Sprintf("image bytes %d", s.ImageBytes))
	}
	// The candidate is W1's, reused: W2″'s minimal-verify output is
	// byte-equal to W2′'s, so the full values are the first install's.
	row("M5.Candidate", fmt.Sprintf("| `M5.CandidateName`, `RootSHA256`, `DataSHA256` | `%s`, `%s`, `%s` |", s.CandidateName, short(s.RootSHA256), short(s.DataSHA256)), w2pp)
	same("M5.CandidateName", s.CandidateName, first.M5.CandidateName)
	same("M5.RootSHA256", s.RootSHA256, first.M5.RootSHA256)
	same("M5.DataSHA256", s.DataSHA256, first.M5.DataSHA256)
	row("Firecracker/Jailer/Kernel", fmt.Sprintf("| `FirecrackerSHA256`, `JailerSHA256`, `M5.KernelSHA256` | unchanged (`%s…`, `%s…`, `%s…`) |", in.FirecrackerSHA256[:8], in.JailerSHA256[:8], s.KernelSHA256[:8]), w2pp)
	same("FirecrackerSHA256", in.FirecrackerSHA256, first.FirecrackerSHA256)
	same("JailerSHA256", in.JailerSHA256, first.JailerSHA256)
	same("M5.KernelSHA256", s.KernelSHA256, first.M5.KernelSHA256)
	// Inputs: A3, B3, the candidate, Firecracker. The W2″ table has no Inputs
	// row: A3 is cp-prepare's release directory, both are W1″ C.2's, and the
	// candidate is data-fs's source.
	if len(in.Inputs) != 4 {
		out = append(out, fmt.Sprintf("inputs %v", in.Inputs))
	} else {
		row("Inputs[0] (cp-prepare)", fmt.Sprintf("| release | `v0.0.0-lab+m5.3cadf7d1`, archive `bdaf753278515e18b6e2f01b2cfb2b2182fcda6e81fd9d8a1fc542c21dba2894`, `%s/extracted` |", in.Inputs[0]), w2pp)
		row("Inputs (W1″ C.2)", fmt.Sprintf("| **release dir on lab02** | **`%s`** (`extracted/`) | **`%s`** (`extracted/`) |", in.Inputs[0], in.Inputs[1]), w1pp)
		row("Inputs[2] (data-fs)", fmt.Sprintf("| `source_candidate`, `candidate_manifest_sha256` | `%s`,", in.Inputs[2]), w2pp)
		same("Inputs[2]", in.Inputs[2], DataRoot+"/linux-images/"+s.CandidateName)
		same("Inputs[3]", in.Inputs[3], first.Inputs[3])
	}
	// Unchanged since the first install; the frozen copies bind the bytes.
	same("M5.HandoffToolSHA256", s.HandoffToolSHA256, first.M5.HandoffToolSHA256)
	same("M5.DeliveryToolSHA256", s.DeliveryToolSHA256, first.M5.DeliveryToolSHA256)
	same("M5.FaultState", s.FaultState, first.M5.FaultState)
	pending := pendingFieldList(s)
	if contains(pending, "M5.FaultCheckpoint") && len(s.FaultSettled) != 0 {
		out = append(out, "W3″ starts m5-g4-fault empty: no settled record until the pin PR adds an observed one")
	}
	if contains(pending, "M5.Transition") && s.Transition != m5RerunSuccessTransition {
		out = append(out, fmt.Sprintf("pending transition counts are not the rerun's success path: %+v", s.Transition))
	}
	if s.Abandon != nil {
		out = append(out, "the W2″ installation is the success path")
	}
	return out
}

// TestM5W2ppRecordedValues binds every recorded value of the W2″ reinstall
// to the evidence it was copied from: the W2″ report (D receipts and
// outputs, its step-9 table) and the W1″ report (release A3/B3).
func TestM5W2ppRecordedValues(t *testing.T) {
	w2pp, w1pp := w2ppReports(t)
	for _, p := range m5W2ppProblems(InstallM520261127, w2pp, w1pp) {
		t.Error(p)
	}
}

// TestM5W2ppRecordedValuesCatchMutations: changing any one recorded value
// (mostly to the W2′ install's value, the likeliest copy error) is caught.
func TestM5W2ppRecordedValuesCatchMutations(t *testing.T) {
	w2pp, w1pp := w2ppReports(t)
	prev, p5 := InstallM520261122, InstallM520261122.M5
	for name, mutate := range map[string]func(in *Installation, s *M5Spec){
		"Name":               func(in *Installation, s *M5Spec) { in.Name = prev.Name },
		"Stage":              func(in *Installation, s *M5Spec) { in.Stage = prev.Stage },
		"Day":                func(in *Installation, s *M5Spec) { in.Day = prev.Day },
		"JournalTo":          func(in *Installation, s *M5Spec) { in.JournalTo = "16:13:00" },
		"JournalFrom":        func(in *Installation, s *M5Spec) { in.JournalFrom = "16:10:06" },
		"CommandStarts":      func(in *Installation, s *M5Spec) { in.CommandStarts["cp-start"] = "16:11:56" },
		"BootID":             func(in *Installation, s *M5Spec) { in.BootID = prev.BootID },
		"ReservedNodeID":     func(in *Installation, s *M5Spec) { in.ReservedNodeID = prev.ReservedNodeID },
		"DatabaseName":       func(in *Installation, s *M5Spec) { in.DatabaseName = prev.DatabaseName },
		"DatabaseRole":       func(in *Installation, s *M5Spec) { in.DatabaseRole = prev.DatabaseRole },
		"ToolDir":            func(in *Installation, s *M5Spec) { in.ToolDir = prev.ToolDir },
		"TicketSource":       func(in *Installation, s *M5Spec) { in.TicketSource = prev.TicketSource },
		"ToolSHA256":         func(in *Installation, s *M5Spec) { in.ToolSHA256 = prev.ToolSHA256 },
		"ToolTestSHA256":     func(in *Installation, s *M5Spec) { in.ToolTestSHA256 = prev.ToolTestSHA256 },
		"ToolKeySHA256":      func(in *Installation, s *M5Spec) { in.ToolKeySHA256 = prev.ToolKeySHA256 },
		"ToolKeyMode":        func(in *Installation, s *M5Spec) { in.ToolKeyMode = 0o600 },
		"CPUnitSHA256":       func(in *Installation, s *M5Spec) { in.CPUnitSHA256 = strings.Repeat("6", 64) },
		"ControlPlaneSHA256": func(in *Installation, s *M5Spec) { in.ControlPlaneSHA256 = prev.ControlPlaneSHA256 },
		"VMCTLSHA256":        func(in *Installation, s *M5Spec) { in.VMCTLSHA256 = prev.VMCTLSHA256 },
		"NodeAgentSHA256":    func(in *Installation, s *M5Spec) { in.NodeAgentSHA256 = prev.NodeAgentSHA256 },
		"FirecrackerSHA256":  func(in *Installation, s *M5Spec) { in.FirecrackerSHA256 = strings.Repeat("9", 64) },
		"JailerSHA256":       func(in *Installation, s *M5Spec) { in.JailerSHA256 = strings.Repeat("8", 64) },
		"FragmentSHA256": func(in *Installation, s *M5Spec) {
			in.FragmentSHA256 = digest([]byte(fragmentText("M3", "ac-m5-forward")))
		},
		"JournalPrefix":       func(in *Installation, s *M5Spec) { in.JournalPrefix = strings.Repeat("a", 64) },
		"ServicePlanPrefix":   func(in *Installation, s *M5Spec) { in.ServicePlanPrefix = prev.ServicePlanPrefix },
		"AuthorizedKeyPrefix": func(in *Installation, s *M5Spec) { in.AuthorizedKeyPrefix = prev.AuthorizedKeyPrefix },
		"ReceiptPrefixes": func(in *Installation, s *M5Spec) {
			in.ReceiptPrefixes["route-account"] = prev.ReceiptPrefixes["route-account"]
		},
		"ReceiptPrefixes count": func(in *Installation, s *M5Spec) { delete(in.ReceiptPrefixes, "cp-start") },
		// W2′'s route-account form (ssh.service active, reloaded): the
		// likeliest copy error, which the W2″ report warns of.
		"SSHActive":           func(in *Installation, s *M5Spec) { in.SSHActive = prev.SSHActive },
		"RelayProjectPercent": func(in *Installation, s *M5Spec) { in.RelayProjectPercent = 0 },
		"ForwardUID":          func(in *Installation, s *M5Spec) { l := *in.Layout; l.ForwardUID = 998; in.Layout = &l },
		"Inputs[0]":           func(in *Installation, s *M5Spec) { in.Inputs[0] = prev.Inputs[0] },
		"Inputs[1]":           func(in *Installation, s *M5Spec) { in.Inputs[1] = prev.Inputs[1] },
		"Inputs[2]":           func(in *Installation, s *M5Spec) { in.Inputs[2] = DataRoot + "/linux-images/candidate-other" },
		"Inputs[3]":           func(in *Installation, s *M5Spec) { in.Inputs[3] = LabRoot + "/release-v1.15.0-x86_64" },
		"Inputs count":        func(in *Installation, s *M5Spec) { in.Inputs = in.Inputs[:3] },
		"M5.HelperA":          func(in *Installation, s *M5Spec) { s.HelperA = p5.HelperA },
		"M5.HelperB":          func(in *Installation, s *M5Spec) { s.HelperB = p5.HelperB },
		"M5.LoopDevice":       func(in *Installation, s *M5Spec) { s.LoopDevice = p5.LoopDevice },
		"M5.LabMountID":       func(in *Installation, s *M5Spec) { s.LabMountID = p5.LabMountID },
		"M5.DataMountID":      func(in *Installation, s *M5Spec) { s.DataMountID = p5.DataMountID },
		"M5.DataDevice":       func(in *Installation, s *M5Spec) { s.DataDevice = "253:17" },
		"M5.ImageBytes":       func(in *Installation, s *M5Spec) { s.ImageBytes = 32768 << 20 },
		"M5.ImageDir":         func(in *Installation, s *M5Spec) { s.ImageDir = DataRoot + "/lab-m5-other" },
		"M5.Image":            func(in *Installation, s *M5Spec) { s.Image = s.ImageDir + "/other.xfs" },
		"M5.FSLabel":          func(in *Installation, s *M5Spec) { s.FSLabel = "ac-m5-other" },
		"M5.SharedSource":     func(in *Installation, s *M5Spec) { s.SharedSource = "/dev/vdc" },
		"M5.CandidateName":    func(in *Installation, s *M5Spec) { s.CandidateName = "candidate-other" },
		"M5.RootSHA256": func(in *Installation, s *M5Spec) {
			s.RootSHA256 = s.RootSHA256[:8] + strings.Repeat("0", 52) + s.RootSHA256[60:]
		},
		"M5.DataSHA256":         func(in *Installation, s *M5Spec) { s.DataSHA256 = strings.Repeat("d", 64) },
		"M5.KernelSHA256":       func(in *Installation, s *M5Spec) { s.KernelSHA256 = s.KernelSHA256[:8] + strings.Repeat("0", 56) },
		"M5.HandoffToolSHA256":  func(in *Installation, s *M5Spec) { s.HandoffToolSHA256 = strings.Repeat("4", 64) },
		"M5.DeliveryToolSHA256": func(in *Installation, s *M5Spec) { s.DeliveryToolSHA256 = strings.Repeat("e", 64) },
		"M5.FaultState":         func(in *Installation, s *M5Spec) { s.FaultState = LabRoot + "/m5-g4-fault-2" },
		"M5.FaultSettled":       func(in *Installation, s *M5Spec) { s.FaultSettled = InstallM520261120.M5.FaultSettled },
		"M5.Transition":         func(in *Installation, s *M5Spec) { s.Transition = m5SuccessTransition },
		"M5.Abandon":            func(in *Installation, s *M5Spec) { s.Abandon = &w5Abandon },
	} {
		t.Run(name, func(t *testing.T) {
			// These two are bound only while W3″/W5″ has not given them;
			// the pin PR binds the observed values instead.
			if p := map[string]string{"M5.FaultSettled": "M5.FaultCheckpoint", "M5.Transition": "M5.Transition"}[name]; p != "" && !contains(pendingFieldList(InstallM520261127.M5), p) {
				t.Skip("pinned")
			}
			in := copyInstallation(InstallM520261127)
			mutate(in, in.M5)
			if len(m5W2ppProblems(in, w2pp, w1pp)) == 0 {
				t.Fatalf("mutant %s passed", name)
			}
		})
	}
	// The copies are independent: the bound installation still passes.
	if p := m5W2ppProblems(InstallM520261127, w2pp, w1pp); len(p) != 0 {
		t.Fatalf("a mutant changed the bound installation: %v", p)
	}
}

// TestM5CurrentIsTheW2ppInstallation: since REV_S3 step 9 the r4 command
// binds the W2″ reinstall, and since M-C --abandon binds the W2″ install's
// W3″ shape (InstallM5W3ppAbandon); M-B's W5 shape (applied on 23 November) is
// a record like M-A's before it. The earlier
// installations and their abandon derivations stay the records M-A and M-B
// ran with: same name, stage, database, node and pending set as before.
func TestM5CurrentIsTheW2ppInstallation(t *testing.T) {
	if CurrentM5 != InstallM520261127 || CurrentM5Abandon != InstallM5W3ppColdAbandon {
		t.Fatal("r4 binds the W2″ reinstall, and --abandon binds the W2″ install's W3″ shape after the reset (the M-C post-reset route)")
	}
	in := CurrentM5
	if in.Name != "m5-20261127" || in.Stage != "/opt/agents-cloud-lab/m5-teardown-20261127" || in.ReservedNodeID != "0eabb6edc0672556cb4795cbfb0a2277" ||
		in.DatabaseName != "ac_m5_4a3825f4b439" || in.DatabaseRole != "ac_m5_2cee2c8ed52e" || in.BootID != "462f4777-1321-45d4-9d3e-eb7388c580bf" ||
		in.SSHActive || in.M5.Abandon != nil || len(in.M5.Pending) != 11 {
		t.Fatalf("current M5 installation %+v", in)
	}
	useInstall(t, in)
	for i, want := range []string{"/etc/.agents-cloud-recovery-m5-20261127", "/opt/.agents-cloud-recovery-m5-20261127",
		"/var/lib/.agents-cloud-recovery-m5-20261127", "/var/lib/agents-cloud/.recovery-m5-20261127"} {
		if Anchors[i] != want {
			t.Fatalf("anchor %d: %s", i, Anchors[i])
		}
	}
	// /run/sshd: route-account created it (ssh.service was inactive), and r4
	// leaves it in place, as in r3's 18 November form.
	if LeftInPlace[RunSSHD] == "" {
		t.Fatal("the W2″ install created /run/sshd; r4 must leave it in place")
	}
	// The W2′ record M-B ran with is unchanged (its abandon binding and the
	// purge's m-b binding read it).
	w2p := InstallM520261122
	if w2p.Name != "m5-20261122" || w2p.Stage != "/opt/agents-cloud-lab/m5-teardown-20261122" || w2p.ReservedNodeID != "4f11d9de8b85b2f0cf620a6014facd66" ||
		w2p.DatabaseName != "ac_m5_77b353e6872a" || w2p.ToolSHA256 != "a2f00b25fd185b6e453cea99f34e240d7a7698f68fd4b15cf8ce6599b5f88966" ||
		w2p.BootID != "d7a1d856-0f6c-4926-9782-064907e41b68" || !w2p.SSHActive || len(w2p.M5.Pending) != 1 || w2p.M5.Transition != m5RerunSuccessTransition {
		t.Fatalf("the W2′ install's record changed: %+v", w2p)
	}
	if w := InstallM5W5Abandon; w.Name != w2p.Name || w.Stage != w2p.Stage || w.DatabaseName != w2p.DatabaseName || w.ReservedNodeID != w2p.ReservedNodeID ||
		w.M5.Abandon == nil || w.M5.Abandon.Name != "w5-i2" || w.M5.HandoffReceiptSHA256 != w2p.M5.HandoffReceiptSHA256 || len(w.M5.Pending) != 0 {
		t.Fatal("the W5 abandon binding is not the W2′ installation")
	}
	for _, other := range []*Installation{InstallM520261120, InstallM5W3cAbandon, w2p, InstallM5W5Abandon} {
		if in.Name == other.Name || in.Stage == other.Stage || in.DatabaseName == other.DatabaseName || in.DatabaseRole == other.DatabaseRole ||
			in.ReservedNodeID == other.ReservedNodeID || in.ToolDir == other.ToolDir || in.ToolKeySHA256 == other.ToolKeySHA256 || in.BootID == other.BootID {
			t.Fatalf("the W2″ installation shares an identity with %s", other.Name)
		}
	}
}
