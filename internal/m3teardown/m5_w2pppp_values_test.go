package m3teardown

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The W2⁗ reinstall's evidence: the W2⁗ report (part D, 4 December; #914)
// and the W1⁗ report (releases A5/B5 on lab02, C.2 of 4 December; #908).
func w2ppppReports(t *testing.T) (w2pppp, w1pppp string) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return read("../../docs/reports/m5-lab02-w2pppp-2026-12-04.md"), read("../../docs/reports/m5-lab02-w1pppp-2026-12-04.md")
}

// m5W2ppppProblems lists every value of in that the W2⁗ and W1⁗ reports do
// not state exactly as bound. Most rows are the W2⁗ report's "What step 9
// needs from D" table and its D receipt tables, rebuilt from the
// installation's own values, so a changed value no longer matches its row.
// The values that table states only as "unchanged" (kernel, Firecracker,
// jailer, the handoff and delivery tools) must equal the first install's,
// and the report must show their abbreviated form. It returns nil for the
// bound installation (TestM5W2ppppRecordedValues), and a mutant of any value
// is caught (TestM5W2ppppRecordedValuesCatchMutations).
func m5W2ppppProblems(in *Installation, w2pppp, w1pppp string) []string {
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
	row("Day", fmt.Sprintf("| `Day` | `%s` |", in.Day), w2pppp)
	// Name, anchors and stage are this install's own: never M-A's, M-B's,
	// M-C's or M-D's.
	same("Name", in.Name, "m5-"+day)
	same("Stage", in.Stage, LabRoot+"/m5-teardown-"+day)
	for _, old := range []*Installation{first, InstallM520261122, InstallM520261127, InstallM520261130} {
		if in.Name == old.Name || in.Stage == old.Stage {
			out = append(out, "Name or Stage is "+old.Name+"'s: its anchors and stage were torn down and are still on lab02")
		}
	}
	row("JournalFrom/JournalTo", fmt.Sprintf("| `JournalFrom`, `JournalTo` | a window around 10:58:39–11:00:33Z, for example `%s`–`%s` |", in.JournalFrom, in.JournalTo), w2pppp)
	row("BootID", fmt.Sprintf("| `BootID` | `%s` |", in.BootID), w2pppp)
	row("BootID (data-fs)", fmt.Sprintf("| `boot_id` | `%s` |", in.BootID), w2pppp)
	row("BootID (W1⁗ C.2)", fmt.Sprintf("**boot `%s`**, the boot the coordinator accepted", in.BootID), w1pppp)
	row("ReservedNodeID", fmt.Sprintf("| `ReservedNodeID` | `%s` |", in.ReservedNodeID), w2pppp)
	row("ReservedNodeID (identity)", fmt.Sprintf("**`node_id=%s`**", in.ReservedNodeID), w2pppp)
	row("DatabaseName/Role", fmt.Sprintf("| `DatabaseName`, `DatabaseRole` | `%s`, `%s` |", in.DatabaseName, in.DatabaseRole), w2pppp)
	row("DatabaseName/Role (cp-prepare)", fmt.Sprintf("name **`%s`**, role **`%s`**", in.DatabaseName, in.DatabaseRole), w2pppp)
	row("ToolDir", fmt.Sprintf("| `ToolDir`, `TicketSource` | `%s`, `…/%s` |", in.ToolDir, filepath.Base(in.TicketSource)), w2pppp)
	row("TicketSource", fmt.Sprintf("`ticket_source_removed` `%s`", in.TicketSource), w2pppp)
	same("TicketSource", in.TicketSource, in.ToolDir+"/node.ticket")
	same("ToolDir", in.ToolDir, LabRoot+"/m5-install-"+in.ToolSHA256[:8]+"-"+day)
	row("ToolSHA256", fmt.Sprintf("| `ToolSHA256` | `%s` |", in.ToolSHA256), w2pppp)
	row("ToolTestSHA256", fmt.Sprintf("The pin is `%s` |", in.ToolTestSHA256), w2pppp)
	row("ToolKeyMode/SHA256", fmt.Sprintf("| `ToolKeyMode`, `ToolKeySHA256` | `%04o`, `%s` |", in.ToolKeyMode, in.ToolKeySHA256), w2pppp)
	row("ToolKeySHA256 (upload)", fmt.Sprintf("| uploaded `m5-forward.pub` | `%s`. This is a **new** key", in.ToolKeySHA256), w2pppp)
	row("ControlPlane/VMCTL", fmt.Sprintf("| binaries | `/opt/agents-cloud/bin/control-plane` `%s` (A5), `/opt/agents-cloud/bin/vmctl` `%s` (A5) |", in.ControlPlaneSHA256, in.VMCTLSHA256), w2pppp)
	row("CPUnitSHA256", fmt.Sprintf("| unit | `/etc/systemd/system/agents-cloud-control-plane.service` `%s` |", in.CPUnitSHA256), w2pppp)
	row("NodeAgentSHA256", fmt.Sprintf("| `guest_agent_sha256`, `node_agent_sha256` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356`, `%s` (`HELPER_A5`) |", in.NodeAgentSHA256), w2pppp)
	row("M5.HelperA", fmt.Sprintf("| `M5.HelperA` | `%s` (`HELPER_A5`) |", s.HelperA), w2pppp)
	same("M5.HelperA", s.HelperA, in.NodeAgentSHA256)
	// Release A5's signed rows and HELPER_B5 (W1⁗ release bindings, the
	// REV_S5 audit's A5.2).
	row("ControlPlane (W1⁗)", fmt.Sprintf("| `bin/control-plane` | `%s` (29,168,938 B) | `%[1]s` (29,168,938 B): **equal** |", in.ControlPlaneSHA256), w1pppp)
	row("VMCTL (W1⁗)", fmt.Sprintf("| `bin/vmctl` | `%s` (22,254,017 B) | `%[1]s` (22,254,017 B): **equal** (= the companion) |", in.VMCTLSHA256), w1pppp)
	row("HelperA/B (W1⁗)", fmt.Sprintf("| `bin/node-agent` | A5: `HELPER_A5` `%s` (29,383,950 B); B5: `HELPER_B5` `%s` (29,385,160 B)", s.HelperA, s.HelperB), w1pppp)
	row("FragmentSHA256", fmt.Sprintf("| `FragmentSHA256` | `%s` |", in.FragmentSHA256), w2pppp)
	same("FragmentSHA256", in.FragmentSHA256, "5be9bc9875e945ccc61862c2d780ea949371cf7e3faaa1e40bfead15281377e4")
	row("ServicePlanPrefix", fmt.Sprintf("| `ServicePlanPrefix` | `%s` |", in.ServicePlanPrefix), w2pppp)
	row("ServicePlanPrefix (receipts)", fmt.Sprintf("| `/etc/agents-cloud-input/service-plan.json` (`PLAN_SHA`) | `%s` (", in.ServicePlanPrefix), w2pppp)
	row("AuthorizedKeyPrefix", fmt.Sprintf("| `AuthorizedKeyPrefix` | `%s` |", in.AuthorizedKeyPrefix), w2pppp)
	row("AuthorizedKeyPrefix (route-account)", fmt.Sprintf("| `authorized_key_sha256` | `%s` |", in.AuthorizedKeyPrefix), w2pppp)
	// The SSH fields from W2⁗'s own route-account receipt: r4's inactive,
	// created shape (W2″'s), not W2‴'s found-/run/sshd one.
	was := map[bool]string{true: "active", false: "inactive"}[in.SSHActive]
	row("SSHActive/RunSSHDFound", fmt.Sprintf("| `SSHActive`, `RelayProjectPercent` | `route-account` printed `ssh_service_was: %s`, `reloaded: %t` and **`run_sshd_created: %t`**. That is r4's existing `SSHActive` `%t` shape (W2″'s, not W2‴'s third shape): a `directory /run/sshd` journal line and no reload. `%d` | receipts |",
		was, in.SSHActive, in.runSSHDCreated(), in.SSHActive, in.RelayProjectPercent), w2pppp)
	row("SSHActive/RunSSHDFound (route-account)", fmt.Sprintf("| `ssh_service_was`, `reloaded`, `run_sshd_created` | **`%s`, `%t`, `%t`** (W2″'s shape;", was, in.SSHActive, in.runSSHDCreated()), w2pppp)
	if in.SSHActive || in.RunSSHDFound || !in.runSSHDCreated() {
		out = append(out, "W2⁗'s route-account is the inactive, created shape: SSHActive false and RunSSHDFound false")
	}
	row("RelayProjectPercent (node-prepare)", fmt.Sprintf("| `relay_project_percent` | %d |", in.RelayProjectPercent), w2pppp)
	row("Layout.ForwardUID/GID", fmt.Sprintf("| `Layout.ForwardUID`/`ForwardGID` | `%d`/`%d` |", in.Layout.ForwardUID, in.Layout.ForwardGID), w2pppp)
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
		row("receipt "+name, fmt.Sprintf("| `%s.json` | `%s` | %s |", name, sha, start), w2pppp)
		if start <= prev {
			out = append(out, fmt.Sprintf("command %s starts at %s, not after %s", name, start, prev))
		}
		prev = start
	}
	row("CommandStarts", fmt.Sprintf("| `CommandStarts` | `data-fs %s`, `route-account %s`, `cp-prepare %s`, `cp-start %s`, `node-prepare %s` |",
		in.CommandStarts["data-fs"], in.CommandStarts["route-account"], in.CommandStarts["cp-prepare"], in.CommandStarts["cp-start"], in.CommandStarts["node-prepare"]), w2pppp)
	// node-prepare's output ends at 11:00:33 (guest clock; the Mac's send
	// table says 11:00:34): the window must hold that too.
	if in.JournalTo <= "11:00:33" {
		out = append(out, fmt.Sprintf("journal window ends at %s, before node-prepare ended (11:00:33)", in.JournalTo))
	}
	row("node-prepare end", "D.5 `STEP=node-prepare NODE=4ba417f7…` | `6547ddd4a2e35fd7494adba30aacb46fbb3771de9da97d59b17f659ca20f1deb` | 11:00:30–11:00:34 |", w2pppp)
	// The lab filesystem.
	row("M5.LoopDevice/LabMountID", fmt.Sprintf("| `M5.LoopDevice`, lab mount ID | **`%s`**, **`%s`** (the data XFS is mount %s, `%s`) |", s.LoopDevice, s.LabMountID, s.DataMountID, s.DataDevice), w2pppp)
	row("M5.LoopDevice (data-fs)", fmt.Sprintf("| **`loop_device`** | **`%s`**;", s.LoopDevice), w2pppp)
	row("M5.LabMountID (data-fs)", fmt.Sprintf("| **`mount_id`**, `super_options` | **`%s`**;", s.LabMountID), w2pppp)
	row("M5.DataMountID/DataDevice (data-fs)", fmt.Sprintf("| `image_filesystem` | `%s` XFS at `%s`, device `%s`, mount ID %s |", s.SharedSource, DataRoot, s.DataDevice, s.DataMountID), w2pppp)
	row("M5 lab filesystem", fmt.Sprintf("| `M5.ImageBytes`, `ImageDir`, `Image`, `FSLabel`, `SharedSource` | `%d`, `%s`, `…/%s`, `%s`, `%s` |", s.ImageBytes, s.ImageDir, filepath.Base(s.Image), s.FSLabel, s.SharedSource), w2pppp)
	same("M5.Image", filepath.Dir(s.Image), s.ImageDir)
	row("M5.Image (data-fs)", fmt.Sprintf("| `image`, `image_bytes` | `%s`, 68,719,476,736", s.Image), w2pppp)
	if s.ImageBytes != 68719476736 {
		out = append(out, fmt.Sprintf("image bytes %d", s.ImageBytes))
	}
	// The candidate is W1's, reused (W1⁗'s guest-agent reuse check), so the
	// full values are the first install's.
	row("M5.Candidate", fmt.Sprintf("| `M5.CandidateName`, `RootSHA256`, `DataSHA256` | `%s`, `%s`, `%s` |", s.CandidateName, short(s.RootSHA256), short(s.DataSHA256)), w2pppp)
	same("M5.CandidateName", s.CandidateName, first.M5.CandidateName)
	same("M5.RootSHA256", s.RootSHA256, first.M5.RootSHA256)
	same("M5.DataSHA256", s.DataSHA256, first.M5.DataSHA256)
	row("Firecracker/Jailer/Kernel", fmt.Sprintf("| `FirecrackerSHA256`, `JailerSHA256`, `M5.KernelSHA256` | unchanged (`%s…`, `%s…`, `%s…`) |", in.FirecrackerSHA256[:8], in.JailerSHA256[:8], s.KernelSHA256[:8]), w2pppp)
	same("FirecrackerSHA256", in.FirecrackerSHA256, first.FirecrackerSHA256)
	same("JailerSHA256", in.JailerSHA256, first.JailerSHA256)
	same("M5.KernelSHA256", s.KernelSHA256, first.M5.KernelSHA256)
	// Inputs: A5, B5, the candidate, Firecracker. A5 is cp-prepare's release
	// directory, both are W1⁗ C.2's, and the candidate is data-fs's source.
	if len(in.Inputs) != 4 {
		out = append(out, fmt.Sprintf("inputs %v", in.Inputs))
	} else {
		row("Inputs[0] (cp-prepare)", fmt.Sprintf("| release | `v0.0.0-lab+m5.209328d6`, archive `3ea160e5e9b07cb6a8b54f0d6f8a4d5279a0a0da01e15d8cf8d37d9d447c050d`, `%s/extracted` |", in.Inputs[0]), w2pppp)
		row("Inputs (W1⁗ C.2)", fmt.Sprintf("| **release dir on lab02** | **`%s`** (`extracted/`) | **`%s`** (`extracted/`) |", in.Inputs[0], in.Inputs[1]), w1pppp)
		row("Inputs[2] (data-fs)", fmt.Sprintf("| `source_candidate`, `candidate_manifest_sha256` | `%s`,", in.Inputs[2]), w2pppp)
		same("Inputs[2]", in.Inputs[2], DataRoot+"/linux-images/"+s.CandidateName)
		same("Inputs[3]", in.Inputs[3], first.Inputs[3])
	}
	// Unchanged since the first install; the frozen copies bind the bytes.
	same("M5.HandoffToolSHA256", s.HandoffToolSHA256, first.M5.HandoffToolSHA256)
	same("M5.DeliveryToolSHA256", s.DeliveryToolSHA256, first.M5.DeliveryToolSHA256)
	same("M5.FaultState", s.FaultState, first.M5.FaultState)
	pending := pendingFieldList(s)
	if contains(pending, "M5.FaultCheckpoint") && len(s.FaultSettled) != 0 {
		out = append(out, "W3⁗ starts m5-g4-fault empty: no settled record until the pin PR adds an observed one")
	}
	if contains(pending, "M5.Transition") && s.Transition != m5RerunSuccessTransition {
		out = append(out, fmt.Sprintf("pending transition counts are not the rerun's success path: %+v", s.Transition))
	}
	if s.Abandon != nil {
		out = append(out, "the W2⁗ installation is the success path")
	}
	// N1: the REV_S5 helper keeps the console tail, which r4 archives and
	// removes (the step-9 table's console tail row).
	row("M5.ConsoleTail", "| console tail (N1) | `"+HelperConsole+"`: r4 archives and removes it, bound in step 9 as decided.", w2pppp)
	if !s.ConsoleTail {
		out = append(out, "the W2⁗ install's helper (A5) keeps the console tail: M5.ConsoleTail must be set (N1)")
	}
	return out
}

// TestM5W2ppppRecordedValues binds every recorded value of the W2⁗ reinstall
// to the evidence it was copied from: the W2⁗ report (D receipts and
// outputs, its step-9 table) and the W1⁗ report (release A5/B5).
func TestM5W2ppppRecordedValues(t *testing.T) {
	w2pppp, w1pppp := w2ppppReports(t)
	for _, p := range m5W2ppppProblems(InstallM520261204, w2pppp, w1pppp) {
		t.Error(p)
	}
}

// TestM5W2ppppRecordedValuesCatchMutations: changing any one recorded value
// (mostly to the W2‴ install's value, the likeliest copy error) is caught.
func TestM5W2ppppRecordedValuesCatchMutations(t *testing.T) {
	w2pppp, w1pppp := w2ppppReports(t)
	prev, p5 := InstallM520261130, InstallM520261130.M5
	for name, mutate := range map[string]func(in *Installation, s *M5Spec){
		"Name":               func(in *Installation, s *M5Spec) { in.Name = prev.Name },
		"Stage":              func(in *Installation, s *M5Spec) { in.Stage = prev.Stage },
		"Day":                func(in *Installation, s *M5Spec) { in.Day = prev.Day },
		"JournalTo":          func(in *Installation, s *M5Spec) { in.JournalTo = "11:00:30" },
		"JournalTo (report)": func(in *Installation, s *M5Spec) { in.JournalTo = "11:02:00" },
		"JournalFrom":        func(in *Installation, s *M5Spec) { in.JournalFrom = "10:58:40" },
		"JournalFrom early":  func(in *Installation, s *M5Spec) { in.JournalFrom = "10:50:00" },
		"CommandStarts":      func(in *Installation, s *M5Spec) { in.CommandStarts["cp-start"] = "10:59:42" },
		"CommandStarts order": func(in *Installation, s *M5Spec) {
			in.CommandStarts["cp-prepare"], in.CommandStarts["cp-start"] = in.CommandStarts["cp-start"], in.CommandStarts["cp-prepare"]
		},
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
		// W2‴'s route-account shape (inactive, /run/sshd found): the
		// likeliest copy error from the last binding.
		"RunSSHDFound": func(in *Installation, s *M5Spec) { in.RunSSHDFound = prev.RunSSHDFound },
		// W2′'s shape (active, reloaded).
		"SSHActive":           func(in *Installation, s *M5Spec) { in.SSHActive = true },
		"RelayProjectPercent": func(in *Installation, s *M5Spec) { in.RelayProjectPercent = 0 },
		"ForwardUID":          func(in *Installation, s *M5Spec) { l := *in.Layout; l.ForwardUID = 998; in.Layout = &l },
		"Inputs[0]":           func(in *Installation, s *M5Spec) { in.Inputs[0] = prev.Inputs[0] },
		"Inputs[1]":           func(in *Installation, s *M5Spec) { in.Inputs[1] = prev.Inputs[1] },
		"Inputs[2]":           func(in *Installation, s *M5Spec) { in.Inputs[2] = DataRoot + "/linux-images/candidate-other" },
		"Inputs[3]":           func(in *Installation, s *M5Spec) { in.Inputs[3] = LabRoot + "/release-v1.15.0-x86_64" },
		"Inputs count":        func(in *Installation, s *M5Spec) { in.Inputs = in.Inputs[:3] },
		"M5.HelperA":          func(in *Installation, s *M5Spec) { s.HelperA = p5.HelperA },
		"M5.HelperB":          func(in *Installation, s *M5Spec) { s.HelperB = p5.HelperB },
		"M5.LoopDevice":       func(in *Installation, s *M5Spec) { s.LoopDevice = "/dev/loop1" },
		"M5.LabMountID":       func(in *Installation, s *M5Spec) { s.LabMountID = p5.LabMountID },
		"M5.DataMountID":      func(in *Installation, s *M5Spec) { s.DataMountID = "49" },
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
		// W2‴'s helper (A4) has no tail: the likeliest omission.
		"M5.ConsoleTail": func(in *Installation, s *M5Spec) { s.ConsoleTail = p5.ConsoleTail },
	} {
		t.Run(name, func(t *testing.T) {
			// These two are bound only while W3⁗/W5⁗ has not given them;
			// the pin PR binds the observed values instead.
			if p := map[string]string{"M5.FaultSettled": "M5.FaultCheckpoint", "M5.Transition": "M5.Transition"}[name]; p != "" && !contains(pendingFieldList(InstallM520261204.M5), p) {
				t.Skip("pinned")
			}
			in := copyInstallation(InstallM520261204)
			mutate(in, in.M5)
			if len(m5W2ppppProblems(in, w2pppp, w1pppp)) == 0 {
				t.Fatalf("mutant %s passed", name)
			}
		})
	}
	// The copies are independent: the bound installation still passes.
	if p := m5W2ppppProblems(InstallM520261204, w2pppp, w1pppp); len(p) != 0 {
		t.Fatalf("a mutant changed the bound installation: %v", p)
	}
}

// TestM5CurrentIsTheW2ppppInstallation: since REV_S5 step 9 the r4 command
// binds the W2⁗ reinstall, its success-path binding, and --abandon still
// binds the W2‴ install's W5‴ shape (M-D, applied on 1 December), a record
// like M-A's, M-B's and M-C's before it. The earlier installations and their
// abandon derivations stay the records M-A, M-B, M-C and M-D ran with: same
// name, stage, database, node and pending set as before. Since the W6 r4 pin
// PR (REV_S5 step 13) the W2⁗ install has nothing pending.
func TestM5CurrentIsTheW2ppppInstallation(t *testing.T) {
	if CurrentM5 != InstallM520261204 || CurrentM5Abandon != InstallM5W5pppAbandon {
		t.Fatal("r4 binds the W2⁗ reinstall, and --abandon binds the W2‴ install's W5‴-stuck shape (M-D)")
	}
	in := CurrentM5
	if in.Name != "m5-20261204" || in.Stage != "/opt/agents-cloud-lab/m5-teardown-20261204" || in.ReservedNodeID != "4ba417f76dbd9104c07deb8793d80490" ||
		in.DatabaseName != "ac_m5_7b62d52aa70b" || in.DatabaseRole != "ac_m5_8911b51ed52a" || in.BootID != "629495c4-9033-4325-9a62-40d07e9e9bba" ||
		in.SSHActive || in.RunSSHDFound || !in.runSSHDCreated() || in.M5.Abandon != nil || len(in.M5.Pending) != 0 || !in.M5.ConsoleTail {
		t.Fatalf("current M5 installation %+v", in)
	}
	useInstall(t, in)
	for i, want := range []string{"/etc/.agents-cloud-recovery-m5-20261204", "/opt/.agents-cloud-recovery-m5-20261204",
		"/var/lib/.agents-cloud-recovery-m5-20261204", "/var/lib/agents-cloud/.recovery-m5-20261204"} {
		if Anchors[i] != want {
			t.Fatalf("anchor %d: %s", i, Anchors[i])
		}
	}
	// /run/sshd: route-account created it (ssh.service was inactive, the
	// directory absent on boot 629495c4), so its journal has the /run/sshd
	// line and no reload, and r4 leaves it in place, as for W2″.
	if LeftInPlace[RunSSHD] != "tmpfs privilege-separation directory adopted by ssh.service (RuntimeDirectory)" {
		t.Fatalf("the W2⁗ install created /run/sshd; r4 must leave it in place: %q", LeftInPlace[RunSSHD])
	}
	dirs, reloads := 0, 0
	for _, l := range ExpectedJournal() {
		if l.Command == "route-account" && l.Kind == "directory" && l.Target == RunSSHD {
			dirs++
		}
		if l.Command == "route-account" && l.Kind == "reload" {
			reloads++
		}
	}
	if dirs != 1 || reloads != 0 {
		t.Fatalf("the W2⁗ journal has %d route-account /run/sshd lines and %d reloads, want 1 and 0", dirs, reloads)
	}
	// The W2‴ record M-D ran with is unchanged (its abandon binding and the
	// purge's m-d binding read it).
	w2ppp := InstallM520261130
	if w2ppp.Name != "m5-20261130" || w2ppp.Stage != "/opt/agents-cloud-lab/m5-teardown-20261130" || w2ppp.ReservedNodeID != "e316599210fc843bb25cb386148ce1d0" ||
		w2ppp.DatabaseName != "ac_m5_fb8193ae1888" || w2ppp.DatabaseRole != "ac_m5_0ddf865f654b" || w2ppp.ToolSHA256 != "784d3044b9a551eece1a834a743ce9205ec27f962e274712be11d08b5b5669ca" ||
		w2ppp.BootID != "c1613882-bc6d-4db9-8b52-352ee9565fe3" || w2ppp.SSHActive || !w2ppp.RunSSHDFound || w2ppp.runSSHDCreated() ||
		len(w2ppp.M5.Pending) != 1 || w2ppp.M5.Pending[0].Field != "M5.Transition" || w2ppp.M5.ConsoleTail {
		t.Fatalf("the W2‴ install's record changed: %+v", w2ppp)
	}
	if md := InstallM5W5pppAbandon; md.Name != w2ppp.Name || md.Stage != w2ppp.Stage || md.DatabaseName != w2ppp.DatabaseName || md.ReservedNodeID != w2ppp.ReservedNodeID ||
		md.BootID != w2ppp.BootID || !md.RunSSHDFound || md.M5.Abandon == nil || md.M5.Abandon.Name != "w5ppp-i5" || len(md.M5.Pending) != 0 || md.M5.Transition != w5pppAbandonTransition || md.M5.ConsoleTail {
		t.Fatalf("the M-D abandon binding is not the W2‴ installation: %+v", md)
	}
	// The W2″ record M-C ran with is unchanged too.
	w2pp := InstallM520261127
	if w2pp.Name != "m5-20261127" || w2pp.ReservedNodeID != "0eabb6edc0672556cb4795cbfb0a2277" || w2pp.DatabaseName != "ac_m5_4a3825f4b439" ||
		w2pp.BootID != "462f4777-1321-45d4-9d3e-eb7388c580bf" || w2pp.SSHActive || w2pp.RunSSHDFound || len(w2pp.M5.Pending) != 11 {
		t.Fatalf("the W2″ install's record changed: %+v", w2pp)
	}
	for _, other := range []*Installation{InstallM520261120, InstallM5W3cAbandon, InstallM520261122, InstallM5W5Abandon, w2pp, InstallM5W3ppAbandon,
		InstallM5W3ppColdAbandon, InstallM5W3ppColdAttachAbandon, w2ppp, InstallM5W5pppAbandon} {
		if in.Name == other.Name || in.Stage == other.Stage || in.DatabaseName == other.DatabaseName || in.DatabaseRole == other.DatabaseRole ||
			in.ReservedNodeID == other.ReservedNodeID || in.ToolDir == other.ToolDir || in.ToolKeySHA256 == other.ToolKeySHA256 || in.BootID == other.BootID ||
			in.AuthorizedKeyPrefix == other.AuthorizedKeyPrefix {
			t.Fatalf("the W2⁗ installation shares an identity with %s", other.Name)
		}
	}
}
