package m3teardown

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The W2‴ reinstall's evidence: the W2‴ report (part D, 30 November; #827)
// and the W1‴ report (releases A4/B4 on lab02, C.2 of 30 November).
func w2pppReports(t *testing.T) (w2ppp, w1ppp string) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return read("../../docs/reports/m5-lab02-w2ppp-2026-11-30.md"), read("../../docs/reports/m5-lab02-w1ppp-2026-11-27.md")
}

// m5W2pppProblems lists every value of in that the W2‴ and W1‴ reports do
// not state exactly as bound. Most rows are the W2‴ report's "What step 9
// needs from D" table and its D receipt tables, rebuilt from the
// installation's own values, so a changed value no longer matches its row.
// The values that table states only as "unchanged" (kernel, Firecracker,
// jailer, the handoff and delivery tools) must equal the first install's,
// and the report must show their abbreviated form. It returns nil for the
// bound installation (TestM5W2pppRecordedValues), and a mutant of any value
// is caught (TestM5W2pppRecordedValuesCatchMutations).
//
// The route-account rows are rebuilt from SSHActive and runSSHDCreated, not
// from SSHActive alone: W2‴'s receipt is the third shape (ssh.service
// inactive, /run/sshd already present, run_sshd_created false), which W2″'s
// rule run_sshd_created = !SSHActive does not describe.
func m5W2pppProblems(in *Installation, w2ppp, w1ppp string) []string {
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
	row("Day", fmt.Sprintf("| `Day` | `%s` |", in.Day), w2ppp)
	// Name, anchors and stage are this install's own: never M-A's, M-B's or
	// M-C's.
	same("Name", in.Name, "m5-"+day)
	same("Stage", in.Stage, LabRoot+"/m5-teardown-"+day)
	for _, old := range []*Installation{first, InstallM520261122, InstallM520261127} {
		if in.Name == old.Name || in.Stage == old.Stage {
			out = append(out, "Name or Stage is "+old.Name+"'s: its anchors and stage were torn down and are still on lab02")
		}
	}
	row("JournalFrom/JournalTo", fmt.Sprintf("| `JournalFrom`, `JournalTo` | a window around 15:37:04–15:39:02Z, for example `%s`–`%s` |", in.JournalFrom, in.JournalTo), w2ppp)
	row("BootID", fmt.Sprintf("| `BootID` | `%s` |", in.BootID), w2ppp)
	row("BootID (data-fs)", fmt.Sprintf("| `boot_id` | `%s` |", in.BootID), w2ppp)
	row("BootID (W1‴ C.2)", fmt.Sprintf("**boot `%s`**, the boot the coordinator accepted", in.BootID), w1ppp)
	row("ReservedNodeID", fmt.Sprintf("| `ReservedNodeID` | `%s` |", in.ReservedNodeID), w2ppp)
	row("ReservedNodeID (identity)", fmt.Sprintf("**`node_id=%s`**", in.ReservedNodeID), w2ppp)
	row("DatabaseName/Role", fmt.Sprintf("| `DatabaseName`, `DatabaseRole` | `%s`, `%s` |", in.DatabaseName, in.DatabaseRole), w2ppp)
	row("DatabaseName/Role (cp-prepare)", fmt.Sprintf("name **`%s`**, role **`%s`**", in.DatabaseName, in.DatabaseRole), w2ppp)
	row("ToolDir", fmt.Sprintf("| `ToolDir`, `TicketSource` | `%s`, `…/%s` |", in.ToolDir, filepath.Base(in.TicketSource)), w2ppp)
	row("TicketSource", fmt.Sprintf("`ticket_source_removed` `%s`", in.TicketSource), w2ppp)
	same("TicketSource", in.TicketSource, in.ToolDir+"/node.ticket")
	same("ToolDir", in.ToolDir, LabRoot+"/m5-install-"+in.ToolSHA256[:8]+"-"+day)
	row("ToolSHA256", fmt.Sprintf("| `ToolSHA256` | `%s` |", in.ToolSHA256), w2ppp)
	row("ToolTestSHA256", fmt.Sprintf("the pin is `%s` |", in.ToolTestSHA256), w2ppp)
	row("ToolKeyMode/SHA256", fmt.Sprintf("| `ToolKeyMode`, `ToolKeySHA256` | `%04o`, `%s` |", in.ToolKeyMode, in.ToolKeySHA256), w2ppp)
	row("ToolKeySHA256 (upload)", fmt.Sprintf("| uploaded `m5-forward.pub` | `%s`: a **new** key", in.ToolKeySHA256), w2ppp)
	row("ControlPlane/VMCTL", fmt.Sprintf("`/opt/agents-cloud/bin/control-plane` `%s` (A4), `/opt/agents-cloud/bin/vmctl` `%s` (A4)", in.ControlPlaneSHA256, in.VMCTLSHA256), w2ppp)
	row("CPUnitSHA256", fmt.Sprintf("| unit | `/etc/systemd/system/agents-cloud-control-plane.service` `%s` |", in.CPUnitSHA256), w2ppp)
	row("NodeAgentSHA256", fmt.Sprintf("| `guest_agent_sha256`, `node_agent_sha256` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356`, `%s` (`HELPER_A4`) |", in.NodeAgentSHA256), w2ppp)
	row("M5.HelperA", fmt.Sprintf("| `M5.HelperA` | `%s` (`HELPER_A4`) |", s.HelperA), w2ppp)
	same("M5.HelperA", s.HelperA, in.NodeAgentSHA256)
	// Release A4's signed rows and HELPER_B4 (W1‴ release bindings, the
	// REV_S4 audit's A4.2).
	row("ControlPlane (W1‴)", fmt.Sprintf("| `bin/control-plane` | `%s` (29,167,634 B) | `%[1]s` (29,167,634 B): **equal** |", in.ControlPlaneSHA256), w1ppp)
	row("VMCTL (W1‴)", fmt.Sprintf("| `bin/vmctl` | `%s` (22,229,976 B) | `%[1]s` (22,229,976 B): **equal** (= the companion) |", in.VMCTLSHA256), w1ppp)
	row("HelperA/B (W1‴)", fmt.Sprintf("| `bin/node-agent` | A4: `HELPER_A4` `%s` (29,199,666 B); B4: `HELPER_B4` `%s` (29,199,300 B)", s.HelperA, s.HelperB), w1ppp)
	row("FragmentSHA256", fmt.Sprintf("| `FragmentSHA256` | `%s` |", in.FragmentSHA256), w2ppp)
	same("FragmentSHA256", in.FragmentSHA256, "5be9bc9875e945ccc61862c2d780ea949371cf7e3faaa1e40bfead15281377e4")
	row("ServicePlanPrefix", fmt.Sprintf("| `ServicePlanPrefix` | `%s` |", in.ServicePlanPrefix), w2ppp)
	row("ServicePlanPrefix (receipts)", fmt.Sprintf("| `/etc/agents-cloud-input/service-plan.json` (`PLAN_SHA`) | `%s` (", in.ServicePlanPrefix), w2ppp)
	row("AuthorizedKeyPrefix", fmt.Sprintf("| `AuthorizedKeyPrefix` | `%s` |", in.AuthorizedKeyPrefix), w2ppp)
	row("AuthorizedKeyPrefix (route-account)", fmt.Sprintf("| `authorized_key_sha256` | `%s` |", in.AuthorizedKeyPrefix), w2ppp)
	// The SSH fields from W2‴'s own route-account receipt. ssh_service_was and
	// reloaded follow SSHActive; run_sshd_created follows runSSHDCreated
	// (false here although ssh.service was inactive: /run/sshd was already
	// there).
	was := map[bool]string{true: "active", false: "inactive"}[in.SSHActive]
	row("SSHActive/RunSSHDFound", fmt.Sprintf("| `SSHActive`, `RelayProjectPercent` | `route-account` printed `ssh_service_was: %s`, `reloaded: %t`, **`run_sshd_created: %t`**. Unlike W2″, the tool journalled no `/run/sshd` directory",
		was, in.SSHActive, in.runSSHDCreated()), w2ppp)
	row("RelayProjectPercent", fmt.Sprintf("with its tests; `%d` | receipts, r4 source |", in.RelayProjectPercent), w2ppp)
	row("SSHActive/RunSSHDFound (route-account)", fmt.Sprintf("| `ssh_service_was`, `reloaded`, `run_sshd_created` | **`%s`, `%t`, `%t`** (W2″: `inactive`, `false`, `true`;", was, in.SSHActive, in.runSSHDCreated()), w2ppp)
	if !in.RunSSHDFound || in.SSHActive {
		out = append(out, "W2‴'s route-account is the found-/run/sshd shape: SSHActive false and RunSSHDFound true")
	}
	row("RelayProjectPercent (node-prepare)", fmt.Sprintf("| `relay_project_percent` | %d |", in.RelayProjectPercent), w2ppp)
	row("Layout.ForwardUID/GID", fmt.Sprintf("| `Layout.ForwardUID`/`ForwardGID` | `%d`/`%d` |", in.Layout.ForwardUID, in.Layout.ForwardGID), w2ppp)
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
		row("receipt "+name, fmt.Sprintf("| `%s.json` | `%s` | %s |", name, sha, start), w2ppp)
		if start <= prev {
			out = append(out, fmt.Sprintf("command %s starts at %s, not after %s", name, start, prev))
		}
		prev = start
	}
	row("CommandStarts", fmt.Sprintf("| `CommandStarts` | `data-fs %s`, `route-account %s`, `cp-prepare %s`, `cp-start %s`, `node-prepare %s` |",
		in.CommandStarts["data-fs"], in.CommandStarts["route-account"], in.CommandStarts["cp-prepare"], in.CommandStarts["cp-start"], in.CommandStarts["node-prepare"]), w2ppp)
	// node-prepare's output ends at 15:39:02 (guest clock; the Mac's send
	// table says 15:39:03): the window must hold that too.
	if in.JournalTo <= "15:39:02" {
		out = append(out, fmt.Sprintf("journal window ends at %s, before node-prepare ended (15:39:02)", in.JournalTo))
	}
	row("node-prepare end", "D.5 `STEP=node-prepare NODE=e3165992…` | `35b1866742cf3eaf1786a4e9e06aab5903a03cb6185f218da0ba89aa3965b961` | 15:38:59–15:39:03 |", w2ppp)
	// The lab filesystem.
	row("M5.LoopDevice/LabMountID", fmt.Sprintf("| `M5.LoopDevice`, lab mount ID | **`%s`**, **`%s`** (the data XFS is mount %s, `%s`) |", s.LoopDevice, s.LabMountID, s.DataMountID, s.DataDevice), w2ppp)
	row("M5.LoopDevice (data-fs)", fmt.Sprintf("| **`loop_device`** | **`%s`**;", s.LoopDevice), w2ppp)
	row("M5.LabMountID (data-fs)", fmt.Sprintf("| **`mount_id`**, `super_options` | **`%s`**;", s.LabMountID), w2ppp)
	row("M5.DataMountID/DataDevice (data-fs)", fmt.Sprintf("| `image_filesystem` | `%s` XFS at `%s`, device `%s`, mount ID %s |", s.SharedSource, DataRoot, s.DataDevice, s.DataMountID), w2ppp)
	row("M5 lab filesystem", fmt.Sprintf("| `M5.ImageBytes`, `ImageDir`, `Image`, `FSLabel`, `SharedSource` | `%d`, `%s`, `…/%s`, `%s`, `%s` |", s.ImageBytes, s.ImageDir, filepath.Base(s.Image), s.FSLabel, s.SharedSource), w2ppp)
	same("M5.Image", filepath.Dir(s.Image), s.ImageDir)
	row("M5.Image (data-fs)", fmt.Sprintf("| `image`, `image_bytes` | `%s`, 68,719,476,736", s.Image), w2ppp)
	if s.ImageBytes != 68719476736 {
		out = append(out, fmt.Sprintf("image bytes %d", s.ImageBytes))
	}
	// The candidate is W1's, reused (W1‴'s guest-agent reuse check; W2‴'s
	// minimal-verify output is byte-equal to W2″'s), so the full values are
	// the first install's.
	row("M5.Candidate", fmt.Sprintf("| `M5.CandidateName`, `RootSHA256`, `DataSHA256` | `%s`, `%s`, `%s` |", s.CandidateName, short(s.RootSHA256), short(s.DataSHA256)), w2ppp)
	same("M5.CandidateName", s.CandidateName, first.M5.CandidateName)
	same("M5.RootSHA256", s.RootSHA256, first.M5.RootSHA256)
	same("M5.DataSHA256", s.DataSHA256, first.M5.DataSHA256)
	row("Firecracker/Jailer/Kernel", fmt.Sprintf("| `FirecrackerSHA256`, `JailerSHA256`, `M5.KernelSHA256` | unchanged (`%s…`, `%s…`, `%s…`) |", in.FirecrackerSHA256[:8], in.JailerSHA256[:8], s.KernelSHA256[:8]), w2ppp)
	same("FirecrackerSHA256", in.FirecrackerSHA256, first.FirecrackerSHA256)
	same("JailerSHA256", in.JailerSHA256, first.JailerSHA256)
	same("M5.KernelSHA256", s.KernelSHA256, first.M5.KernelSHA256)
	// Inputs: A4, B4, the candidate, Firecracker. The W2‴ table has no Inputs
	// row: A4 is cp-prepare's release directory, both are W1‴ C.2's, and the
	// candidate is data-fs's source.
	if len(in.Inputs) != 4 {
		out = append(out, fmt.Sprintf("inputs %v", in.Inputs))
	} else {
		row("Inputs[0] (cp-prepare)", fmt.Sprintf("| release | `v0.0.0-lab+m5.1931f0d5`, archive `ff945d7699c94a3aad6c2bdae1725867edfa0758ba9ce7234245221ead5fb1e4`, `%s/extracted` |", in.Inputs[0]), w2ppp)
		row("Inputs (W1‴ C.2)", fmt.Sprintf("| **release dir on lab02** | **`%s`** (`extracted/`) | **`%s`** (`extracted/`) |", in.Inputs[0], in.Inputs[1]), w1ppp)
		row("Inputs[2] (data-fs)", fmt.Sprintf("| `source_candidate`, `candidate_manifest_sha256` | `%s`,", in.Inputs[2]), w2ppp)
		same("Inputs[2]", in.Inputs[2], DataRoot+"/linux-images/"+s.CandidateName)
		same("Inputs[3]", in.Inputs[3], first.Inputs[3])
	}
	// Unchanged since the first install; the frozen copies bind the bytes.
	same("M5.HandoffToolSHA256", s.HandoffToolSHA256, first.M5.HandoffToolSHA256)
	same("M5.DeliveryToolSHA256", s.DeliveryToolSHA256, first.M5.DeliveryToolSHA256)
	same("M5.FaultState", s.FaultState, first.M5.FaultState)
	pending := pendingFieldList(s)
	if contains(pending, "M5.FaultCheckpoint") && len(s.FaultSettled) != 0 {
		out = append(out, "W3‴ starts m5-g4-fault empty: no settled record until the pin PR adds an observed one")
	}
	if contains(pending, "M5.Transition") && s.Transition != m5RerunSuccessTransition {
		out = append(out, fmt.Sprintf("pending transition counts are not the rerun's success path: %+v", s.Transition))
	}
	if s.Abandon != nil {
		out = append(out, "the W2‴ installation is the success path")
	}
	return out
}

// TestM5W2pppRecordedValues binds every recorded value of the W2‴ reinstall
// to the evidence it was copied from: the W2‴ report (D receipts and
// outputs, its step-9 table) and the W1‴ report (release A4/B4).
func TestM5W2pppRecordedValues(t *testing.T) {
	w2ppp, w1ppp := w2pppReports(t)
	for _, p := range m5W2pppProblems(InstallM520261130, w2ppp, w1ppp) {
		t.Error(p)
	}
}

// TestM5W2pppRecordedValuesCatchMutations: changing any one recorded value
// (mostly to the W2″ install's value, the likeliest copy error) is caught.
func TestM5W2pppRecordedValuesCatchMutations(t *testing.T) {
	w2ppp, w1ppp := w2pppReports(t)
	prev, p5 := InstallM520261127, InstallM520261127.M5
	for name, mutate := range map[string]func(in *Installation, s *M5Spec){
		"Name":               func(in *Installation, s *M5Spec) { in.Name = prev.Name },
		"Stage":              func(in *Installation, s *M5Spec) { in.Stage = prev.Stage },
		"Day":                func(in *Installation, s *M5Spec) { in.Day = prev.Day },
		"JournalTo":          func(in *Installation, s *M5Spec) { in.JournalTo = "15:39:00" },
		"JournalTo (report)": func(in *Installation, s *M5Spec) { in.JournalTo = "15:41:00" },
		"JournalFrom":        func(in *Installation, s *M5Spec) { in.JournalFrom = "15:37:05" },
		"JournalFrom early":  func(in *Installation, s *M5Spec) { in.JournalFrom = "15:30:00" },
		"CommandStarts":      func(in *Installation, s *M5Spec) { in.CommandStarts["cp-start"] = "15:38:08" },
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
		// W2″'s route-account shape (inactive, /run/sshd created): the
		// likeliest copy error, which the W2‴ report warns of.
		"RunSSHDFound": func(in *Installation, s *M5Spec) { in.RunSSHDFound = prev.RunSSHDFound },
		// W2′'s shape (active, reloaded), with and without the found flag.
		"SSHActive":            func(in *Installation, s *M5Spec) { in.SSHActive = true },
		"SSHActive, not found": func(in *Installation, s *M5Spec) { in.SSHActive, in.RunSSHDFound = true, false },
		"RelayProjectPercent":  func(in *Installation, s *M5Spec) { in.RelayProjectPercent = 0 },
		"ForwardUID":           func(in *Installation, s *M5Spec) { l := *in.Layout; l.ForwardUID = 998; in.Layout = &l },
		"Inputs[0]":            func(in *Installation, s *M5Spec) { in.Inputs[0] = prev.Inputs[0] },
		"Inputs[1]":            func(in *Installation, s *M5Spec) { in.Inputs[1] = prev.Inputs[1] },
		"Inputs[2]":            func(in *Installation, s *M5Spec) { in.Inputs[2] = DataRoot + "/linux-images/candidate-other" },
		"Inputs[3]":            func(in *Installation, s *M5Spec) { in.Inputs[3] = LabRoot + "/release-v1.15.0-x86_64" },
		"Inputs count":         func(in *Installation, s *M5Spec) { in.Inputs = in.Inputs[:3] },
		"M5.HelperA":           func(in *Installation, s *M5Spec) { s.HelperA = p5.HelperA },
		"M5.HelperB":           func(in *Installation, s *M5Spec) { s.HelperB = p5.HelperB },
		"M5.LoopDevice":        func(in *Installation, s *M5Spec) { s.LoopDevice = "/dev/loop1" },
		"M5.LabMountID":        func(in *Installation, s *M5Spec) { s.LabMountID = p5.LabMountID },
		"M5.DataMountID":       func(in *Installation, s *M5Spec) { s.DataMountID = "49" },
		"M5.DataDevice":        func(in *Installation, s *M5Spec) { s.DataDevice = "253:17" },
		"M5.ImageBytes":        func(in *Installation, s *M5Spec) { s.ImageBytes = 32768 << 20 },
		"M5.ImageDir":          func(in *Installation, s *M5Spec) { s.ImageDir = DataRoot + "/lab-m5-other" },
		"M5.Image":             func(in *Installation, s *M5Spec) { s.Image = s.ImageDir + "/other.xfs" },
		"M5.FSLabel":           func(in *Installation, s *M5Spec) { s.FSLabel = "ac-m5-other" },
		"M5.SharedSource":      func(in *Installation, s *M5Spec) { s.SharedSource = "/dev/vdc" },
		"M5.CandidateName":     func(in *Installation, s *M5Spec) { s.CandidateName = "candidate-other" },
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
			// These two are bound only while W3‴/W5‴ has not given them;
			// the pin PR binds the observed values instead.
			if p := map[string]string{"M5.FaultSettled": "M5.FaultCheckpoint", "M5.Transition": "M5.Transition"}[name]; p != "" && !contains(pendingFieldList(InstallM520261130.M5), p) {
				t.Skip("pinned")
			}
			in := copyInstallation(InstallM520261130)
			mutate(in, in.M5)
			if len(m5W2pppProblems(in, w2ppp, w1ppp)) == 0 {
				t.Fatalf("mutant %s passed", name)
			}
		})
	}
	// The copies are independent: the bound installation still passes.
	if p := m5W2pppProblems(InstallM520261130, w2ppp, w1ppp); len(p) != 0 {
		t.Fatalf("a mutant changed the bound installation: %v", p)
	}
}

// TestM5CurrentIsTheW2pppInstallation: since REV_S4 step 9 the r4 command
// binds the W2‴ reinstall, its success-path binding, and --abandon still
// binds the W2″ install's W3″ shape after the reset (M-C, applied on 30
// November), a record like M-A's and M-B's before it. The earlier
// installations and their abandon derivations stay the records M-A, M-B and
// M-C ran with: same name, stage, database, node and pending set as before.
func TestM5CurrentIsTheW2pppInstallation(t *testing.T) {
	if CurrentM5 != InstallM520261130 || CurrentM5Abandon != InstallM5W5pppAbandon {
		t.Fatal("r4 binds the W2‴ reinstall, and --abandon binds its W5‴-stuck shape (M-D)")
	}
	in := CurrentM5
	if in.Name != "m5-20261130" || in.Stage != "/opt/agents-cloud-lab/m5-teardown-20261130" || in.ReservedNodeID != "e316599210fc843bb25cb386148ce1d0" ||
		in.DatabaseName != "ac_m5_fb8193ae1888" || in.DatabaseRole != "ac_m5_0ddf865f654b" || in.BootID != "c1613882-bc6d-4db9-8b52-352ee9565fe3" ||
		in.SSHActive || !in.RunSSHDFound || in.runSSHDCreated() || in.M5.Abandon != nil || len(in.M5.Pending) != 1 || in.M5.Pending[0].Field != "M5.Transition" {
		t.Fatalf("current M5 installation %+v", in)
	}
	useInstall(t, in)
	for i, want := range []string{"/etc/.agents-cloud-recovery-m5-20261130", "/opt/.agents-cloud-recovery-m5-20261130",
		"/var/lib/.agents-cloud-recovery-m5-20261130", "/var/lib/agents-cloud/.recovery-m5-20261130"} {
		if Anchors[i] != want {
			t.Fatalf("anchor %d: %s", i, Anchors[i])
		}
	}
	// /run/sshd: route-account found it (MC-R r4's plan made it on this boot),
	// so its journal has no /run/sshd line and no reload, and r4 leaves it in
	// place.
	if !strings.Contains(LeftInPlace[RunSSHD], "found already present") {
		t.Fatalf("the W2‴ install found /run/sshd; r4 must leave it in place as found: %q", LeftInPlace[RunSSHD])
	}
	for _, l := range ExpectedJournal() {
		if l.Command == "route-account" && (l.Target == RunSSHD || l.Kind == "reload") {
			t.Fatalf("the W2‴ journal has no route-account %s %s line", l.Kind, l.Target)
		}
	}
	// The W2″ record M-C ran with is unchanged (its abandon bindings and the
	// purge's m-c binding read it).
	w2pp := InstallM520261127
	if w2pp.Name != "m5-20261127" || w2pp.Stage != "/opt/agents-cloud-lab/m5-teardown-20261127" || w2pp.ReservedNodeID != "0eabb6edc0672556cb4795cbfb0a2277" ||
		w2pp.DatabaseName != "ac_m5_4a3825f4b439" || w2pp.DatabaseRole != "ac_m5_2cee2c8ed52e" || w2pp.ToolSHA256 != "7a26d05bacf4198ae56478d473865c87dde89ebe4bf5f5221bd5bc3c800a5562" ||
		w2pp.BootID != "462f4777-1321-45d4-9d3e-eb7388c580bf" || w2pp.SSHActive || w2pp.RunSSHDFound || !w2pp.runSSHDCreated() ||
		len(w2pp.M5.Pending) != 11 || w2pp.M5.Transition != m5RerunSuccessTransition {
		t.Fatalf("the W2″ install's record changed: %+v", w2pp)
	}
	for _, a := range []*Installation{InstallM5W3ppAbandon, InstallM5W3ppColdAbandon, InstallM5W3ppColdAttachAbandon} {
		if a.Name != w2pp.Name || a.Stage != w2pp.Stage || a.DatabaseName != w2pp.DatabaseName || a.ReservedNodeID != w2pp.ReservedNodeID ||
			a.M5.Abandon == nil || a.RunSSHDFound || len(a.M5.Pending) != 0 {
			t.Fatalf("an M-C abandon binding of %s is not the W2″ installation", a.Name)
		}
	}
	// M-D's abandon binding is the W2‴ installation with nothing pending.
	if md := InstallM5W5pppAbandon; md.Name != in.Name || md.Stage != in.Stage || md.DatabaseName != in.DatabaseName || md.ReservedNodeID != in.ReservedNodeID ||
		md.BootID != in.BootID || !md.RunSSHDFound || md.M5.Abandon == nil || md.M5.Abandon.Name != "w5ppp-i5" || len(md.M5.Pending) != 0 || md.M5.Transition != w5pppAbandonTransition {
		t.Fatalf("the M-D abandon binding is not the W2‴ installation: %+v", md)
	}
	// The W2′ record M-B ran with is unchanged too.
	w2p := InstallM520261122
	if w2p.Name != "m5-20261122" || w2p.ReservedNodeID != "4f11d9de8b85b2f0cf620a6014facd66" || w2p.DatabaseName != "ac_m5_77b353e6872a" ||
		w2p.BootID != "d7a1d856-0f6c-4926-9782-064907e41b68" || !w2p.SSHActive || w2p.RunSSHDFound || len(w2p.M5.Pending) != 1 {
		t.Fatalf("the W2′ install's record changed: %+v", w2p)
	}
	// And so is the W5 abandon binding M-B ran with (rv840's nit: re-checked).
	if w5 := InstallM5W5Abandon; w5.Name != w2p.Name || w5.Stage != w2p.Stage || w5.DatabaseName != w2p.DatabaseName || w5.ReservedNodeID != w2p.ReservedNodeID ||
		w5.BootID != w2p.BootID || w5.M5.Abandon == nil || w5.M5.Abandon.Name != "w5-i2" || w5.M5.Abandon.Kind != AbandonRetryable || len(w5.M5.Pending) != 0 || w5.M5.Transition != w5AbandonTransition {
		t.Fatalf("the M-B abandon binding changed: %+v", w5)
	}
	for _, other := range []*Installation{InstallM520261120, InstallM5W3cAbandon, w2p, InstallM5W5Abandon, w2pp, InstallM5W3ppAbandon, InstallM5W3ppColdAbandon, InstallM5W3ppColdAttachAbandon} {
		if in.Name == other.Name || in.Stage == other.Stage || in.DatabaseName == other.DatabaseName || in.DatabaseRole == other.DatabaseRole ||
			in.ReservedNodeID == other.ReservedNodeID || in.ToolDir == other.ToolDir || in.ToolKeySHA256 == other.ToolKeySHA256 || in.BootID == other.BootID {
			t.Fatalf("the W2‴ installation shares an identity with %s", other.Name)
		}
	}
	// No other installation has the found-/run/sshd shape.
	for _, other := range []*Installation{Install20261118, Install20261119, InstallM520261120, w2p, w2pp} {
		if other.RunSSHDFound {
			t.Fatalf("%s is not the found-/run/sshd shape", other.Name)
		}
	}
}

// TestM5RouteAccountShapes: r4's three route-account shapes, each bound only
// by a receipt and a journal that agree with it exactly. With RunSSHDFound
// (W2‴: ssh.service inactive, /run/sshd already present) the receipt must
// say ssh_service_was inactive, run_sshd_created false and reloaded false,
// and the journal has neither a /run/sshd line nor a reload. The other two
// shapes are unchanged: inactive with /run/sshd created (W2″, the 18
// November M3 install) and active with a reload (W2′, 19 November).
func TestM5RouteAccountShapes(t *testing.T) {
	type receipt struct {
		was             string
		created, reload bool
	}
	shapes := []struct {
		name          string
		active, found bool
		ok            receipt
		dirLine, rel  bool
		allowlist     string
	}{
		{"inactive, created (W2″)", false, false, receipt{"inactive", true, false}, true, false, "ssh.service was inactive (journal directory /run/sshd; no reload)"},
		{"inactive, found (W2‴)", false, true, receipt{"inactive", false, false}, false, false, "ssh.service was inactive and /run/sshd already present (no journal directory /run/sshd; no reload)"},
		{"active (W2′)", true, false, receipt{"active", false, true}, false, true, "ssh.service was active and reloaded (journal reload ssh.service; no /run/sshd created)"},
	}
	all := []receipt{}
	for _, was := range []string{"inactive", "active", "", "failed"} {
		for _, c := range []bool{false, true} {
			for _, r := range []bool{false, true} {
				all = append(all, receipt{was, c, r})
			}
		}
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			in := copyInstallation(InstallM520261130)
			in.SSHActive, in.RunSSHDFound = sh.active, sh.found
			useInstall(t, in)
			// The journal: a route-account /run/sshd line exactly in the
			// created shape, a reload exactly in the active one.
			var dir, rel int
			for _, l := range ExpectedJournal() {
				if l.Command == "route-account" && l.Kind == "directory" && l.Target == RunSSHD {
					dir++
				}
				if l.Command == "route-account" && l.Kind == "reload" && l.Target == SSHUnit {
					rel++
				}
			}
			if (dir == 1) != sh.dirLine || (rel == 1) != sh.rel || dir > 1 || rel > 1 {
				t.Fatalf("journal has %d /run/sshd and %d reload lines", dir, rel)
			}
			if got := routeShape(in); got != sh.allowlist {
				t.Fatalf("allowlist route shape %q", got)
			}
			if (LeftInPlace[RunSSHD] != "") == sh.active {
				t.Fatalf("/run/sshd left in place: %q", LeftInPlace[RunSSHD])
			}
			// The receipt: exactly the shape's (ssh_service_was "" is the
			// older inactive spelling r3 already accepts).
			for _, r := range all {
				var rc Receipts
				rc.Route.Account.Name, rc.Route.Account.UID, rc.Route.Account.GID = ForwardUser, ForwardUID, ForwardGID
				rc.Route.Account.Home, rc.Route.Account.Shell = ForwardHome, NoLogin
				rc.Route.Fragment, rc.Route.FragmentSHA, rc.Route.AuthorizedKey = SSHDFragment, FragmentSHA256, AuthorizedKeyPrefix
				rc.Route.SSHWas, rc.Route.RunSSHD, rc.Route.Reloaded = r.was, &r.created, &r.reload
				err := checkReceipts(&rc, "")
				routeErr := err != nil && strings.Contains(err.Error(), "ssh handling")
				want := r == sh.ok || (!sh.active && r.was == "" && r.created == sh.ok.created && r.reload == sh.ok.reload)
				if routeErr == want {
					t.Fatalf("receipt %+v: %v (want accepted %v)", r, err, want)
				}
			}
		})
	}
	// Found with an active ssh.service is no recorded shape: refused.
	in := copyInstallation(InstallM520261130)
	in.SSHActive = true
	useInstall(t, in)
	var rc Receipts
	rc.Route.Account.Name, rc.Route.Account.UID, rc.Route.Account.GID = ForwardUser, ForwardUID, ForwardGID
	rc.Route.Account.Home, rc.Route.Account.Shell = ForwardHome, NoLogin
	rc.Route.Fragment, rc.Route.FragmentSHA, rc.Route.AuthorizedKey = SSHDFragment, FragmentSHA256, AuthorizedKeyPrefix
	created, reloaded := false, true
	rc.Route.SSHWas, rc.Route.RunSSHD, rc.Route.Reloaded = "active", &created, &reloaded
	if err := checkReceipts(&rc, ""); err == nil || !strings.Contains(err.Error(), "no recorded shape") {
		t.Fatalf("an active found-/run/sshd binding was accepted: %v", err)
	}
	// A receipt without either flag is refused in every shape (a missing
	// run_sshd_created must not read as the found shape's false).
	useInstall(t, InstallM520261130)
	for _, drop := range []string{"run_sshd_created", "reloaded"} {
		f, r := false, false
		rc.Route.SSHWas, rc.Route.RunSSHD, rc.Route.Reloaded = "inactive", &f, &r
		if drop == "run_sshd_created" {
			rc.Route.RunSSHD = nil
		} else {
			rc.Route.Reloaded = nil
		}
		if err := checkReceipts(&rc, ""); err == nil || !strings.Contains(err.Error(), "ssh handling is incomplete") {
			t.Fatalf("a receipt without %s was accepted: %v", drop, err)
		}
	}
}
