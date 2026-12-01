package m3teardown

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The W3″ abandon shape's values are bound to the M-C section of the runbook
// (its "What the abandon mode binds" table, copied from the W3″ raw evidence
// m5-lab02-w3pp-20261127: holds-g 7678a3b6…, checkpoint-1.json 705b62ea…,
// runtime-g 93103da1…, state-g 921b7101…, each equal to its row in
// evidence-sha256.txt 9b019ab9…) and, once PR #782 merges it, to the W3″
// report.

func mcSection(t *testing.T) (mc, w3pp string) {
	t.Helper()
	b, err := os.ReadFile("../../docs/runbooks/m5-lab02-installed-transition.md")
	if err != nil {
		t.Fatal(err)
	}
	rb := string(b)
	start := strings.Index(rb, "### M-C: abandon teardown of the W3″-stuck installation")
	end := strings.Index(rb, "### r4 and the lab filesystem")
	if start < 0 || end < start {
		t.Fatal("runbook has no M-C section before \"r4 and the lab filesystem\"")
	}
	// The report is on PR #782's branch until it merges.
	if r, err := os.ReadFile("../../docs/reports/m5-lab02-w3pp-2026-11-27.md"); err == nil {
		w3pp = string(r)
	}
	return rb[start:end], w3pp
}

// m5W3ppAbandonProblems lists every value of the W3″ abandon installation
// that the M-C table (or the W3″ report, when present) does not state exactly
// as bound, and every binding rule the shape breaks.
func m5W3ppAbandonProblems(in *Installation, mc, w3pp string) []string {
	var out []string
	a, s := in.M5.Abandon, in.M5
	if a == nil || a.LiveVMM == nil {
		return []string{"no abandon shape or no live VMM"}
	}
	row := func(name, text, doc string) {
		if doc != "" && !strings.Contains(doc, text) {
			out = append(out, fmt.Sprintf("%s: no %q", name, text))
		}
	}
	short := func(h string) string {
		if len(h) < 8 {
			return "<short " + h + ">"
		}
		return h[:8] + "…"
	}
	if a.Name != "w3pp-e4" || a.Kind != AbandonSuspending || a.Quarantine != "abandoned-"+a.Name || a.handoffRan() || a.stagesRan() {
		out = append(out, fmt.Sprintf("name/kind/quarantine %s %s %s", a.Name, a.Kind, a.Quarantine))
	}
	row("machine", fmt.Sprintf("| machine | `%s` desired `suspended`, observed `running`, generation %d, current op = the create operation `%s`, node `%s` |", a.Machine, a.MachineGeneration, a.Owner, a.Node), mc)
	row("reservation", fmt.Sprintf("| machine reservation | %d vCPU, %d MiB, %d MiB disk, unreleased; nothing released", a.VCPUs, a.MemoryMiB, a.MachineDiskMiB), mc)
	if a.Node != in.ReservedNodeID {
		out = append(out, "the machine is not on the installation's node")
	}
	row("checkpoint", fmt.Sprintf("| checkpoint | `%s` `suspending`, source = the owner `%s`, suspend `%s` **without a suspend receipt**", a.Checkpoint, short(a.Owner), a.SuspendOp), mc)
	row("checkpoint reservation", fmt.Sprintf("| checkpoint reservation | %s MiB, unreleased, no release receipt |", thousands(a.CheckpointMiB)), mc)
	row("holds", fmt.Sprintf("`OPEN-HOLDS` `1 %d %d 0 0 0`", a.MachineDiskMiB, a.CheckpointMiB), mc)
	if a.Transition != w3ppAbandonTransition || s.Transition != w3ppAbandonTransition || w3ppAbandonTransition != (TransitionState{Checkpoints: 1, CheckpointsNotRetired: 1}) {
		out = append(out, fmt.Sprintf("transition %+v", a.Transition))
	}
	if a.ResumeOp != "" || a.Retirement != "" || a.Disposal != "" || a.RetirementCommandSHA != "" || a.DisposalCommandSHA != "" || a.DisposalCopyMiB != 0 || len(a.ResumeRecords) != 0 ||
		a.OwnershipFileSHA256 != "" || a.ManifestSHA256 != "" || len(a.Policies) != 0 || a.Policies == nil || a.HandoffBackups != nil || a.Delivery != nil || a.DeadNode != nil {
		out = append(out, "a field of another shape is set (resume, retirement, disposal, manifest, policy, handoff, delivery, dead node)")
	}
	// The helper's records.
	wantOwner := []string{"persistent-ownership/" + a.Owner + ".launched.json", "persistent-ownership/" + a.Owner + ".prepared.json"}
	if !reflect.DeepEqual(a.OwnerRecords, wantOwner) {
		out = append(out, fmt.Sprintf("owner records %v", a.OwnerRecords))
	}
	row("owner records", fmt.Sprintf("| owner's launch records | `persistent-ownership/%s.launched.json` and `….prepared.json`, and nothing else", short(a.Owner)), mc)
	row("intent", fmt.Sprintf("| retained intent | `persistent-checkpoints/%s.suspend-intent.json`, root 0600, the only entry", short(a.SuspendOp)), mc)
	row("capture", fmt.Sprintf("| capture | `checkpoint-captures/%s/` the one entry of `checkpoint-captures/`, **empty** |", short(a.Checkpoint)), mc)
	if a.SnapshotMemoryBytes != 536870912 || a.SnapshotStateMaxBytes != 64<<20 {
		out = append(out, fmt.Sprintf("snapshot outputs %d / %d", a.SnapshotMemoryBytes, a.SnapshotStateMaxBytes))
	}
	row("outputs", fmt.Sprintf("`checkpoint-%s-memory.bin` of exactly %s B and `checkpoint-%s-state.bin` of 1 B to 64 MiB, each a regular file owned %d:%d", short(a.Checkpoint), thousands(a.SnapshotMemoryBytes), short(a.Checkpoint), a.LiveVMM.UID, a.LiveVMM.GID), mc)
	if len(a.Artifacts) != 2 || a.Artifacts["root.ext4"] != (AbandonArtifact{Bytes: 2147483648}) || a.Artifacts["data.ext4"] != (AbandonArtifact{Bytes: 1073741824}) {
		out = append(out, fmt.Sprintf("artifacts %+v (no manifest: the jail disks' sizes only)", a.Artifacts))
	}
	row("in place", fmt.Sprintf("the jail's `root.ext4` (%s B) and `data.ext4` (%s B) and the snapshot memory", thousands(a.Artifacts["root.ext4"].Bytes), thousands(a.Artifacts["data.ext4"].Bytes)), mc)
	// The suspend command (checkpoint-1.json suspend_command).
	var cmd struct {
		Version      int            `json:"version"`
		CheckpointID string         `json:"checkpoint_id"`
		IssuedAt     string         `json:"issued_at"`
		Src          map[string]any `json:"source"`
		Resources    map[string]any `json:"resources"`
	}
	if err := json.Unmarshal([]byte(a.SuspendCommand), &cmd); err != nil {
		out = append(out, "suspend command: "+err.Error())
	} else {
		src := cmd.Src
		if cmd.Version != 1 || cmd.CheckpointID != a.Checkpoint || cmd.IssuedAt != "2026-11-27T16:32:26.163986Z" || src["machine_id"] != a.Machine || src["node_id"] != a.Node ||
			src["start_operation_id"] != a.Owner || src["disk_owner_operation_id"] != a.Owner || src["suspend_operation_id"] != a.SuspendOp || src["suspend_command_sha256"] != "" ||
			src["generation"] != float64(a.MachineGeneration) || src["firecracker_sha256"] != in.FirecrackerSHA256 || src["kernel_sha256"] != s.KernelSHA256 ||
			src["rootfs_sha256"] != s.RootSHA256 || src["data_disk_sha256"] != s.DataSHA256 || src["assignment_id"] != "892348997a376fedcc61cd84455fa350" || len(src) != 22 ||
			cmd.Resources["memory_mib"] != float64(512) || cmd.Resources["disk_mib"] != float64(3072) {
			out = append(out, fmt.Sprintf("suspend command does not name this shape and installation: %+v", cmd))
		}
	}
	// The bytes: checkpoint-1.json's suspend_command, keys sorted, compact
	// (python3 json.dumps(sort_keys=True, separators=(',', ':'))).
	if digest([]byte(a.SuspendCommand)) != w3ppSuspendCommandSHA256 {
		out = append(out, "suspend command is not checkpoint-1.json's")
	}
	row("suspend command", "issued `2026-11-27T16:32:26.163986Z`, every source, compatibility, network and resource field", mc)
	// The live VMM.
	l := a.LiveVMM
	if l.PID != 5890 || l.StartTicks != 1826518 || l.UID != 200000 || l.GID != 200000 || l.Cgroup != "/system.slice/agents-cloud-helper.service/persistent/"+a.Owner ||
		l.Netns != "ac-persistent-"+a.Owner || l.HeldClaim != a.Owner || len(l.Cmdline) != 11 || l.Cmdline[0] != "/firecracker" || l.Cmdline[2] != a.Owner || l.Cmdline[10] != "/api.socket" {
		out = append(out, fmt.Sprintf("live VMM %+v", l))
	}
	row("vmm", fmt.Sprintf("| live VMM | pid `%d`, start ticks `%d`, uid/gid `%d`, cgroup `%s`, argv `%s --id %s %s`, executable `firecracker` with the installation's Firecracker bytes `%s`", l.PID, l.StartTicks, l.UID, l.Cgroup,
		l.Cmdline[0], short(l.Cmdline[2]), strings.Join(l.Cmdline[3:], " "), short(in.FirecrackerSHA256)), mc)
	row("vmm network", fmt.Sprintf("| its network | managed namespaces exactly `%s`; host firewall nftables lines only (count bound at plan), no iptables rule; the pool allocation `%s` active and unreleased |", l.Netns, short(l.HeldClaim)), mc)
	row("fleet", fmt.Sprintf("| fleet | exactly `fleet/%s` and `fleet/%s.json`", short(a.Owner), short(a.Owner)), mc)
	if !reflect.DeepEqual(abandonSkip(a), []string{"fleet/" + a.Owner, "fleet/" + a.Owner + ".json"}) {
		out = append(out, fmt.Sprintf("skip %v", abandonSkip(a)))
	}
	row("quarantine", fmt.Sprintf("| quarantine | `%s` |", a.Quarantine), mc)
	// No stage, no fault, no handoff, nothing pending, no stand-in.
	if s.DeliveryStage != "" || s.DeliveryToolSHA256 != "" || s.FaultCheckpoint != "" || s.FaultOwner != "" || len(s.FaultSettled) != 0 || s.HandoffStage != "" || s.HandoffReceiptSHA256 != "" ||
		s.TargetNodeUnitSHA256 != "" || s.FaultState != LabRoot+"/m5-g4-fault" {
		out = append(out, "a stage, fault record or handoff value is bound")
	}
	if len(s.Pending) != 0 || len(standInFields(in)) != 0 {
		out = append(out, fmt.Sprintf("pending %d, stand-ins %v", len(s.Pending), standInFields(in)))
	}
	// The base installation's D values, unchanged.
	base := InstallM520261127
	if in.Name != base.Name || in.Stage != base.Stage || in.DatabaseName != base.DatabaseName || in.ReservedNodeID != base.ReservedNodeID || in.BootID != base.BootID ||
		s.HelperA != base.M5.HelperA || s.LabMountID != "53" || s.LoopDevice != "/dev/loop0" || s.Image != base.M5.Image {
		out = append(out, "the W2″ installation's values differ")
	}
	// The W3″ report, once merged.
	row("W3″ checkpoint", fmt.Sprintf("checkpoint `%s` stays `suspending`", a.Checkpoint), w3pp)
	row("W3″ machine", fmt.Sprintf("the machine `%s` is desired `suspended`, observed `running`", a.Machine), w3pp)
	row("W3″ suspend op", fmt.Sprintf("operation\n  `%s`", a.SuspendOp), w3pp)
	row("W3″ owner", fmt.Sprintf("create/owner op **`%s`**", a.Owner), w3pp)
	row("W3″ VMM", fmt.Sprintf("firecracker PID %d, uid %d", l.PID, l.UID), w3pp)
	row("W3″ holds", fmt.Sprintf("`OPEN-HOLDS` `1 %d %d 0 0 0`", a.MachineDiskMiB, a.CheckpointMiB), w3pp)
	return out
}

// w3ppSuspendCommandSHA256 is the SHA-256 of checkpoint-1.json's
// suspend_command in that canonical form (W3″ evidence, 705b62ea…).
const w3ppSuspendCommandSHA256 = "cc4b7d48601cb23c7784a86a4a6ece683a61d96470433e1d5170f274eaddcecd"

func TestM5W3ppAbandonRecordedValues(t *testing.T) {
	mc, w3pp := mcSection(t)
	if p := m5W3ppAbandonProblems(InstallM5W3ppAbandon, mc, w3pp); len(p) != 0 {
		t.Fatalf("the W3″ abandon installation differs from the M-C table:\n%s", strings.Join(p, "\n"))
	}
	// From the lab host's reset (28 November) --abandon bound the post-reset
	// form (m5_cold_values_test.go); since M-D it binds w5ppp-i5, and both
	// W3″ shapes are records.
	if CurrentM5Abandon != InstallM5W5pppAbandon || InstallM5W3ppAbandon.M5.Abandon != &w3ppAbandon || w3ppAbandon.Cold != nil {
		t.Fatal("--abandon must bind M-D's w5ppp-i5, and w3pp-e4 stay a record")
	}
	// The records stay what M-A and M-B ran with.
	if InstallM5W5Abandon.M5.Abandon != &w5Abandon || InstallM5W3cAbandon.M5.Abandon != &w3cAbandon || w5Abandon.LiveVMM != nil || w3cAbandon.LiveVMM != nil {
		t.Fatal("the M-A and M-B records changed")
	}
}

// TestM5W3ppAbandonValueMutants: every one-value change of the shape is
// caught by the table, the rules or the expected snapshot.
func TestM5W3ppAbandonValueMutants(t *testing.T) {
	mc, w3pp := mcSection(t)
	other := w5Abandon
	for name, mutate := range map[string]func(a *AbandonSpec){
		"machine W5":        func(a *AbandonSpec) { a.Machine = other.Machine },
		"generation 2":      func(a *AbandonSpec) { a.MachineGeneration = 2 },
		"node W2′":          func(a *AbandonSpec) { a.Node = other.Node },
		"vcpus 2":           func(a *AbandonSpec) { a.VCPUs = 2 },
		"memory 512":        func(a *AbandonSpec) { a.MemoryMiB = 512 },
		"disk 3072":         func(a *AbandonSpec) { a.MachineDiskMiB = 3072 },
		"checkpoint W5":     func(a *AbandonSpec) { a.Checkpoint = other.Checkpoint },
		"suspend W5":        func(a *AbandonSpec) { a.SuspendOp = other.SuspendOp },
		"checkpoint MiB W5": func(a *AbandonSpec) { a.CheckpointMiB = other.CheckpointMiB },
		"owner W5":          func(a *AbandonSpec) { a.Owner = other.Owner },
		"resume op":         func(a *AbandonSpec) { a.ResumeOp = a.SuspendOp },
		"retirement":        func(a *AbandonSpec) { a.Retirement = other.Retirement },
		"manifest":          func(a *AbandonSpec) { a.ManifestSHA256 = other.ManifestSHA256 },
		"policy":            func(a *AbandonSpec) { a.Policies = other.Policies },
		"delivery":          func(a *AbandonSpec) { a.Delivery = other.Delivery },
		"dead node":         func(a *AbandonSpec) { a.DeadNode = other.DeadNode },
		"kind retryable":    func(a *AbandonSpec) { a.Kind = AbandonRetryable },
		"name":              func(a *AbandonSpec) { a.Name = "w3pp-e5" },
		"quarantine":        func(a *AbandonSpec) { a.Quarantine = "abandoned-w3pp" },
		"counts W5":         func(a *AbandonSpec) { a.Transition = w5AbandonTransition },
		"owner records one": func(a *AbandonSpec) { a.OwnerRecords = a.OwnerRecords[:1] },
		"memory bytes":      func(a *AbandonSpec) { a.SnapshotMemoryBytes = 1 << 30 },
		"state bound":       func(a *AbandonSpec) { a.SnapshotStateMaxBytes = 128 << 20 },
		"artifact digest": func(a *AbandonSpec) {
			a.Artifacts["root.ext4"] = AbandonArtifact{Bytes: 2147483648, SHA256: other.Artifacts["root.ext4"].SHA256}
		},
		"command issued": func(a *AbandonSpec) {
			a.SuspendCommand = strings.Replace(a.SuspendCommand, "16:32:26.163986Z", "16:32:26.163987Z", 1)
		},
		"command generation": func(a *AbandonSpec) {
			a.SuspendCommand = strings.Replace(a.SuspendCommand, `"generation":1`, `"generation":2`, 1)
		},
		"command source key": func(a *AbandonSpec) {
			a.SuspendCommand = strings.Replace(a.SuspendCommand, `"guest_boot_id"`, `"guest_boot"`, 1)
		},
		"vmm pid":        func(a *AbandonSpec) { a.LiveVMM.PID = 5891 },
		"vmm start":      func(a *AbandonSpec) { a.LiveVMM.StartTicks = 1826519 },
		"vmm uid":        func(a *AbandonSpec) { a.LiveVMM.UID = 200001 },
		"vmm gid":        func(a *AbandonSpec) { a.LiveVMM.GID = 200001 },
		"vmm cgroup":     func(a *AbandonSpec) { a.LiveVMM.Cgroup = "/system.slice/agents-cloud-helper.service/persistent" },
		"vmm argv":       func(a *AbandonSpec) { a.LiveVMM.Cmdline = append(a.LiveVMM.Cmdline[:10:10], "/api.sock") },
		"vmm netns":      func(a *AbandonSpec) { a.LiveVMM.Netns = "ac-persistent-" + other.Owner },
		"vmm held claim": func(a *AbandonSpec) { a.LiveVMM.HeldClaim = other.Owner },
		"no vmm":         func(a *AbandonSpec) { a.LiveVMM = nil },
		"command checkpoint": func(a *AbandonSpec) {
			a.SuspendCommand = strings.Replace(a.SuspendCommand, `"checkpoint_id":"1189`, `"checkpoint_id":"2189`, 1)
		},
		"command memory": func(a *AbandonSpec) {
			a.SuspendCommand = strings.Replace(a.SuspendCommand, `"memory_mib":512`, `"memory_mib":1024`, 1)
		},
		"command receipt hash": func(a *AbandonSpec) {
			a.SuspendCommand = strings.Replace(a.SuspendCommand, `"suspend_command_sha256":""`, `"suspend_command_sha256":"x"`, 1)
		},
	} {
		a := w3ppAbandon
		a.OwnerRecords = append([]string(nil), w3ppAbandon.OwnerRecords...)
		a.Artifacts = map[string]AbandonArtifact{}
		for k, v := range w3ppAbandon.Artifacts {
			a.Artifacts[k] = v
		}
		l := *w3ppAbandon.LiveVMM
		l.Cmdline = append([]string(nil), w3ppAbandon.LiveVMM.Cmdline...)
		a.LiveVMM = &l
		mutate(&a)
		in := abandonInstallation(InstallM520261127, &a)
		if p := m5W3ppAbandonProblems(in, mc, w3pp); len(p) == 0 {
			t.Errorf("mutant %q passes the value binding", name)
		}
	}
}

// TestM5W3ppAbandonExpectedRows: the snapshot the shape binds, field by
// field (holds-g 16:41:25Z), and the r3 holds.
func TestM5W3ppAbandonExpectedRows(t *testing.T) {
	a := &w3ppAbandon
	want := AbandonCP{
		Machines:               []AbandonMachine{{ID: "18e165293dc108eebe67b43ae7f0e966", Desired: "suspended", Observed: "running", CurrentOp: "833f57058976630f998b5fa73aa01e71", Generation: 1, Node: "0eabb6edc0672556cb4795cbfb0a2277"}},
		MachineReservations:    []AbandonMachineHold{{Machine: "18e165293dc108eebe67b43ae7f0e966", VCPUs: 1, MemoryMiB: 1024, DiskMiB: 3584}},
		Checkpoints:            []AbandonCheckpoint{{ID: "1189de3d0c794ec624593da772dc2cd2", Machine: "18e165293dc108eebe67b43ae7f0e966", State: "suspending", Source: "833f57058976630f998b5fa73aa01e71", SuspendOp: "7faf37bd7b187cfb0e5e26c2032c681f"}},
		CheckpointReservations: []AbandonCheckpointHold{{Checkpoint: "1189de3d0c794ec624593da772dc2cd2", DiskMiB: 10944}},
		Attempts:               []AbandonAttempt{},
		Retirements:            []AbandonRetirement{},
		OpenRetirements:        []AbandonRetirement{},
		OpenDisposals:          []AbandonDisposal{},
		Policies:               []AbandonPolicy{},
		Preparations:           []AbandonPreparation{},
		TransitionAttempts:     []AbandonTransitionAttempt{},
	}
	if got := expectedAbandonCP(a); !reflect.DeepEqual(got, want) {
		t.Fatalf("expected rows %+v", got)
	}
	// An unknown kind still binds nothing a database can equal.
	u := *a
	u.Kind = "suspended"
	if reflect.DeepEqual(expectedAbandonCP(&u), want) {
		t.Fatal("an unknown kind binds the W3″ rows")
	}
	if !reflect.DeepEqual(abandonHolds(), map[string]int{"machine reservations": 1, "checkpoint reservations": 1, "open checkpoints": 1}) {
		t.Fatal("r3 holds")
	}
	useInstall(t, InstallM5W3ppAbandon)
	if err := abandonTransitionSettled(w3ppAbandonTransition); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []TransitionState{{Checkpoints: 1}, {Checkpoints: 1, CheckpointsNotRetired: 1, ResumeRetirementsOpen: 1}, {Checkpoints: 2, CheckpointsNotRetired: 2},
		{Checkpoints: 1, CheckpointsNotRetired: 1, TransitionAttemptsOpen: 1}, {Checkpoints: 1, CheckpointsNotRetired: 1, PreparationsUnexpired: 1}} {
		if abandonTransitionSettled(bad) == nil {
			t.Fatalf("counts %+v settle the W3″ shape", bad)
		}
	}
	if len(m5StageRoles()) != 0 || len(m5LabStages()) != 0 || m5HandoffRan() || nodeAgentExe() != helperAExe() || faultRecordPath(m5()) != "" {
		t.Fatal("the W3″ shape binds a stage, a handoff or a fault record")
	}
	if heldClaim() != "833f57058976630f998b5fa73aa01e71" || liveVMMForm() != a.LiveVMM {
		t.Fatal("the live VMM form is not selected")
	}
}

// TestM5W3ppSuspendIntentDecode: the intent rule accepts exactly the CP's
// command in any key order and spacing, and refuses every changed, missing or
// added value and trailing data.
func TestM5W3ppSuspendIntentDecode(t *testing.T) {
	want, err := exactJSON([]byte(w3ppSuspendCommand))
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err = json.Unmarshal([]byte(w3ppSuspendCommand), &generic); err != nil {
		t.Fatal(err)
	}
	reordered, _ := json.MarshalIndent(generic, "", "  ")
	same := func(b []byte) bool {
		got, err := exactJSON(b)
		return err == nil && reflect.DeepEqual(got, want)
	}
	if !same([]byte(w3ppSuspendCommand)) || !same(reordered) || !same([]byte(w3ppSuspendCommand+"\n")) {
		t.Fatal("the command itself does not match")
	}
	for name, b := range map[string]string{
		"trailing":    w3ppSuspendCommand + "{}",
		"two values":  w3ppSuspendCommand + " 1",
		"number form": strings.Replace(w3ppSuspendCommand, `"vcpus":1`, `"vcpus":1.0`, 1),
		"extra key":   strings.Replace(w3ppSuspendCommand, `{"checkpoint_id"`, `{"cold_origin":null,"checkpoint_id"`, 1),
		"missing key": strings.Replace(w3ppSuspendCommand, `"ifindex":2,`, ``, 1),
		"changed":     strings.Replace(w3ppSuspendCommand, `"slot":1`, `"slot":2`, 1),
		"empty":       "",
		"null":        "null",
	} {
		if same([]byte(b)) {
			t.Errorf("%s: accepted", name)
		}
	}
}
