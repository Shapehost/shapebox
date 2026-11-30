package m3teardown

import (
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The W5‴ abandon shape's values are bound to the M-D section of the runbook
// (its "What the abandon mode binds" table, copied from the W5‴ evidence
// m5-lab02-w5ppp-20261130: holds-i5stop, holds-close, runtime-i5stop,
// checkpoint-i5stop.json, chain/r1/files; and ownership-i2a), to the W5‴
// report (PR #869) and to the I.5 diagnosis (PR #870).

func mdSection(t *testing.T) (md, reports string) {
	t.Helper()
	b, err := os.ReadFile("../../docs/runbooks/m5-lab02-installed-transition.md")
	if err != nil {
		t.Fatal(err)
	}
	rb := string(b)
	start := strings.Index(rb, "### M-D: abandon teardown of the W5‴-stuck installation")
	end := strings.Index(rb, "### r4 and the lab filesystem")
	if start < 0 || end < start {
		t.Fatal("runbook has no M-D section before \"r4 and the lab filesystem\"")
	}
	for _, p := range []string{"../../docs/reports/m5-lab02-w5ppp-2026-11-30.md", "../../docs/reports/m5-w5ppp-i5-diagnosis-2026-11-30.md",
		"../../docs/reports/m5-lab02-w3ppp-2026-11-30.md", "../../docs/reports/m5-lab02-w4ppp-2026-11-30.md"} {
		r, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		reports += string(r)
	}
	return rb[start:end], reports
}

// m5W5pppAbandonProblems lists every value of the W5‴ abandon installation
// that the M-D table or the reports do not state exactly as bound, and every
// binding rule the shape breaks.
func m5W5pppAbandonProblems(in *Installation, md, reports string) []string {
	var out []string
	a, s := in.M5.Abandon, in.M5
	if a == nil || a.Launch == nil {
		return []string{"no abandon shape or no transition"}
	}
	l := a.Launch
	row := func(name, text, doc string) {
		if !strings.Contains(doc, text) {
			out = append(out, fmt.Sprintf("%s: no %q", name, text))
		}
	}
	short := func(h string) string {
		if len(h) < 8 {
			return "<short " + h + ">"
		}
		return h[:8] + "…"
	}
	if a.Name != "w5ppp-i5" || a.Kind != AbandonTransitioning || a.Quarantine != "abandoned-"+a.Name || !a.handoffRan() || !a.stagesRan() || a.LiveVMM != nil || a.Cold != nil || a.DeadNode != nil || a.Delivery == nil {
		out = append(out, fmt.Sprintf("name/kind/quarantine/forms %s %s %s", a.Name, a.Kind, a.Quarantine))
	}
	if a.Node != in.ReservedNodeID || in.Name != "m5-20261130" || in.BootID != "c1613882-bc6d-4db9-8b52-352ee9565fe3" {
		out = append(out, "the machine is not on the W2‴ installation's node and boot")
	}
	// The CP rows (holds-i5stop = holds-close).
	row("machine", fmt.Sprintf("| machine | `%s` desired `running`, observed `resuming`, generation %d, current op = the transition `%s`, node `%s` |", a.Machine, a.MachineGeneration, l.Op, a.Node), md)
	row("reservation", fmt.Sprintf("| machine reservation | %d vCPU, %d MiB, %d MiB disk, unreleased; nothing released", a.VCPUs, a.MemoryMiB, a.MachineDiskMiB), md)
	row("checkpoint", fmt.Sprintf("| checkpoint | `%s` `transitioning`, source = the owner `%s`, suspend `%s` with its receipt, resume op = the transition `%s`", a.Checkpoint, a.Owner, a.SuspendOp, short(l.Op)), md)
	row("checkpoint reservation", fmt.Sprintf("| checkpoint reservation | %s MiB, unreleased, no release receipt |", thousands(a.CheckpointMiB)), md)
	row("retired resume", fmt.Sprintf("| W3‴'s resume | `%s`, retired by `%s` (command `%s`) and disposed by `%s` (command `%s`, `checkpoint_initial`, %s MiB), one execution each |",
		a.ResumeOp, a.Retirement, a.RetirementCommandSHA, a.Disposal, a.DisposalCommandSHA, thousands(a.DisposalCopyMiB)), md)
	row("transition attempt", fmt.Sprintf("| transition | `%s` (transition id `%s`, resume attempt with a %s MiB copy hold), preparation `%s` (evidence `%s`, artifact policy `%s`, expired, accepted), policy `%s`; admitted, launch preparation issued and expired, one grant `%s` (expired), no result |",
		l.Op, l.TransitionID, thousands(l.CopyMiB), l.Preparation, l.PreparationEvidence, l.ArtifactPolicy, a.Policies[0].ID, l.Grant), md)
	row("holds", fmt.Sprintf("`OPEN-HOLDS` `1 %d %d 0 %d 1`", a.MachineDiskMiB, a.CheckpointMiB, l.CopyMiB), md)
	row("holds (diagnosis)", fmt.Sprintf("Holds `1 %d %d 0 %d 1`", a.MachineDiskMiB, a.CheckpointMiB, l.CopyMiB), reports)
	for _, v := range []string{a.Machine, a.Checkpoint, a.SuspendOp, a.ResumeOp, a.Retirement, a.Disposal, l.Op, l.TransitionID, l.Preparation, l.Grant[:8], a.Owner} {
		row("in a report", v[:8], reports)
	}
	for _, v := range []string{a.RetirementCommandSHA, a.DisposalCommandSHA, a.Policies[0].SHA256, l.PreparationEvidence, l.Grant, l.ManifestSHA256} {
		row("full value", v, md)
	}
	if p := a.Policies; len(p) != 1 || p[0].ID != "dede2aeaa6ab407ab39518e38b64d284" || p[0].Pool != "lab" || p[0].Source != s.HelperA || p[0].Target != s.HelperB ||
		p[0].NotBefore != "2026-11-30T17:17:13Z" || p[0].ExpiresAt != "2026-11-30T21:17:13Z" || !p[0].Expired || p[0].Revoked || p[0].Preparations != 1 {
		out = append(out, fmt.Sprintf("policy %+v", a.Policies))
	}
	row("policy", fmt.Sprintf("| transition policy | `%s` pool `lab`, `%s`, helpers A4 `%s` → B4 `%s`, %s–%s, unrevoked, expired, one preparation |",
		a.Policies[0].ID, a.Policies[0].SHA256, short(s.HelperA), short(s.HelperB), a.Policies[0].NotBefore, a.Policies[0].ExpiresAt), md)
	if a.Transition != w5pppAbandonTransition || s.Transition != w5pppAbandonTransition || w5pppAbandonTransition != (TransitionState{Checkpoints: 1, CheckpointsNotRetired: 1,
		ResumeAttempts: 2, ResumeRetirements: 1, ResumeDisposals: 1, TransitionAttempts: 1, TransitionAttemptsOpen: 1, Preparations: 1}) {
		out = append(out, fmt.Sprintf("transition %+v", a.Transition))
	}
	row("counts", "| transition counts | checkpoints 1 (1 not retired), resume attempts 2, retirements 1, disposals 1, transition attempts 1 (1 incomplete), preparations 1; no lifecycle, owner observation, unexpired grant or preparation, or cancellation (`w5pppAbandonTransition`) |", md)
	// The helper's records (runtime-i5stop, ownership-i2a).
	wantOwner := []string{"persistent-ownership/" + a.Owner + ".launched.json", "persistent-ownership/" + a.Owner + ".prepared.json", "persistent-ownership/" + l.Op + ".prepared.json"}
	if !reflect.DeepEqual(a.OwnerRecords, wantOwner) {
		out = append(out, fmt.Sprintf("owner records %v", a.OwnerRecords))
	}
	wantResume := []string{}
	for _, r := range []string{"checkpoint-resume-disposals/%s.json", "checkpoint-resume-retirements/%s.json", "persistent-checkpoints/%s.resume-disposed.json",
		"persistent-checkpoints/%s.resume-intent.json", "persistent-checkpoints/%s.resume-retired.json", "persistent-checkpoints/%s.resume-retirement-intent.json"} {
		wantResume = append(wantResume, fmt.Sprintf(r, a.ResumeOp))
	}
	if !reflect.DeepEqual(a.ResumeRecords, wantResume) {
		out = append(out, fmt.Sprintf("resume records %v", a.ResumeRecords))
	}
	row("prepared", fmt.Sprintf("`%s.prepared.json` (root 0600, %d B)", short(l.Op), l.PreparedBytes), md)
	row("route", fmt.Sprintf("`fleet/%s.json` (root 0600, %d B)", short(l.Op), l.RouteBytes), md)
	row("cgroup", fmt.Sprintf("| runtime cgroup | `%s`, inode %d, no process, no child, until 02; gone after |", l.RuntimeCgroup, l.RuntimeCgroupInode), md)
	row("cgroup (report)", fmt.Sprintf("inode %d", l.RuntimeCgroupInode), reports)
	if l.RuntimeCgroup != "/system.slice/agents-cloud-helper.service/persistent/"+l.Op || l.OwnershipRevision != 4 || l.ManifestSHA256 != a.ManifestSHA256 {
		out = append(out, "cgroup path, ownership revision or manifest")
	}
	row("manifest", fmt.Sprintf("| checkpoint store | manifest `%s`; ownership decoded: version 3, revision %d, phase `transition_claimed`, resume and transition `%s`, transition id `%s`, no later phase's field |", l.ManifestSHA256, l.OwnershipRevision, short(l.Op), short(l.TransitionID)), md)
	for name, art := range a.Artifacts {
		row("artifact "+name, fmt.Sprintf("`%s` %s B `%s`", name, thousands(art.Bytes), art.SHA256), md)
	}
	if len(a.Artifacts) != 3 {
		out = append(out, "artifacts")
	}
	// The handoff (W4‴ receipt backups) and the stages (W3‴).
	for dest, sha := range a.HandoffBackups {
		row("backup "+dest, sha, md)
		row("backup "+dest+" (report)", sha[:8], reports)
	}
	for _, v := range []string{s.HandoffStage, s.HandoffConfigSHA256, s.HandoffReceiptSHA256, s.TargetNodeUnitSHA256, s.TargetHelperUnitSHA256, s.TargetPreflightSHA256, s.DeliveryStage} {
		row("W3‴/W4‴ value", v, reports)
	}
	if s.FaultCheckpoint != a.Checkpoint || s.FaultOwner != a.Owner || len(s.Pending) != 0 || len(s.FaultSettled) != 0 {
		out = append(out, "fault record or pending")
	}
	// The drain exemptions and the quarantine.
	if want := []string{"fleet/" + a.Owner, "fleet/" + a.Owner + ".json", "fleet/" + a.ResumeOp + ".json", "fleet/" + l.Op + ".json"}; !reflect.DeepEqual(abandonSkip(a), want) {
		out = append(out, fmt.Sprintf("skip %v", abandonSkip(a)))
	}
	row("quarantine", "`abandoned-w5ppp-i5`", md)
	// The node's command receipt and the delivery stage, exactly.
	row("command receipt", fmt.Sprintf("| command receipt | the transition `%s`'s, assignment `%s`, command `%s` |", short(l.Op), l.Assignment, l.CommandSHA256), md)
	row("command (evidence)", l.CommandSHA256[:8], reports)
	if d := a.Delivery; d == nil || len(d.Runs) != 5 || len(d.Inputs) != 1 {
		out = append(out, "delivery stage")
	} else {
		for _, r := range d.Runs {
			row("delivery run "+r.Name, deliveryRunRow(r), md)
		}
		for n, sha := range d.Inputs {
			row("delivery input "+n, fmt.Sprintf("| delivery input `%s` | `%s` |", n, sha), md)
		}
	}
	return out
}

// deliveryRunRow is a run's row in the runbook M-D table.
func deliveryRunRow(r AbandonDeliveryRun) string {
	in := ""
	if r.Input != "" {
		in = fmt.Sprintf(", input `%s`", r.Input)
	}
	if r.Passed {
		return fmt.Sprintf("| delivery run `%s` | `%s`, CLI exit 0, receipt `%s`, config `%s`, node unit `%s`, output `%s` (%s B), error empty%s |",
			r.Name, r.Command, r.ReceiptSHA256, r.ConfigSHA256, r.NodeUnitSHA256, r.OutputSHA256, thousands(r.OutputBytes), in)
	}
	return fmt.Sprintf("| delivery run `%s` | `%s`, CLI exit 1, receipt `%s`, config `%s`, node unit `%s`, output empty, error `%s`%s |",
		r.Name, r.Command, r.ReceiptSHA256, r.ConfigSHA256, r.NodeUnitSHA256, r.ErrorSHA256, in)
}

func TestM5W5pppAbandonRecordedValues(t *testing.T) {
	md, reports := mdSection(t)
	if p := m5W5pppAbandonProblems(InstallM5W5pppAbandon, md, reports); len(p) != 0 {
		t.Fatalf("the W5‴ abandon installation differs from the M-D table or the reports:\n%s", strings.Join(p, "\n"))
	}
	if CurrentM5Abandon != InstallM5W5pppAbandon || InstallM5W5pppAbandon.M5.Abandon != &w5pppAbandon {
		t.Fatal("--abandon must bind the W5‴ shape of the W2‴ install")
	}
	// The records stay what M-A, M-B and M-C ran with.
	if InstallM5W5Abandon.M5.Abandon != &w5Abandon || InstallM5W3cAbandon.M5.Abandon != &w3cAbandon || InstallM5W3ppColdAbandon.M5.Abandon != &w3ppColdAbandon ||
		w5Abandon.Launch != nil || w3cAbandon.Launch != nil || w3ppAbandon.Launch != nil || w3ppColdAbandon.Launch != nil {
		t.Fatal("the M-A, M-B and M-C records changed")
	}
}

// TestM5W5pppAbandonRecordedValuesCatchMutations: changing any one bound
// value (a copy of the spec) is reported.
func TestM5W5pppAbandonRecordedValuesCatchMutations(t *testing.T) {
	md, reports := mdSection(t)
	type mut func(a *AbandonSpec, l *TransitionLaunchForm)
	flip := func(v string) string {
		if v == "" {
			return "x"
		}
		b := []byte(v)
		if b[len(b)-1] == '0' {
			b[len(b)-1] = '1'
		} else {
			b[len(b)-1] = '0'
		}
		return string(b)
	}
	muts := map[string]mut{
		"machine":         func(a *AbandonSpec, l *TransitionLaunchForm) { a.Machine = flip(a.Machine) },
		"generation":      func(a *AbandonSpec, l *TransitionLaunchForm) { a.MachineGeneration++ },
		"disk":            func(a *AbandonSpec, l *TransitionLaunchForm) { a.MachineDiskMiB++ },
		"checkpoint":      func(a *AbandonSpec, l *TransitionLaunchForm) { a.Checkpoint = flip(a.Checkpoint) },
		"suspend":         func(a *AbandonSpec, l *TransitionLaunchForm) { a.SuspendOp = flip(a.SuspendOp) },
		"checkpoint MiB":  func(a *AbandonSpec, l *TransitionLaunchForm) { a.CheckpointMiB++ },
		"resume":          func(a *AbandonSpec, l *TransitionLaunchForm) { a.ResumeOp = flip(a.ResumeOp) },
		"retirement":      func(a *AbandonSpec, l *TransitionLaunchForm) { a.Retirement = flip(a.Retirement) },
		"retirement sha":  func(a *AbandonSpec, l *TransitionLaunchForm) { a.RetirementCommandSHA = flip(a.RetirementCommandSHA) },
		"disposal":        func(a *AbandonSpec, l *TransitionLaunchForm) { a.Disposal = flip(a.Disposal) },
		"disposal sha":    func(a *AbandonSpec, l *TransitionLaunchForm) { a.DisposalCommandSHA = flip(a.DisposalCommandSHA) },
		"disposal MiB":    func(a *AbandonSpec, l *TransitionLaunchForm) { a.DisposalCopyMiB++ },
		"owner":           func(a *AbandonSpec, l *TransitionLaunchForm) { a.Owner = flip(a.Owner) },
		"manifest":        func(a *AbandonSpec, l *TransitionLaunchForm) { a.ManifestSHA256 = flip(a.ManifestSHA256) },
		"op":              func(a *AbandonSpec, l *TransitionLaunchForm) { l.Op = flip(l.Op) },
		"transition id":   func(a *AbandonSpec, l *TransitionLaunchForm) { l.TransitionID = flip(l.TransitionID) },
		"copy MiB":        func(a *AbandonSpec, l *TransitionLaunchForm) { l.CopyMiB++ },
		"preparation":     func(a *AbandonSpec, l *TransitionLaunchForm) { l.Preparation = flip(l.Preparation) },
		"evidence":        func(a *AbandonSpec, l *TransitionLaunchForm) { l.PreparationEvidence = flip(l.PreparationEvidence) },
		"artifact policy": func(a *AbandonSpec, l *TransitionLaunchForm) { l.ArtifactPolicy = flip(l.ArtifactPolicy) },
		"grant":           func(a *AbandonSpec, l *TransitionLaunchForm) { l.Grant = flip(l.Grant) },
		"revision":        func(a *AbandonSpec, l *TransitionLaunchForm) { l.OwnershipRevision++ },
		"prepared bytes":  func(a *AbandonSpec, l *TransitionLaunchForm) { l.PreparedBytes++ },
		"route bytes":     func(a *AbandonSpec, l *TransitionLaunchForm) { l.RouteBytes++ },
		"cgroup inode":    func(a *AbandonSpec, l *TransitionLaunchForm) { l.RuntimeCgroupInode++ },
		"cgroup path":     func(a *AbandonSpec, l *TransitionLaunchForm) { l.RuntimeCgroup += "x" },
		"policy":          func(a *AbandonSpec, l *TransitionLaunchForm) { a.Policies[0].SHA256 = flip(a.Policies[0].SHA256) },
		"policy expiry":   func(a *AbandonSpec, l *TransitionLaunchForm) { a.Policies[0].ExpiresAt = "2026-11-30T21:17:14Z" },
		"policy prepared": func(a *AbandonSpec, l *TransitionLaunchForm) { a.Policies[0].Preparations = 0 },
		"artifact": func(a *AbandonSpec, l *TransitionLaunchForm) {
			r := a.Artifacts["memory.bin"]
			r.SHA256 = flip(r.SHA256)
			a.Artifacts["memory.bin"] = r
		},
		"backup": func(a *AbandonSpec, l *TransitionLaunchForm) {
			a.HandoffBackups[ConfigRoot+"/preflight.json"] = flip(a.HandoffBackups[ConfigRoot+"/preflight.json"])
		},
		"owner record":    func(a *AbandonSpec, l *TransitionLaunchForm) { a.OwnerRecords = a.OwnerRecords[:2] },
		"resume record":   func(a *AbandonSpec, l *TransitionLaunchForm) { a.ResumeRecords = a.ResumeRecords[1:] },
		"quarantine":      func(a *AbandonSpec, l *TransitionLaunchForm) { a.Quarantine = "abandoned-w5ppp" },
		"counts":          func(a *AbandonSpec, l *TransitionLaunchForm) { a.Transition.Preparations = 2 },
		"receipt command": func(a *AbandonSpec, l *TransitionLaunchForm) { l.CommandSHA256 = flip(l.CommandSHA256) },
		"receipt assign":  func(a *AbandonSpec, l *TransitionLaunchForm) { l.Assignment = flip(l.Assignment) },
		"run receipt": func(a *AbandonSpec, l *TransitionLaunchForm) {
			a.Delivery.Runs[0].ReceiptSHA256 = flip(a.Delivery.Runs[0].ReceiptSHA256)
		},
		"run config": func(a *AbandonSpec, l *TransitionLaunchForm) {
			a.Delivery.Runs[2].ConfigSHA256 = flip(a.Delivery.Runs[2].ConfigSHA256)
		},
		"run unit": func(a *AbandonSpec, l *TransitionLaunchForm) {
			a.Delivery.Runs[1].NodeUnitSHA256 = a.Delivery.Runs[3].NodeUnitSHA256
		},
		"run output": func(a *AbandonSpec, l *TransitionLaunchForm) {
			a.Delivery.Runs[3].OutputSHA256 = flip(a.Delivery.Runs[3].OutputSHA256)
		},
		"run bytes": func(a *AbandonSpec, l *TransitionLaunchForm) { a.Delivery.Runs[2].OutputBytes++ },
		"run error": func(a *AbandonSpec, l *TransitionLaunchForm) {
			a.Delivery.Runs[4].ErrorSHA256 = flip(a.Delivery.Runs[4].ErrorSHA256)
		},
		"run passed":  func(a *AbandonSpec, l *TransitionLaunchForm) { a.Delivery.Runs[4].Passed = true },
		"run input":   func(a *AbandonSpec, l *TransitionLaunchForm) { a.Delivery.Runs[2].Input = "" },
		"run dropped": func(a *AbandonSpec, l *TransitionLaunchForm) { a.Delivery.Runs = a.Delivery.Runs[:4] },
		"input sha": func(a *AbandonSpec, l *TransitionLaunchForm) {
			a.Delivery.Inputs["selectors-r1.json"] = flip(a.Delivery.Inputs["selectors-r1.json"])
		},
	}
	names := make([]string, 0, len(muts))
	for n := range muts {
		names = append(names, n)
	}
	sort.Strings(names)
	killed := 0
	for _, n := range names {
		a := w5pppAbandon
		a.OwnerRecords = append([]string(nil), w5pppAbandon.OwnerRecords...)
		a.ResumeRecords = append([]string(nil), w5pppAbandon.ResumeRecords...)
		a.Policies = append([]AbandonPolicy(nil), w5pppAbandon.Policies...)
		a.Artifacts, a.HandoffBackups = map[string]AbandonArtifact{}, map[string]string{}
		for k, v := range w5pppAbandon.Artifacts {
			a.Artifacts[k] = v
		}
		for k, v := range w5pppAbandon.HandoffBackups {
			a.HandoffBackups[k] = v
		}
		l := *w5pppAbandon.Launch
		a.Launch = &l
		d := *w5pppAbandon.Delivery
		d.Inputs = map[string]string{}
		for k, v := range w5pppAbandon.Delivery.Inputs {
			d.Inputs[k] = v
		}
		d.Runs = append([]AbandonDeliveryRun(nil), w5pppAbandon.Delivery.Runs...)
		a.Delivery = &d
		muts[n](&a, &l)
		in := abandonInstallation(InstallM520261130, &a)
		if len(m5W5pppAbandonProblems(in, md, reports)) == 0 {
			t.Errorf("mutation %q is not caught", n)
			continue
		}
		killed++
	}
	t.Logf("value mutants killed %d/%d", killed, len(names))
}

// TestM5W5pppAbandonExpectedRows: the open rows the shape binds, written out.
func TestM5W5pppAbandonExpectedRows(t *testing.T) {
	a := &w5pppAbandon
	m, c, op := "32e8d6cd553ac6d373f776401257c321", "85953374cbc838f3298516bfaba61ff1", "8f6031a36244d5309715b25455eb6fdf"
	node, owner, resume := "e316599210fc843bb25cb386148ce1d0", "4e17ad4dd623897b8245f42335ccc7c9", "620316c82f3392c70a8b6dadf280feee"
	want := AbandonCP{
		Machines:               []AbandonMachine{{ID: m, Desired: "running", Observed: "resuming", CurrentOp: op, Generation: 3, Node: node}},
		MachineReservations:    []AbandonMachineHold{{Machine: m, VCPUs: 1, MemoryMiB: 1024, DiskMiB: 3584}},
		Checkpoints:            []AbandonCheckpoint{{ID: c, Machine: m, State: "transitioning", Source: owner, SuspendOp: "b263bfd883c46d8509cfbda7e7d1edf3", Suspended: true, ResumeOp: op}},
		CheckpointReservations: []AbandonCheckpointHold{{Checkpoint: c, DiskMiB: 7296}},
		Attempts: []AbandonAttempt{{Op: resume, Checkpoint: c, Machine: m, Node: node, Disposals: 1},
			{Op: op, Checkpoint: c, Machine: m, Node: node, AdditionalMiB: 3648}},
		Retirements:     []AbandonRetirement{},
		OpenRetirements: []AbandonRetirement{{Op: "ec1e0391882a227da43b5b37fa615bfa", ResumeOp: resume, Checkpoint: c, Result: true, Retry: true, Executions: 1}},
		OpenDisposals: []AbandonDisposal{{Op: "e0dc89b1c16050def38f876e5f88efb7", Retirement: "ec1e0391882a227da43b5b37fa615bfa", ResumeOp: resume, Checkpoint: c,
			Kind: "checkpoint_initial", CopyMiB: 3648, Result: true, Executions: 1}},
		Policies: []AbandonPolicy{{ID: "dede2aeaa6ab407ab39518e38b64d284", Pool: "lab", SHA256: "8de12d2245519c2d3f60b5762ed77164c708f3c603c96809e3f607752cc51dc7",
			Source: "e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11", Target: "189d711039c541ff638be63161423bca9db87fbfbd2a5a637a9762842b49058f",
			NotBefore: "2026-11-30T17:17:13Z", ExpiresAt: "2026-11-30T21:17:13Z", Expired: true, Preparations: 1}},
		Preparations: []AbandonPreparation{{ID: "5bd009e80a39410af73e9e83e9a009b1", Checkpoint: c, Machine: m, Node: node, Policy: "dede2aeaa6ab407ab39518e38b64d284",
			ArtifactPolicy: "2ab8c744de7ffbf3d7269a8d7f7cd9b2", EvidenceSHA256: "32d199d8a25a5438af94f338f8c44246a90a6b0f7561d5f348e1d5bf0fac755c", Expired: true, Accepted: true}},
		TransitionAttempts: []AbandonTransitionAttempt{{Op: op, Preparation: "5bd009e80a39410af73e9e83e9a009b1", Policy: "dede2aeaa6ab407ab39518e38b64d284", TransitionID: "4644adcbc930e860dc6cc5cacd5801e7",
			LaunchPreparationIssued: true, LaunchPreparationExpired: true, Admitted: true, Grants: []string{"d9388bde974c059e78b6cc898eb0d52561a17e4a6c8916919d29dfe7c9528644"},
			ReceiptAssignment: "fdb0cbae6ab1f2d6dbc02327f990ef2e", ReceiptCommandSHA256: "e776c0d94a797674959c3d9df94d0d4d6e808c9255a32ab5d2959dba2763823a"}},
	}
	if got := expectedAbandonCP(a); !reflect.DeepEqual(got, want) {
		t.Fatalf("expected rows\n got %+v\nwant %+v", got, want)
	}
	// Without its transition the kind binds nothing a database can equal.
	u := *a
	u.Launch = nil
	if reflect.DeepEqual(expectedAbandonCP(&u), want) || len(expectedAbandonCP(&u).Machines) != 1 || !strings.HasPrefix(expectedAbandonCP(&u).Machines[0].ID, "unknown abandon kind") {
		t.Fatal("a transitioning shape without its transition binds rows")
	}
	if transitioningShape(Inventory{}, "x", &u) == nil {
		t.Fatal("a transitioning shape without its transition passes the shape")
	}
}

// TestM5W5pppQuarantineAllowlist: the allowlist is exactly the records and
// work tree the I.5 launch prepared, relative to either fleet.
func TestM5W5pppQuarantineAllowlist(t *testing.T) {
	a := &w5pppAbandon
	op := a.Launch.Op
	got := QuarantineAllowlist("F", a)
	w := "F/" + a.Owner
	j := w + "/persistent-disks/" + op + "/jails/firecracker/" + op + "/root"
	want := map[string]string{
		"F/" + op + ".json": "file",
		w + "/checkpoint-network/" + op + ".request.json":                      "file",
		w + "/persistent-checkpoints/" + op + ".transition-execution.json":     "file",
		w + "/persistent-checkpoints/" + op + ".transition-resume-intent.json": "file",
		w + "/persistent-ownership/" + op + ".prepared.json":                   "file",
		w + "/persistent-disks/" + op:                                          "dir",
		w + "/persistent-disks/" + op + "/firecracker":                         "file",
		w + "/persistent-disks/" + op + "/jailer":                              "file",
		w + "/persistent-disks/" + op + "/jails":                               "dir",
		w + "/persistent-disks/" + op + "/jails/firecracker":                   "dir",
		w + "/persistent-disks/" + op + "/jails/firecracker/" + op:             "dir",
		j:                            "dir",
		j + "/root.ext4":             "file",
		j + "/data.ext4":             "file",
		j + "/checkpoint-memory.bin": "file",
		j + "/checkpoint-state.bin":  "file",
		j + "/vmlinux":               "file",
		j + "/initrd":                "file?",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("quarantine allowlist\n got %v\nwant %v", got, want)
	}
}
