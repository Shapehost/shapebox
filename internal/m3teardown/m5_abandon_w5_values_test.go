package m3teardown

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The W5 abandon shape's values are bound to the M-B section of the runbook
// (its "What the abandon mode binds" table, copied from the W3′, W4 and W5
// raw evidence) and, where the window reports state them, to the reports.

func mbSection(t *testing.T) (mb, w5, w3p, w4 string) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	rb := read("../../docs/runbooks/m5-lab02-installed-transition.md")
	start := strings.Index(rb, "### M-B. Abandon teardown of the W5-stuck")
	end := strings.Index(rb, "### M-C: abandon teardown of the W3″-stuck installation")
	if start < 0 || end < start {
		t.Fatal("runbook has no M-B section before M-C's")
	}
	return rb[start:end], read("../../docs/reports/m5-lab02-w5-2026-11-23.md"), read("../../docs/reports/m5-lab02-w3p-2026-11-22.md"), read("../../docs/reports/m5-lab02-w4-2026-11-22.md")
}

// m5W5AbandonProblems lists every value of the W5 abandon installation in
// that the M-B table or the reports do not state exactly as bound.
func m5W5AbandonProblems(in *Installation, mb, w5, w3p, w4 string) []string {
	var out []string
	a, s := in.M5.Abandon, in.M5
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
	if a == nil {
		return []string{"no abandon shape"}
	}
	if a.Name != "w5-i2" || a.Kind != AbandonRetryable || a.Quarantine != "abandoned-"+a.Name || !a.handoffRan() {
		out = append(out, fmt.Sprintf("name/kind/quarantine %s %s %s", a.Name, a.Kind, a.Quarantine))
	}
	// The machine, its reservation and node.
	row("machine", fmt.Sprintf("| machine | `%s` `suspended`/`suspended`, generation %d, current op = the retired resume `%s`, node `%s` |", a.Machine, a.MachineGeneration, a.ResumeOp, a.Node), mb)
	row("reservation", fmt.Sprintf("| machine reservation | %d vCPU, %d MiB, %d MiB disk, unreleased; **compute released**", a.VCPUs, a.MemoryMiB, a.MachineDiskMiB), mb)
	if a.Node != in.ReservedNodeID {
		out = append(out, "the machine is not on the installation's node")
	}
	row("checkpoint", fmt.Sprintf("| checkpoint | `%s` `resume_retryable`, source = the owner `%s`, suspend `%s` with its receipt, resume op `%s`", a.Checkpoint, a.Owner, a.SuspendOp, short(a.ResumeOp)), mb)
	row("checkpoint reservation", fmt.Sprintf("| checkpoint reservation | %s MiB, unreleased", thousands(a.CheckpointMiB)), mb)
	row("attempt", fmt.Sprintf("| resume attempt | `%s` on node `%s`: no receipt (never launched)", short(a.ResumeOp), short(a.Node)), mb)
	row("retirement", fmt.Sprintf("| retirement | `%s` (command `%s`): result and retry ownership recorded (completed), **one execution**", a.Retirement, a.RetirementCommandSHA), mb)
	row("disposal", fmt.Sprintf("| disposal | `%s` (command `%s`) of that retirement and resume, `checkpoint_initial`, %s MiB, completed, **one execution** |", a.Disposal, a.DisposalCommandSHA, thousands(a.DisposalCopyMiB)), mb)
	// The W3′ ids, as the W3′ report gives them.
	row("W3′ retirement", fmt.Sprintf("**RETIRE_OP `%s`**", a.Retirement), w3p)
	row("W3′ disposal", fmt.Sprintf("**DISPOSE_OP `%s`**", a.Disposal), w3p)
	row("W3′ checkpoint", fmt.Sprintf("checkpoint **`%s`**, suspend op", a.Checkpoint), w3p)
	row("W3′ owner", fmt.Sprintf("create/owner op **`%s`**", a.Owner), w3p)
	// The policy.
	if len(a.Policies) != 1 {
		out = append(out, fmt.Sprintf("policies %+v", a.Policies))
	} else {
		p := a.Policies[0]
		row("policy", fmt.Sprintf("| transition policy | `%s`, pool `%s`, `policy_sha256` `%s`, `%s` → `%s`, `not_before` `%s`, `expires_at` `%s`: not revoked, **expired at the read**", p.ID, p.Pool, p.SHA256, p.Source, p.Target, p.NotBefore, p.ExpiresAt), mb)
		row("W5 policy id", fmt.Sprintf("**`policy_id`** `%s`", p.ID), w5)
		row("W5 policy sha", fmt.Sprintf(`"policy_sha256":"%s"`, p.SHA256), w5)
		row("W5 policy window", fmt.Sprintf(`"expires_at": "%s", "not_before": "%s", "policy_id": "%s", "source_helper_sha256": "%s", "target_helper_sha256": "%s"`, p.ExpiresAt, p.NotBefore, p.ID, p.Source, p.Target), w5)
		if p.Source != s.HelperA || p.Target != s.HelperB || p.Revoked || !p.Expired || p.Preparations != 0 {
			out = append(out, fmt.Sprintf("policy %+v is not the expired, unprepared A2 -> B2 policy", p))
		}
	}
	// The counts.
	if a.Transition != w5AbandonTransition || s.Transition != w5AbandonTransition {
		out = append(out, fmt.Sprintf("transition %+v", a.Transition))
	}
	row("W5 counts", "checkpoints 1, resume attempts 1 (F.3), retirement 1, disposal 1, transition preparations 0, attempts 0, lifecycle 0, cancellations 0", w5)
	row("W5 holds", "`OPEN-HOLDS` `0 3584 7296 0 0 0`", w5)
	// The helper's records.
	row("ownership", fmt.Sprintf("`checkpoint-artifacts/%s.ownership.json` file sha `%s` (v2 rev 3 `resume_retryable`, one retired attempt), manifest `%s`", short(a.Checkpoint), a.OwnershipFileSHA256, a.ManifestSHA256), mb)
	wantRecords := []string{"checkpoint-resume-disposals/" + a.ResumeOp + ".json", "checkpoint-resume-retirements/" + a.ResumeOp + ".json"}
	for _, suf := range []string{".resume-disposed.json", ".resume-intent.json", ".resume-retired.json", ".resume-retirement-intent.json"} {
		wantRecords = append(wantRecords, "persistent-checkpoints/"+a.ResumeOp+suf)
	}
	if !reflect.DeepEqual(a.ResumeRecords, wantRecords) {
		out = append(out, fmt.Sprintf("resume records %v", a.ResumeRecords))
	}
	for _, art := range []struct{ name, label string }{{"root.ext4", "root.ext4"}, {"data.ext4", "data.ext4"}, {"memory.bin", "memory.bin"}} {
		v := a.Artifacts[art.name]
		row("artifact "+art.name, fmt.Sprintf("`%s` %s B `%s`", art.label, thousands(v.Bytes), v.SHA256), mb)
	}
	if len(a.Artifacts) != 3 {
		out = append(out, "artifacts are not the manifest's three images")
	}
	// The handoff, unchanged from InstallM520261122, and its backups.
	base := InstallM520261122.M5
	if s.HandoffStage != base.HandoffStage || s.HandoffReceiptSHA256 != base.HandoffReceiptSHA256 || s.TargetPreflightSHA256 != base.TargetPreflightSHA256 ||
		s.TargetNodeUnitSHA256 != base.TargetNodeUnitSHA256 || s.HelperA != base.HelperA || s.HelperB != base.HelperB || s.DeliveryStage != base.DeliveryStage {
		out = append(out, "the handoff or delivery binding differs from the W2′ installation's")
	}
	node, helper, pre := a.HandoffBackups[UnitDir+"/"+NodeUnit], a.HandoffBackups[UnitDir+"/"+HelperUnit], a.HandoffBackups[ConfigRoot+"/preflight.json"]
	if len(a.HandoffBackups) != 3 {
		out = append(out, "backups are not the three handoff destinations")
	}
	row("backups", fmt.Sprintf("| handoff backups | node unit `%s` (`NODE_UNIT_A2`), helper unit `%s`, `preflight.json` `%s` (A2's node-agent pin); the installed `preflight.json` must be the target `%s` |", node, helper, pre, s.TargetPreflightSHA256), mb)
	row("W4 backups", fmt.Sprintf("source-0` node unit `%s` (mode 0644), `source-1` helper unit `%s` (0644), `source-2` preflight `%s` (0600)", short(node), short(helper), short(pre)), w4)
	row("W4 preflight rewrite", fmt.Sprintf("`249d8f64…` → `%s`", short(s.TargetPreflightSHA256)), w5)
	// The delivery stage.
	d := a.Delivery
	if d == nil || len(d.Runs) != 4 || len(d.Inputs) != 2 {
		return append(out, "delivery binding is not the four runs and two inputs")
	}
	inputs := []string{}
	for _, n := range []string{"selectors-r1.json", "selectors-r2.json"} {
		inputs = append(inputs, fmt.Sprintf("`inputs/%s` `%s`", n, d.Inputs[n]))
		row("W5 input "+n, fmt.Sprintf("%s` `%s`", n, short(d.Inputs[n])), w5)
	}
	row("inputs", "| delivery inputs | "+strings.Join(inputs, ", ")+", nothing else |", mb)
	labels := map[string]string{"retire": "W3′ F.4, A2", "dispose": "W3′ F.5, A2", "evidence-r1": "W5 I.2, B2", "evidence-r2": "W5 I.2, B2"}
	for i, r := range d.Runs {
		name := []string{"retire", "dispose", "evidence-r1", "evidence-r2"}[i]
		if r.Name != name {
			out = append(out, fmt.Sprintf("run %d is %s, want %s", i, r.Name, name))
		}
		unit := w3pNodeUnitA2
		cmd, input := "checkpoint-recovery-deliver", ""
		if strings.HasPrefix(name, "evidence-") {
			unit, cmd, input = s.TargetNodeUnitSHA256, "checkpoint-transition-evidence", "selectors-"+strings.TrimPrefix(name, "evidence-")+".json"
		}
		if r.NodeUnitSHA256 != unit || r.Command != cmd || r.Input != input {
			out = append(out, fmt.Sprintf("run %s: unit %s command %s input %q", name, r.NodeUnitSHA256, r.Command, r.Input))
		}
		text := fmt.Sprintf("| delivery run `%s` (%s) | `%s`; receipt `%s`, config `%s`, node unit `", r.Name, labels[r.Name], r.Command, r.ReceiptSHA256, r.ConfigSHA256)
		if !strings.Contains(mb, text) {
			out = append(out, fmt.Sprintf("run %s: no %q", r.Name, text))
			continue
		}
		line := mb[strings.Index(mb, text):]
		line = line[:strings.Index(line, "\n")]
		if !strings.Contains(line, "`"+r.NodeUnitSHA256+"`") && !strings.Contains(line, "`"+short(r.NodeUnitSHA256)+"`") {
			out = append(out, "run "+r.Name+": node unit not in its row")
		}
		if !strings.Contains(line, "`"+r.ErrorSHA256+"`") && !strings.Contains(line, "`"+short(r.ErrorSHA256)+"`") {
			out = append(out, "run "+r.Name+": error hash not in its row")
		}
		if input != "" && !strings.Contains(line, "input `"+input+"`") {
			out = append(out, "run "+r.Name+": input not in its row")
		}
	}
	// The W5 runs' printed values the report also states.
	row("W5 error", fmt.Sprintf("`node agent failed: helper probe rejected`** (41 B, `%s`)", d.Runs[2].ErrorSHA256), w5)
	row("W5 r1 config", fmt.Sprintf("`delivery_config_sha256` `%s`", short(d.Runs[2].ConfigSHA256)), w5)
	row("W5 r2 config", fmt.Sprintf("(`%s`)", short(d.Runs[3].ConfigSHA256)), w5)
	// The dead node form (M-B attempt 3): the restart range the two M-B
	// windows observed, as the attempt-3 table states it.
	if f := a.DeadNode; f == nil {
		out = append(out, "no dead node form")
	} else {
		row("dead node restarts", fmt.Sprintf("`ExecMainStatus=1`, `NRestarts` %d..%d (attempt 1: %d, attempt 2: %d)", f.MinRestarts, f.MaxRestarts, f.MaxRestarts, f.MinRestarts), mb)
	}
	return out
}

// thousands formats n with comma separators (7296 -> "7,296").
func thousands(n int64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// TestM5W5AbandonInstallationValues: every W5 value as the M-B table and
// the reports state it; nothing pending, no stand-in; the W2′ installation
// itself unchanged by the derivation.
func TestM5W5AbandonInstallationValues(t *testing.T) {
	mb, w5, w3p, w4 := mbSection(t)
	in := InstallM5W5Abandon
	for _, p := range m5W5AbandonProblems(in, mb, w5, w3p, w4) {
		t.Error(p)
	}
	s := in.M5
	if len(s.Pending) != 0 || len(standInFields(in)) != 0 {
		t.Fatalf("pending %v stand-ins %v", s.Pending, standInFields(in))
	}
	if s.FaultCheckpoint != s.Abandon.Checkpoint || s.FaultOwner != s.Abandon.Owner || len(s.FaultSettled) != 0 {
		t.Fatal("the bound G4 record is not the W5 shape's checkpoint")
	}
	base := InstallM520261122
	if len(base.M5.Pending) != 1 || base.M5.Pending[0].Field != "M5.Transition" || base.M5.Abandon != nil || base.M5.Transition != m5RerunSuccessTransition {
		t.Fatal("the derivation changed the W2′ installation")
	}
	if in.Name != base.Name || in.Stage != base.Stage || in.DatabaseName != base.DatabaseName || in.ReservedNodeID != base.ReservedNodeID || !reflect.DeepEqual(in.Inputs, base.Inputs) {
		t.Fatal("the abandon installation is another installation")
	}
	useInstall(t, in)
	if err := m5Unpinned(); err != nil {
		t.Fatal(err)
	}
	if !m5HandoffRan() || !reflect.DeepEqual(m5StageRoles(), []int{0, 1, 2}) || nodeAgentExe() != helperBExe() || runningAgentSHA256() != s.HelperB {
		t.Fatal("the W5 shape does not bind the handoff")
	}
	useInstall(t, InstallM5W3cAbandon)
	if m5HandoffRan() || !reflect.DeepEqual(m5StageRoles(), []int{0, 2}) || nodeAgentExe() != helperAExe() {
		t.Fatal("the W3c shape binds a handoff")
	}
}

// TestM5W5AbandonTransitionDerived: the W5 counts are the success path's
// over this database less exactly the steps W5 never reached.
func TestM5W5AbandonTransitionDerived(t *testing.T) {
	want := m5RerunSuccessTransition
	want.Checkpoints--           // K.1's successor
	want.CheckpointsNotRetired++ // the source stays unretired
	want.ResumeAttempts -= 2     // I.4's transition resume, K.1's resume
	want.TransitionAttempts--    // I.4
	want.LifecycleCollection--   // K.2
	want.LifecycleCleanup--      // K.3
	want.Preparations--          // I.3 (I.2 refused at the helper)
	if want != w5AbandonTransition {
		t.Fatalf("derived %+v, bound %+v", want, w5AbandonTransition)
	}
	if err := func() error {
		useInstall(t, InstallM5W5Abandon)
		return abandonTransitionSettled(w5AbandonTransition)
	}(); err != nil {
		t.Fatal(err)
	}
	if abandonTransitionSettled(abandonTransition) == nil {
		t.Fatal("the W5 shape accepts W3c's incomplete retirement")
	}
	useInstall(t, InstallM5W3cAbandon)
	if abandonTransitionSettled(abandonTransition) != nil || abandonTransitionSettled(w5AbandonTransition) == nil {
		t.Fatal("the W3c shape's settled rule changed")
	}
}

// TestM5W5AbandonValuesCatchMutations: changing any one W5 value to a
// likely copy error is caught.
func TestM5W5AbandonValuesCatchMutations(t *testing.T) {
	mb, w5, w3p, w4 := mbSection(t)
	copySpec := func() *Installation {
		a := w5Abandon
		a.ResumeRecords = append([]string(nil), w5Abandon.ResumeRecords...)
		a.Policies = append([]AbandonPolicy(nil), w5Abandon.Policies...)
		a.Artifacts = map[string]AbandonArtifact{}
		for k, v := range w5Abandon.Artifacts {
			a.Artifacts[k] = v
		}
		a.HandoffBackups = map[string]string{}
		for k, v := range w5Abandon.HandoffBackups {
			a.HandoffBackups[k] = v
		}
		d := *w5Abandon.Delivery
		d.Inputs = map[string]string{}
		for k, v := range w5Abandon.Delivery.Inputs {
			d.Inputs[k] = v
		}
		d.Runs = append([]AbandonDeliveryRun(nil), w5Abandon.Delivery.Runs...)
		a.Delivery = &d
		dn := *w5Abandon.DeadNode
		a.DeadNode = &dn
		return abandonInstallation(InstallM520261122, &a)
	}
	w3c := w3cAbandon
	for name, mutate := range map[string]func(a *AbandonSpec){
		"machine W3c":          func(a *AbandonSpec) { a.Machine = w3c.Machine },
		"generation 1":         func(a *AbandonSpec) { a.MachineGeneration = 1 },
		"node W2":              func(a *AbandonSpec) { a.Node = w3c.Node },
		"checkpoint MiB W3c":   func(a *AbandonSpec) { a.CheckpointMiB = w3c.CheckpointMiB },
		"suspend op":           func(a *AbandonSpec) { a.SuspendOp = w3c.SuspendOp },
		"resume op":            func(a *AbandonSpec) { a.ResumeOp = a.Retirement },
		"retirement/disposal":  func(a *AbandonSpec) { a.Retirement, a.Disposal = a.Disposal, a.Retirement },
		"retirement command":   func(a *AbandonSpec) { a.RetirementCommandSHA = a.DisposalCommandSHA },
		"disposal MiB":         func(a *AbandonSpec) { a.DisposalCopyMiB = 3584 },
		"owner":                func(a *AbandonSpec) { a.Owner = a.Machine },
		"ownership sha W3c":    func(a *AbandonSpec) { a.OwnershipFileSHA256 = w3c.OwnershipFileSHA256 },
		"manifest sha W3c":     func(a *AbandonSpec) { a.ManifestSHA256 = w3c.ManifestSHA256 },
		"artifact W3c":         func(a *AbandonSpec) { a.Artifacts["root.ext4"] = w3c.Artifacts["root.ext4"] },
		"no quarantine record": func(a *AbandonSpec) { a.ResumeRecords = a.ResumeRecords[1:] },
		"W3c's records": func(a *AbandonSpec) {
			a.ResumeRecords = []string{"persistent-checkpoints/" + a.ResumeOp + ".resume-intent.json"}
		},
		"policy target A2":   func(a *AbandonSpec) { a.Policies[0].Target = a.Policies[0].Source },
		"policy expiry":      func(a *AbandonSpec) { a.Policies[0].ExpiresAt = "2026-11-23T10:56:04Z" },
		"policy not expired": func(a *AbandonSpec) { a.Policies[0].Expired = false },
		"no policy":          func(a *AbandonSpec) { a.Policies = nil },
		"counts W3c":         func(a *AbandonSpec) { a.Transition = abandonTransition },
		"backup preflight=target": func(a *AbandonSpec) {
			a.HandoffBackups[ConfigRoot+"/preflight.json"] = InstallM520261122.M5.TargetPreflightSHA256
		},
		"backup units swapped": func(a *AbandonSpec) {
			n, h := UnitDir+"/"+NodeUnit, UnitDir+"/"+HelperUnit
			a.HandoffBackups[n], a.HandoffBackups[h] = a.HandoffBackups[h], a.HandoffBackups[n]
		},
		"input swapped": func(a *AbandonSpec) {
			a.Delivery.Inputs["selectors-r1.json"], a.Delivery.Inputs["selectors-r2.json"] = a.Delivery.Inputs["selectors-r2.json"], a.Delivery.Inputs["selectors-r1.json"]
		},
		"receipt r1/r2 swapped": func(a *AbandonSpec) {
			r := a.Delivery.Runs
			r[2].ReceiptSHA256, r[3].ReceiptSHA256 = r[3].ReceiptSHA256, r[2].ReceiptSHA256
		},
		"config retire/dispose": func(a *AbandonSpec) {
			r := a.Delivery.Runs
			r[0].ConfigSHA256, r[1].ConfigSHA256 = r[1].ConfigSHA256, r[0].ConfigSHA256
		},
		"evidence on A2 unit": func(a *AbandonSpec) { a.Delivery.Runs[2].NodeUnitSHA256 = w3pNodeUnitA2 },
		"retire error":        func(a *AbandonSpec) { a.Delivery.Runs[0].ErrorSHA256 = a.Delivery.Runs[1].ErrorSHA256 },
		"evidence input":      func(a *AbandonSpec) { a.Delivery.Runs[3].Input = "selectors-r1.json" },
		"retire command":      func(a *AbandonSpec) { a.Delivery.Runs[0].Command = "checkpoint-transition-evidence" },
		"a run dropped":       func(a *AbandonSpec) { a.Delivery.Runs = a.Delivery.Runs[:3] },
		"runs reordered":      func(a *AbandonSpec) { r := a.Delivery.Runs; r[0], r[1] = r[1], r[0] },
		"kind retiring":       func(a *AbandonSpec) { a.Kind = AbandonRetiring },
		"name":                func(a *AbandonSpec) { a.Name = "w5" },
		"quarantine of M-A":   func(a *AbandonSpec) { a.Quarantine = w3c.Quarantine },
		"no dead node form":   func(a *AbandonSpec) { a.DeadNode = nil },
		"dead node from 0":    func(a *AbandonSpec) { a.DeadNode.MinRestarts = 0 },
		"dead node up to 7":   func(a *AbandonSpec) { a.DeadNode.MaxRestarts = 7 },
	} {
		t.Run(name, func(t *testing.T) {
			in := copySpec()
			mutate(in.M5.Abandon)
			in.M5.Transition = in.M5.Abandon.Transition
			if len(m5W5AbandonProblems(in, mb, w5, w3p, w4)) == 0 {
				t.Fatalf("mutant %s passed", name)
			}
		})
	}
	if p := m5W5AbandonProblems(InstallM5W5Abandon, mb, w5, w3p, w4); len(p) != 0 {
		t.Fatalf("a mutant changed the bound installation: %v", p)
	}
}
