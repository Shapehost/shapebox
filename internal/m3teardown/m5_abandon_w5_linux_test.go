//go:build linux

package m3teardown

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The W5 abandon shape (runbook M-B): the W2′ install after the W4 handoff
// A2 -> B2, W5 stopped at I.2. The fixture is the success path's M5 fixture
// (handoff, release B, units and preflight at the target bytes) over the
// abandon installation, plus the W5 open rows, the owner's resume_retryable
// records with the retired and disposed resume, the stopped jail, and the
// delivery stage with exactly W3′'s and W5's four restored runs.

// useM5W5Abandon selects a deep copy of InstallM5W5Abandon: the fixture
// rewrites the hashes it binds (ownership, manifest, artifacts, backups,
// delivery files) to its own bytes, never the package's values.
func useM5W5Abandon(t *testing.T) *M5Spec {
	t.Helper()
	a := w5Abandon
	a.ResumeRecords = append([]string(nil), w5Abandon.ResumeRecords...)
	a.Policies = append([]AbandonPolicy(nil), w5Abandon.Policies...)
	a.Artifacts, a.HandoffBackups = map[string]AbandonArtifact{}, map[string]string{}
	d := *w5Abandon.Delivery
	d.Inputs = map[string]string{}
	for k, v := range w5Abandon.Delivery.Inputs {
		d.Inputs[k] = v
	}
	d.Runs = append([]AbandonDeliveryRun(nil), w5Abandon.Delivery.Runs...)
	a.Delivery = &d
	if w5Abandon.DeadNode != nil {
		dn := *w5Abandon.DeadNode
		a.DeadNode = &dn
	}
	in := abandonInstallation(InstallM520261122, &a)
	useInstall(t, in)
	return in.M5
}

func newM5W5AbandonFixture(t *testing.T) *m5AbandonFixture {
	t.Helper()
	mf := newM5FixtureWith(t, useM5W5Abandon)
	f, s := mf.fixture, mf.spec
	a := s.Abandon
	oldMisc := procMisc
	procMisc = filepath.Join(t.TempDir(), "misc")
	t.Cleanup(func() { procMisc = oldMisc })
	af := &m5AbandonFixture{m5Fixture: mf, a: a, ws: labMount() + "/" + workspaceRel}
	af.misc(" 57 memory_bandwidth\n124 userfaultfd\n183 hw_random\n236 device-mapper\n")
	af.owner = af.ws + "/fleet/" + a.Owner
	// The receipt's backups are the installer's bytes of the three files.
	for dest, sha := range mf.installed {
		a.HandoffBackups[dest] = sha
	}
	f.host.lab.abandon = expectedAbandonCP(a)
	f.host.cp.MachinesNotDeleted, f.host.cp.MachineHolds, f.host.cp.CheckpointHolds, f.host.cp.CheckpointsOpen = 1, 1, 1, 1
	f.host.lab.runtimeDrained = func() error {
		if ok, _ := exists(f.env.path(af.owner)); ok {
			return errors.New("checkpoint history unresolved")
		}
		return nil
	}
	af.writeOwner()
	return af
}

// writeAbandonDelivery writes the delivery stage's inputs and runs exactly
// as the shape binds them, and binds the shape's hashes to the fixture bytes
// (receipts in the wrapper's own form: version 1, stage restored, the CLI's
// exit 1, the output record of the files beside it).
func (mf *m5Fixture) writeAbandonDelivery() {
	f, s := mf.fixture, mf.spec
	d := s.Abandon.Delivery
	st := s.DeliveryStage
	f.dir(st+"/runs", 0o700)
	bodies := map[string]string{}
	for name := range d.Inputs {
		bodies[name] = `{"selectors":"` + name + `"}`
		d.Inputs[name] = f.file(st+"/inputs/"+name, bodies[name], 0o600)
	}
	for i := range d.Runs {
		r := &d.Runs[i]
		w := st + "/runs/" + r.Name
		f.dir(w, 0o700)
		r.NodeUnitSHA256 = f.file(w+"/original-unit", "[Unit]\nnode unit of "+r.Name+"\n", 0o600)
		if r.Passed {
			// A run whose CLI exited 0 with its typed output (M-D's W3‴/W5‴ runs).
			out := `{"run":"` + r.Name + `"}`
			r.OutputSHA256, r.OutputBytes = f.file(w+"/output.json", out, 0o600), int64(len(out))
			r.ErrorSHA256 = f.file(w+"/error.txt", "", 0o600)
			if r.Input != "" {
				f.file(w+"/input.json", bodies[r.Input], 0o600)
			}
			rc := deliveryReceipt(r.Command, r.NodeUnitSHA256, "restored", "0", r.ErrorSHA256, 0)
			rc["cli_exit"].(map[string]string)["Result"] = "success"
			rc["output"].(map[string]any)["output.json"] = map[string]any{"bytes": r.OutputBytes, "sha256": r.OutputSHA256}
			r.ReceiptSHA256 = f.writeJSON(w+"/receipt.json", rc, 0o600)
			r.ConfigSHA256 = f.file(st+"/runs/"+r.Name+".delivery.json", `{"command":"`+r.Command+`"}`, 0o600)
			f.file(st+"/runs/"+r.Name+".deliver.stdout", "", 0o600)
			f.file(st+"/runs/"+r.Name+".deliver.stderr", "", 0o600)
			continue
		}
		f.file(w+"/output.json", "", 0o600)
		errBody := "node agent failed: " + r.Name + "\n"
		r.ErrorSHA256 = f.file(w+"/error.txt", errBody, 0o600)
		if r.Input != "" {
			f.file(w+"/input.json", bodies[r.Input], 0o600)
		}
		r.ReceiptSHA256 = f.writeJSON(w+"/receipt.json", deliveryReceipt(r.Command, r.NodeUnitSHA256, "restored", "1", r.ErrorSHA256, int64(len(errBody))), 0o600)
		r.ConfigSHA256 = f.file(st+"/runs/"+r.Name+".delivery.json", `{"command":"`+r.Command+`"}`, 0o600)
		f.file(st+"/runs/"+r.Name+".deliver.stdout", "", 0o600)
		f.file(st+"/runs/"+r.Name+".deliver.stderr", "RuntimeError: CLI failed\n", 0o600)
	}
}

func deliveryReceipt(command, unit, stage, status, errSHA string, errBytes int64) map[string]any {
	return map[string]any{"version": 1, "command": command, "arguments": map[string]any{}, "node_unit_sha256": unit, "stage": stage, "daemon_restored": stage == "restored",
		"cli_exit": map[string]string{"ExecMainCode": "1", "ExecMainStatus": status, "Result": "exit-code", "InvocationID": "x", "ExecMainStartTimestampMonotonic": "1"},
		"output":   map[string]any{"output.json": map[string]any{"bytes": 0, "sha256": emptySHA256}, "error.txt": map[string]any{"bytes": errBytes, "sha256": errSHA}}}
}

// TestM5W5AbandonEndToEnd: the W5 shape plans with the handoff bound as on
// the success path, its open rows and the exact delivery stage; apply moves
// the three abandoned entries before 03, archives everything (the handoff
// and delivery stages, the quarantined owner) before the database drop, and
// removes the lab filesystem.
func TestM5W5AbandonEndToEnd(t *testing.T) {
	af := newM5W5AbandonFixture(t)
	a := af.a
	sha, m, err := af.planM5()
	if err != nil {
		t.Fatal(err)
	}
	if m.M5.Abandon == nil || m.M5.Abandon.Name != "w5-i2" || len(m.M5.Handoff) != 3 || !reflect.DeepEqual(m.M5.Abandon.CP, expectedAbandonCP(a)) {
		t.Fatalf("manifest abandon binding %+v handoff %v", m.M5.Abandon, m.M5.Handoff)
	}
	if m.M5.Transition != w5AbandonTransition {
		t.Fatalf("transition %+v", m.M5.Transition)
	}
	if want := [][]string{abandonSkip(a)}; !reflect.DeepEqual(af.host.lab.exceptSkips, want) {
		t.Fatalf("plan's drain exemptions %v, want %v", af.host.lab.exceptSkips, want)
	}
	for _, c := range m.M5.Handoff {
		if c.Installed != a.HandoffBackups[c.Path] || c.Target != af.target[c.Path] {
			t.Fatalf("handoff change %+v", c)
		}
	}
	r, err := af.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if r.M5 == nil || r.M5.Abandon == nil || r.M5.HelperClose != "clean" || !r.M5.Unmounted || !r.M5.ImageRemoved || len(r.M5.Abandon.Moved) != 3 || len(r.M5.Abandon.Added) != 0 || len(r.M5.Handoff) != 3 {
		t.Fatalf("receipt %+v / %+v", r.M5, r.M5.Abandon)
	}
	if r.Database != DatabaseDrop || r.DatabasePresent {
		t.Fatalf("database %s present %v", r.Database, r.DatabasePresent)
	}
	q := labArchiveTarget() + "/" + a.Quarantine + "/fleet"
	for _, rel := range append([]string{a.Owner + ".json", a.ResumeOp + ".json", a.Owner + "/checkpoint-artifacts/" + a.Checkpoint + ".ownership.json"}, prefixed(a.Owner+"/", a.ResumeRecords)...) {
		if ok, _ := exists(af.env.path(q + "/" + rel)); !ok {
			t.Fatalf("archive lacks quarantined %s", rel)
		}
	}
	checkAbandonArchive(t, af, m, r)
	// The handoff stage and the delivery stage with its four runs are
	// archived (renamed into the opt anchor), the G4 record too.
	for _, p := range []string{"/handoff-stage/runs/" + af.spec.HandoffWork + "/handoff.json", "/delivery-stage/runs/evidence-r1/receipt.json", "/delivery-stage/runs/retire.delivery.json",
		"/delivery-stage/inputs/selectors-r2.json", "/g4-fault/" + a.Checkpoint + "/cleared"} {
		if ok, _ := exists(af.env.path(Anchors[1] + p)); !ok {
			t.Fatalf("archive lacks %s", p)
		}
	}
	again, err := af.apply(sha)
	if err != nil || !bytes.Equal(canonical(again.M5), canonical(r.M5)) {
		t.Fatal("re-run of a completed apply differs", err)
	}
}

func prefixed(p string, in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, p+s)
	}
	return out
}

// TestM5W5AbandonPlanRefusesMutations: every change of the W5 shape refuses
// at plan, before anything changes.
func TestM5W5AbandonPlanRefusesMutations(t *testing.T) {
	type edit func(af *m5AbandonFixture)
	cp := func(f func(c *AbandonCP)) edit { return func(af *m5AbandonFixture) { f(&af.host.lab.abandon) } }
	tr := func(f func(t *TransitionState)) edit {
		return func(af *m5AbandonFixture) { f(&af.host.lab.transition) }
	}
	owner := func(rel, body string) edit {
		return func(af *m5AbandonFixture) { af.file(af.owner+"/"+rel, body, 0o600) }
	}
	stage := func(f func(af *m5AbandonFixture, st string)) edit {
		return func(af *m5AbandonFixture) { f(af, af.spec.DeliveryStage) }
	}
	// receipt rewrites run r's receipt and re-pins its hash, so only the
	// decoded check can refuse it.
	receipt := func(i int, mutate func(v map[string]any)) edit {
		return func(af *m5AbandonFixture) {
			r := &af.a.Delivery.Runs[i]
			p := af.spec.DeliveryStage + "/runs/" + r.Name + "/receipt.json"
			raw, _ := os.ReadFile(af.env.path(p))
			v := map[string]any{}
			json.Unmarshal(raw, &v)
			mutate(v)
			os.Remove(af.env.path(p))
			r.ReceiptSHA256 = af.writeJSON(p, v, 0o600)
		}
	}
	cases := []struct {
		name string
		edit edit
		want string
	}{
		// The open rows.
		{"machine observed running", cp(func(c *AbandonCP) { c.Machines[0].Observed = "running" }), "open control-plane rows"},
		{"machine desired running", cp(func(c *AbandonCP) { c.Machines[0].Desired = "running" }), "open control-plane rows"},
		{"machine on the source operation", cp(func(c *AbandonCP) { c.Machines[0].CurrentOp = "ccd2c3b795065d4e6451f4b39a2eea8e" }), "open control-plane rows"},
		{"machine generation 3", cp(func(c *AbandonCP) { c.Machines[0].Generation = 3 }), "open control-plane rows"},
		{"compute held again", cp(func(c *AbandonCP) { c.MachineReservations[0].ComputeReleased = false }), "open control-plane rows"},
		{"machine disk released", cp(func(c *AbandonCP) { c.MachineReservations[0].DiskReleased = true }), "open control-plane rows"},
		{"checkpoint resume_retiring", cp(func(c *AbandonCP) { c.Checkpoints[0].State = "resume_retiring" }), "open control-plane rows"},
		{"checkpoint resume cleared", cp(func(c *AbandonCP) { c.Checkpoints[0].ResumeOp = "" }), "open control-plane rows"},
		{"checkpoint cleanup issued", cp(func(c *AbandonCP) { c.Checkpoints[0].Cleanup = true }), "open control-plane rows"},
		{"checkpoint reservation 10944 MiB", cp(func(c *AbandonCP) { c.CheckpointReservations[0].DiskMiB = 10944 }), "open control-plane rows"},
		{"attempt not disposed", cp(func(c *AbandonCP) { c.Attempts[0].Disposals = 0 }), "open control-plane rows"},
		{"attempt launched", cp(func(c *AbandonCP) { c.Attempts[0].ResumeRecorded = true }), "open control-plane rows"},
		{"a second attempt (I.4)", cp(func(c *AbandonCP) { c.Attempts = append(c.Attempts, AbandonAttempt{Op: strings.Repeat("3", 32)}) }), "open control-plane rows"},
		{"an incomplete retirement", cp(func(c *AbandonCP) {
			c.Retirements = append(c.Retirements, AbandonRetirement{Op: strings.Repeat("4", 32)})
		}), "open control-plane rows"},
		{"retirement without result", cp(func(c *AbandonCP) { c.OpenRetirements[0].Result = false }), "open control-plane rows"},
		{"retirement executed twice", cp(func(c *AbandonCP) { c.OpenRetirements[0].Executions = 2 }), "open control-plane rows"},
		{"no retirement", cp(func(c *AbandonCP) { c.OpenRetirements = []AbandonRetirement{} }), "open control-plane rows"},
		{"disposal incomplete", cp(func(c *AbandonCP) { c.OpenDisposals[0].Result = false }), "open control-plane rows"},
		{"disposal of the attempt's copy", cp(func(c *AbandonCP) { c.OpenDisposals[0].Kind = "attempt_additional" }), "open control-plane rows"},
		{"disposal of another size", cp(func(c *AbandonCP) { c.OpenDisposals[0].CopyMiB = 3584 }), "open control-plane rows"},
		{"disposal of another retirement", cp(func(c *AbandonCP) { c.OpenDisposals[0].Retirement = strings.Repeat("5", 32) }), "open control-plane rows"},
		{"no disposal", cp(func(c *AbandonCP) { c.OpenDisposals = []AbandonDisposal{} }), "open control-plane rows"},
		{"policy not expired", cp(func(c *AbandonCP) { c.Policies[0].Expired = false }), "open control-plane rows"},
		{"policy revoked", cp(func(c *AbandonCP) { c.Policies[0].Revoked = true }), "open control-plane rows"},
		{"policy prepared", cp(func(c *AbandonCP) { c.Policies[0].Preparations = 1 }), "open control-plane rows"},
		{"policy for another target", cp(func(c *AbandonCP) { c.Policies[0].Target = strings.Repeat("6", 64) }), "open control-plane rows"},
		{"policy extended", cp(func(c *AbandonCP) { c.Policies[0].ExpiresAt = "2026-11-24T12:56:04Z" }), "open control-plane rows"},
		{"a second policy", cp(func(c *AbandonCP) {
			c.Policies = append(c.Policies, AbandonPolicy{ID: strings.Repeat("7", 32), Expired: true})
		}), "open control-plane rows"},
		{"no policy", cp(func(c *AbandonCP) { c.Policies = []AbandonPolicy{} }), "open control-plane rows"},
		// r3's counts.
		{"machine deleted", func(af *m5AbandonFixture) { af.host.cp.MachinesNotDeleted = 0 }, "not deleted"},
		{"checkpoint hold released", func(af *m5AbandonFixture) { af.host.cp.CheckpointHolds = 0 }, "holds are not zero"},
		// The lifecycle counts.
		{"a preparation (I.3)", tr(func(t *TransitionState) { t.Preparations = 1 }), "differs from the installation's recorded run"},
		{"an unexpired preparation", tr(func(t *TransitionState) { t.Preparations, t.PreparationsUnexpired = 1, 1 }), "not settled"},
		{"a transition attempt (I.4)", tr(func(t *TransitionState) { t.TransitionAttempts = 1 }), "differs from the installation's recorded run"},
		{"the successor checkpoint (K.1)", tr(func(t *TransitionState) { t.Checkpoints = 2 }), "differs from the installation's recorded run"},
		{"no disposal row", tr(func(t *TransitionState) { t.ResumeDisposals = 0 }), "differs from the installation's recorded run"},
		{"retirement open", tr(func(t *TransitionState) { t.ResumeRetirementsOpen = 1 }), "with 0 incomplete retirement"},
		{"checkpoint retired", tr(func(t *TransitionState) { t.CheckpointsNotRetired = 0 }), "exactly one unretired checkpoint"},
		{"a cancellation", tr(func(t *TransitionState) { t.TransitionCancellations = 1 }), "G18"},
		// The helper's records.
		{"ownership changed", owner("checkpoint-artifacts/c7fdb7962ba19753bab256c40b70fb46.ownership.json", `{"version":2,"revision":4}`), "abandoned shape differs"},
		{"manifest changed", owner("checkpoint-artifacts/c7fdb7962ba19753bab256c40b70fb46/manifest.json", `{}`), "abandoned shape differs"},
		{"retirement quarantine left", func(af *m5AbandonFixture) {
			af.dir(af.owner+"/checkpoint-resume-quarantine/"+af.a.ResumeOp, 0o700)
		}, "beyond the bound shape"},
		{"resume receipt", owner("persistent-checkpoints/cc7e8370a61df573b77ad7d69c41e599.resumed.json", "{}"), "beyond the bound shape"},
		{"resume launched", owner("persistent/cc7e8370a61df573b77ad7d69c41e599.intent.json", "{}"), "beyond the bound shape"},
		{"resume disk copy", func(af *m5AbandonFixture) { af.dir(af.owner+"/persistent-disks/"+af.a.ResumeOp, 0o700) }, "beyond the bound shape"},
		{"retirement-named record", owner("checkpoint-resume-retirements/e1f688a6753f362cdbbea4cdb91ba3bb.json", "{}"), "beyond the bound shape"},
		{"disposal-named record", owner("checkpoint-resume-disposals/d659864bd577f6b43907a0ec8b20d182.json", "{}"), "beyond the bound shape"},
		{"resume route missing", func(af *m5AbandonFixture) { os.Remove(af.env.path(af.ws + "/fleet/" + af.a.ResumeOp + ".json")) }, "abandoned shape differs"},
		{"quarantine exists", func(af *m5AbandonFixture) { af.dir(labMount()+"/"+af.a.Quarantine, 0o700) }, "quarantine"},
		{"rest of the workspace not drained", func(af *m5AbandonFixture) { af.host.lab.exceptErr = errors.New("another owner") }, "without the abandoned"},
		// The delivery stage, exactly.
		{"a third evidence run", stage(func(af *m5AbandonFixture, st string) { af.dir(st+"/runs/evidence-r3", 0o700) }), "unexpected delivery stage path"},
		{"a recovery was sent", stage(func(af *m5AbandonFixture, st string) { af.file(st+"/runs/evidence-r1.recover", "", 0o600) }), "unexpected delivery stage path"},
		{"an extra input", stage(func(af *m5AbandonFixture, st string) { af.file(st+"/inputs/selectors-r3.json", "{}", 0o600) }), "unexpected delivery stage path"},
		{"an extra file in a run", stage(func(af *m5AbandonFixture, st string) { af.file(st+"/runs/retire/input.json", "{}", 0o600) }), "unexpected delivery stage path"},
		{"wrapper stderr missing", stage(func(af *m5AbandonFixture, st string) { os.Remove(af.env.path(st + "/runs/dispose.deliver.stderr")) }), "delivery stage path missing"},
		{"error.txt missing", stage(func(af *m5AbandonFixture, st string) { os.Remove(af.env.path(st + "/runs/evidence-r2/error.txt")) }), "delivery stage path missing"},
		{"receipt bytes changed", stage(func(af *m5AbandonFixture, st string) { af.file(st+"/runs/evidence-r1/receipt.json", "{}", 0o600) }), "delivery stage path differs"},
		{"input copy differs", stage(func(af *m5AbandonFixture, st string) { af.file(st+"/runs/evidence-r2/input.json", "{}", 0o600) }), "delivery stage path differs"},
		{"delivery config differs", stage(func(af *m5AbandonFixture, st string) { af.file(st+"/runs/retire.delivery.json", "{}", 0o600) }), "delivery stage path differs"},
		{"output not empty", stage(func(af *m5AbandonFixture, st string) { af.file(st+"/runs/dispose/output.json", "{}", 0o600) }), "delivery stage path differs"},
		{"original unit differs", stage(func(af *m5AbandonFixture, st string) { af.file(st+"/runs/retire/original-unit", "x", 0o600) }), "delivery stage path differs"},
		{"wrapper mode", stage(func(af *m5AbandonFixture, st string) {
			os.Chmod(af.env.path(st+"/checkpoint_transition_delivery.py"), 0o500)
		}), "delivery stage path differs"},
		{"receipt pending a recovery", receipt(2, func(v map[string]any) { v["stage"] = "cli_exited" }), "is not a restored"},
		{"receipt daemon not restored", receipt(3, func(v map[string]any) { v["daemon_restored"] = false }), "is not a restored"},
		{"receipt CLI passed", receipt(3, func(v map[string]any) { v["cli_exit"].(map[string]any)["ExecMainStatus"] = "0" }), "is not a restored"},
		{"receipt CLI killed", receipt(0, func(v map[string]any) { v["cli_exit"].(map[string]any)["ExecMainCode"] = "2" }), "is not a restored"},
		{"receipt of another command", receipt(1, func(v map[string]any) { v["command"] = "checkpoint-transition-accept" }), "is not a restored"},
		{"receipt on another node unit", receipt(2, func(v map[string]any) { v["node_unit_sha256"] = strings.Repeat("8", 64) }), "is not a restored"},
		{"receipt output record differs", receipt(1, func(v map[string]any) { v["output"].(map[string]any)["error.txt"].(map[string]any)["bytes"] = 7 }), "is not a restored"},
		{"receipt version 2", receipt(0, func(v map[string]any) { v["version"] = 2 }), "is not a restored"},
		{"receipt output not empty", receipt(1, func(v map[string]any) {
			v["output"].(map[string]any)["output.json"] = map[string]any{"bytes": 0, "sha256": strings.Repeat("9", 64)}
		}), "is not a restored"},
		{"receipt output names a third file", receipt(2, func(v map[string]any) {
			v["output"].(map[string]any)["input.json"] = map[string]any{"bytes": 0, "sha256": emptySHA256}
		}), "is not a restored"},
		// The handoff, bound as on the success path plus the W4 backups.
		{"backup pin is the target preflight", func(af *m5AbandonFixture) {
			af.a.HandoffBackups[ConfigRoot+"/preflight.json"] = af.target[ConfigRoot+"/preflight.json"]
		}, "not the W4 receipt's"},
		{"backup pin missing", func(af *m5AbandonFixture) { delete(af.a.HandoffBackups, UnitDir+"/"+HelperUnit) }, "not the W4 receipt's"},
		{"node unit back at A", func(af *m5AbandonFixture) {
			af.file(UnitDir+"/"+NodeUnit, "[Unit]\nnode A\n", 0o644)
		}, "drifted"},
		{"preflight back at A2", func(af *m5AbandonFixture) {
			af.file(ConfigRoot+"/preflight.json", `{"artifacts":[{"kind":"node-agent","sha256":"A"}]}`, 0o600)
		}, "drifted"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			af := newM5W5AbandonFixture(t)
			c.edit(af)
			_, _, err := af.planM5()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(af.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
		})
	}
}

// TestM5W5AbandonHelperCloseForms: the W5 shape accepts the same two close
// forms as W3c, nothing else.
func TestM5W5AbandonHelperCloseForms(t *testing.T) {
	for _, c := range []struct {
		name string
		d    UnitDetail
		want string
	}{
		{"clean", UnitDetail{Result: "success", ExecMainCode: 1}, "clean"},
		{"status 1", UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1}, helperCloseRecovery},
		{"signal", UnitDetail{Result: "signal", ExecMainCode: 2, ExecMainStatus: 9}, ""},
		{"timeout", UnitDetail{Result: "timeout", ExecMainCode: 1, ExecMainStatus: 1}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			af := newM5W5AbandonFixture(t)
			sha := af.mustPlanAbandon()
			af.host.lab.helperClose = c.d
			r, err := af.apply(sha)
			if c.want == "" {
				if err == nil || !strings.Contains(err.Error(), "unaccepted form") {
					t.Fatalf("accepted %+v: %v", c.d, err)
				}
				if ok, _ := exists(af.env.path(af.owner)); !ok {
					t.Fatal("quarantine ran after a refused helper close")
				}
				return
			}
			if err != nil || r.M5.HelperClose != c.want {
				t.Fatalf("close %+v: %v %+v", c.d, err, r)
			}
		})
	}
}

// TestM5W5AbandonApplyRefusesDrift: a policy revoked or prepared, or a
// delivery record rewritten, after the plan refuses before any unit stops.
func TestM5W5AbandonApplyRefusesDrift(t *testing.T) {
	for name, drift := range map[string]func(af *m5AbandonFixture){
		"policy revoked":        func(af *m5AbandonFixture) { af.host.lab.abandon.Policies[0].Revoked = true },
		"policy prepared":       func(af *m5AbandonFixture) { af.host.lab.abandon.Policies[0].Preparations = 1 },
		"disposal row replaced": func(af *m5AbandonFixture) { af.host.lab.abandon.OpenDisposals[0].Executions = 2 },
		"delivery receipt rewritten": func(af *m5AbandonFixture) {
			p := af.spec.DeliveryStage + "/runs/evidence-r2/receipt.json"
			os.Remove(af.env.path(p))
			af.file(p, "{}", 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			af := newM5W5AbandonFixture(t)
			sha := af.mustPlanAbandon()
			drift(af)
			if _, err := af.apply(sha); err == nil {
				t.Fatal("apply accepted the drift")
			}
			if af.host.stops[NodeUnit] != 0 || af.host.stops[HelperUnit] != 0 {
				t.Fatal("a unit stopped after the drift")
			}
		})
	}
}

// TestM5W5AbandonBinding: a W5 abandon manifest is refused by the
// success-path binding of the same installation, and by the W3c shape.
func TestM5W5AbandonBinding(t *testing.T) {
	af := newM5W5AbandonFixture(t)
	sha := af.mustPlanAbandon()
	a := af.spec.Abandon
	af.spec.Abandon = nil
	if _, err := af.apply(sha); err == nil {
		t.Fatal("success-path binding applied a W5 abandon manifest")
	}
	w3c := w3cAbandon
	af.spec.Abandon = &w3c
	if _, err := af.apply(sha); err == nil {
		t.Fatal("the W3c shape applied a W5 abandon manifest")
	}
	af.spec.Abandon = a
	if _, err := af.apply(sha); err != nil {
		t.Fatal(err)
	}
}
