//go:build linux

package m5purge

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

// The M-C shape (InstallM5W3ppColdAbandon, r4's accept-loss route) with its
// Loss and exact rows: r4 removed the lab image unattached and archived no
// lab filesystem, so the purge removes exactly the eight required secrets
// archived outside the image. Any other receipt shape, step record, data
// anchor content or binding value refuses at plan, and a binding that
// differs from the one plan derived refuses at apply.

// TestColdLossShapeIsTheMCShape: the cold-loss fixture archives what M-C's
// receipt and binding name: r4's 17 targets, no lab copy row, an empty
// settled record, the data anchor holding only its owner record; plan and
// apply remove exactly the exact rows.
func TestColdLossShapeIsTheMCShape(t *testing.T) {
	f := newFixtureMode(t, modeColdLoss)
	if names, err := readNames(f.p(AnchorsOf(f.in.Name)[3])); err != nil || !reflect.DeepEqual(names, []string{teardownAnchorOwner}) {
		t.Fatalf("data anchor %v %v", names, err)
	}
	before := f.snapshot()
	sha, p := f.mustPlan()
	tb := p.Teardown
	if tb.Abandon != "w3pp-e4-cold" || len(tb.Archived) != 17 || len(tb.LabSkipped) != 0 || tb.LabSkipped == nil || len(tb.LabSpecials) != 0 ||
		tb.LabNotArchived != f.in.M5.Image || tb.LossDecisionSHA256 != lossDecision {
		t.Fatalf("teardown binding %+v", tb)
	}
	for _, a := range tb.Archived {
		for _, n := range []string{"handoff-stage", "delivery-stage", "g4-fault"} {
			if strings.HasSuffix(a.Target, "/"+n) {
				t.Fatalf("accept-loss archive binds %s", a.Target)
			}
		}
		if a.Copy || strings.HasPrefix(a.Target, AnchorsOf(f.in.Name)[3]) {
			t.Fatalf("accept-loss archive binds a data anchor target %+v", a)
		}
	}
	if len(p.Removals) != 8 || len(p.KeptSecretLike) != 0 || len(p.KeptGuestData) != 0 {
		t.Fatalf("plan %v %v %v", removalPaths(p.Removals), p.KeptSecretLike, p.KeptGuestData)
	}
	for _, r := range p.Removals {
		if f.td().Exact.Removals[r.Path] != r.Class || r.Source == LabSource {
			t.Fatalf("removal %s class %s source %s", r.Path, r.Class, r.Source)
		}
	}
	rc, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertOnlyRemoved(before, f.snapshot(), expected(f.in))
	if !reflect.DeepEqual(rc.Teardown, tb) || len(rc.Removed) != 8 {
		t.Fatalf("receipt %+v", rc)
	}
}

// receiptEdit rewrites the teardown receipt (and, when lab is set, the 09a
// step record the same way) and rebinds the receipt digest, so the purge
// reads a receipt of another shape as the reviewed one: only the shape
// check can refuse it.
type receiptEdit struct {
	name string
	edit func(rc map[string]any)
	lab  func(la map[string]any)
}

func m5Of(rc map[string]any) map[string]any { return rc["m5"].(map[string]any) }
func coldOf(rc map[string]any) map[string]any {
	return m5Of(rc)["cold"].(map[string]any)
}
func labArchiveOf(rc map[string]any) map[string]any {
	return m5Of(rc)["lab_fs_archive"].(map[string]any)
}

var coldReceiptEdits = []receiptEdit{
	{"lab filesystem unmounted", func(rc map[string]any) { m5Of(rc)["lab_fs_unmounted"] = true }, nil},
	{"loop detached", func(rc map[string]any) { m5Of(rc)["loop_detached"] = true }, nil},
	{"image not removed", func(rc map[string]any) { m5Of(rc)["image_removed"] = false }, nil},
	{"helper closed cleanly", func(rc map[string]any) { m5Of(rc)["helper_close"] = "clean" }, nil},
	{"run sshd re-created at apply too", func(rc map[string]any) {
		m5Of(rc)["run_sshd_recreated"] = []any{"plan", "10-archive-00-sshd:before"}
	}, nil},
	{"run sshd never re-created", func(rc map[string]any) { delete(m5Of(rc), "run_sshd_recreated") }, nil},
	{"run sshd re-created elsewhere", func(rc map[string]any) { m5Of(rc)["run_sshd_recreated"] = []any{"10-archive-00-sshd:before"} }, nil},
	{"another single unrelated service", func(rc map[string]any) { rc["unrelated_running_services_added"] = []any{"snapd.service"} }, nil},
	{"no unrelated service recorded", func(rc map[string]any) { rc["unrelated_running_services_added"] = []any{} }, nil},
	{"another unrelated service recorded", func(rc map[string]any) {
		rc["unrelated_running_services_added"] = []any{"fwupd.service", "snapd.service"}
	}, nil},
	{"another boot", func(rc map[string]any) { rc["boot_id"] = "d7a1d856-0000-4000-8000-000000000000" }, nil},
	{"cold binding on another boot", func(rc map[string]any) { coldOf(rc)["boot_id"] = "a185ab02-0000-4000-8000-000000000000" }, nil},
	{"no accept-loss binding (the attach route)", func(rc map[string]any) { delete(coldOf(rc), "accept_loss") }, nil},
	{"no cold binding", func(rc map[string]any) { delete(m5Of(rc), "cold") }, nil},
	{"accept-loss image differs from the manifest's", func(rc map[string]any) {
		coldOf(rc)["accept_loss"].(map[string]any)["image"] = "/var/lib/agents-cloud/other.xfs"
	}, nil},
	{"another image not archived", func(rc map[string]any) { labArchiveOf(rc)["not_archived"] = "/var/lib/agents-cloud/other.xfs" },
		func(la map[string]any) { la["not_archived"] = "/var/lib/agents-cloud/other.xfs" }},
	{"another decision", func(rc map[string]any) { labArchiveOf(rc)["loss_decision_sha256"] = hexA },
		func(la map[string]any) { la["loss_decision_sha256"] = hexA }},
	{"another statement", func(rc map[string]any) { labArchiveOf(rc)["not_archived_statement"] = "archived after all" },
		func(la map[string]any) { la["not_archived_statement"] = "archived after all" }},
	{"a lab copy recorded beside the loss", func(rc map[string]any) {
		la := labArchiveOf(rc)
		la["target"], la["files"], la["inventory_sha256"] = "/var/lib/agents-cloud/.recovery-m5-20261127/lab-fs", 1, hexA
	}, func(la map[string]any) {
		la["target"], la["files"], la["inventory_sha256"] = "/var/lib/agents-cloud/.recovery-m5-20261127/lab-fs", 1, hexA
	}},
	{"an image verified in place", func(rc map[string]any) {
		labArchiveOf(rc)["verified_not_copied"] = map[string]any{"linux-images/c/root.ext4": hexA}
	}, func(la map[string]any) { la["verified_not_copied"] = map[string]any{"linux-images/c/root.ext4": hexA} }},
	{"a special file recorded", func(rc map[string]any) {
		labArchiveOf(rc)["special_files_not_copied"] = []any{map[string]any{"path": "x/api.socket", "kind": "unix_socket"}}
	}, func(la map[string]any) {
		la["special_files_not_copied"] = []any{map[string]any{"path": "x/api.socket", "kind": "unix_socket"}}
	}},
	{"verified map absent", func(rc map[string]any) { delete(labArchiveOf(rc), "verified_not_copied") },
		func(la map[string]any) { delete(la, "verified_not_copied") }},
}

// TestColdLossReceiptShapeRefuses: a receipt of any other shape, bound by
// its own digest, refuses at plan with nothing written. The control rewrites
// both records through the same JSON round trip with no edit and rebinds
// the digest: it plans, so each refusal is the edit's.
func TestColdLossReceiptShapeRefuses(t *testing.T) {
	t.Run("control", func(t *testing.T) {
		f := newFixtureMode(t, modeColdLoss)
		f.td().ReceiptSHA256 = f.rewrite(teardownReceipt, func(map[string]any) {})
		f.rewrite(teardownLabStep, func(map[string]any) {})
		f.mustPlan()
	})
	for _, tc := range coldReceiptEdits {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixtureMode(t, modeColdLoss)
			f.td().ReceiptSHA256 = f.rewrite(teardownReceipt, tc.edit)
			if tc.lab != nil {
				f.rewrite(teardownLabStep, func(v map[string]any) { tc.lab(v["detail"].(map[string]any)) })
			}
			before := f.snapshotLoose()
			if _, _, err := f.plan(); err == nil {
				t.Fatal("plan accepted another receipt shape")
			} else {
				t.Log(err)
			}
			if !reflect.DeepEqual(before, f.snapshotLoose()) {
				t.Fatal("refused plan changed the archive")
			}
			if ok, _ := exists(f.p(f.td().StateDir() + "/" + planName)); ok {
				t.Fatal("refused plan wrote a plan")
			}
		})
	}
}

// TestColdLossStepRecordsRefuse: a settled lab tree, or a 09a record that is
// not the receipt's, refuses at plan.
func TestColdLossStepRecordsRefuse(t *testing.T) {
	for name, do := range map[string]func(f *fixture){
		"settled lab tree": func(f *fixture) {
			f.rewrite(teardownSettledStep, func(v map[string]any) {
				v["detail"] = map[string]any{m3teardown.RuntimeRoot: map[string]any{".": map[string]any{"kind": "dir", "mode": 448}}}
			})
		},
		"settled record of another manifest": func(f *fixture) {
			f.rewrite(teardownSettledStep, func(v map[string]any) { v["manifest_sha256"] = hexA })
		},
		"lab step differs from the receipt": func(f *fixture) {
			f.rewrite(teardownLabStep, func(v map[string]any) { v["detail"].(map[string]any)["loss_decision_sha256"] = hexA })
		},
		"lab step missing": func(f *fixture) { os.Remove(f.p(f.td().TeardownState() + "/" + teardownLabStep)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureMode(t, modeColdLoss)
			do(f)
			if _, _, err := f.plan(); err == nil {
				t.Fatal("plan accepted changed step records")
			}
			if ok, _ := exists(f.p(f.td().StateDir() + "/" + planName)); ok {
				t.Fatal("refused plan wrote a plan")
			}
		})
	}
}

// TestColdLossDataAnchorRefuses: the data anchor must hold only its owner
// record; a lab-fs (or anything else) there refuses at plan and at apply.
func TestColdLossDataAnchorRefuses(t *testing.T) {
	data := func(f *fixture) string { return AnchorsOf(f.in.Name)[3] }
	for name, do := range map[string]func(f *fixture){
		"lab-fs directory": func(f *fixture) { f.mk(d(".", 0, 0, 0o700), data(f)+"/"+labFS) },
		"lab-fs identity": func(f *fixture) {
			f.mkTree([]node{d(".", 0, 0, 0o700), d("service-agent", nodeID, nodeID, 0o700), fl("service-agent/identity.json", nodeID, nodeID, 0o600, "{}")}, data(f)+"/"+labFS)
		},
		"partial lab copy":    func(f *fixture) { f.mk(d(".", 0, 0, 0o700), data(f)+"/"+labFSPartial) },
		"stray file":          func(f *fixture) { f.mk(fl(".", 0, 0, 0o600, "x"), data(f)+"/stray") },
		"owner record gone":   func(f *fixture) { os.Remove(f.p(data(f) + "/" + teardownAnchorOwner)) },
		"data anchor widened": func(f *fixture) { os.Chmod(f.p(data(f)), 0o755) },
	} {
		t.Run("plan/"+name, func(t *testing.T) {
			f := newFixtureMode(t, modeColdLoss)
			do(f)
			if _, _, err := f.plan(); err == nil {
				t.Fatal("plan accepted the data anchor")
			}
		})
		t.Run("apply/"+name, func(t *testing.T) {
			f := newFixtureMode(t, modeColdLoss)
			sha, _ := f.mustPlan()
			do(f)
			before := f.snapshotLoose()
			if _, err := f.apply(sha); err == nil {
				t.Fatal("apply accepted the data anchor")
			}
			if !reflect.DeepEqual(before, f.snapshotLoose()) {
				t.Fatal("refused apply changed the archive")
			}
		})
	}
}

// cloneLoss is a deep copy of a Loss binding.
func cloneLoss(l *Loss) *Loss {
	c := *l
	c.RunSSHDRecreated = append([]string{}, l.RunSSHDRecreated...)
	c.RunningServicesAdded = append([]string{}, l.RunningServicesAdded...)
	return &c
}

var lossEdits = map[string]func(l *Loss){
	"image":                   func(l *Loss) { l.Image = "/var/lib/agents-cloud/lab-m5-workspace-fs/other.xfs" },
	"decision":                func(l *Loss) { l.DecisionSHA256 = hexA },
	"boot":                    func(l *Loss) { l.BootID = "a185ab02-0000-4000-8000-000000000000" },
	"helper close":            func(l *Loss) { l.HelperClose = "clean" },
	"run sshd at apply":       func(l *Loss) { l.RunSSHDRecreated = append(l.RunSSHDRecreated, "10-archive-00-sshd:after") },
	"run sshd none":           func(l *Loss) { l.RunSSHDRecreated = []string{} },
	"unrelated services":      func(l *Loss) { l.RunningServicesAdded = []string{} },
	"run sshd elsewhere":      func(l *Loss) { l.RunSSHDRecreated = []string{"10-archive-00-sshd:after"} },
	"unrelated service other": func(l *Loss) { l.RunningServicesAdded = []string{"snapd.service"} },
	"unrelated services two":  func(l *Loss) { l.RunningServicesAdded = append(l.RunningServicesAdded, "snapd.service") },
}

var coldExactEdits = map[string]func(f *fixture, x *Exact){
	"removal dropped":   func(f *fixture, x *Exact) { delete(x.Removals, expected(f.in)[7]) },
	"removal reclassed": func(f *fixture, x *Exact) { x.Removals[expected(f.in)[0]] = "bootstrap-token" },
	"publication credentials": func(f *fixture, x *Exact) {
		x.Removals[AnchorsOf(f.in.Name)[0]+"/services-configuration/publication-credentials.json"] = "publication-credentials"
	},
	"kept secret-like added": func(f *fixture, x *Exact) {
		x.KeptSecretLike = []string{AnchorsOf(f.in.Name)[0] + "/input-configuration/session.json"}
	},
}

// TestColdLossBindingEditsRefuse: each changed Loss value or exact row
// refuses at plan, and at apply when the binary's binding differs from the
// one plan derived; the reviewed binding still applies.
func TestColdLossBindingEditsRefuse(t *testing.T) {
	type edit struct {
		loss  func(l *Loss)
		exact func(f *fixture, x *Exact)
	}
	cases := map[string]edit{}
	for k, v := range lossEdits {
		cases["loss/"+k] = edit{loss: v}
	}
	for k, v := range coldExactEdits {
		cases["exact/"+k] = edit{exact: v}
	}
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixtureMode(t, modeColdLoss)
			good := f.td()
			td := *good
			td.Loss, td.Exact = cloneLoss(good.Loss), cloneExact(good.Exact)
			if e.loss != nil {
				e.loss(td.Loss)
			} else {
				e.exact(f, td.Exact)
			}
			if reflect.DeepEqual(td.Loss, good.Loss) && reflect.DeepEqual(td.Exact, good.Exact) {
				t.Fatal("edit changed nothing")
			}
			before := f.snapshot()
			f.env.Teardown = &td
			if _, _, err := f.plan(); err == nil {
				t.Fatal("plan accepted a changed binding")
			}
			f.env.Teardown = good
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			sha, _ := f.mustPlan()
			f.env.Teardown = &td
			if _, err := f.apply(sha); err == nil {
				t.Fatal("apply accepted a changed binding")
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			if names, _ := os.ReadDir(f.p(f.td().StateDir() + "/" + stepsDirName)); len(names) != 0 {
				t.Fatalf("refused apply wrote journal records %v", names)
			}
			f.env.Teardown = good
			if _, err := f.apply(sha); err != nil {
				t.Fatal(err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), expected(f.in))
		})
	}
}

// TestColdLossRecordedExtrasRefuse: a file r4 recorded outside the image
// that the review did not see (an optional secret, a secret-like name)
// refuses at plan through the exact rows.
func TestColdLossRecordedExtrasRefuse(t *testing.T) {
	for name, o := range map[string]fixtureOpts{
		"publication credentials":   {tree: map[string][]node{m3teardown.ConfigRoot: {fl("publication-credentials.json", 0, 0, 0o600, `{"secret":"s"}`)}}},
		"secret-like input":         {tree: map[string][]node{m3teardown.InputEtc: {fl("session.json", 0, 0, 0o600, "{}")}}},
		"secret-like configuration": {tree: map[string][]node{m3teardown.ConfigRoot: {fl("old-ticket", 0, 0, 0o600, "t")}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureWith(t, modeColdLoss, o)
			before := f.snapshot()
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "exact") {
				t.Fatalf("plan with an unreviewed recorded file: %v", err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
		})
	}
}

// TestCopiedBindingRefusesTheLossReceipt: a binding without Loss (the M-A
// and M-B form) refuses the accept-loss receipt even with its hashes bound,
// and the accept-loss binding refuses a copied archive's receipt.
func TestCopiedBindingRefusesTheLossReceipt(t *testing.T) {
	f := newFixtureMode(t, modeColdLoss)
	loss := cloneLoss(f.td().Loss)
	td := *f.td()
	td.Loss = nil
	f.env.Teardown = &td
	if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "accept-loss") {
		t.Fatalf("plan without the loss binding: %v", err)
	}
	g := newFixtureMode(t, modeW5)
	tg := *g.td()
	tg.Loss = loss
	g.env.Teardown = &tg
	if _, _, err := g.plan(); err == nil || !strings.Contains(err.Error(), "accept-loss") {
		t.Fatalf("W5 archive with a loss binding: %v", err)
	}
}

// rebindManifest rewrites the teardown manifest with edit, then rebinds
// every record that names its digest (the receipt, the step records, the
// anchors' owner records) and the binding, so the purge reads a consistent
// teardown whose manifest differs only by the edit.
func (f *fixture) rebindManifest(edit func(m map[string]any)) {
	f.t.Helper()
	sha := f.rewrite(teardownManifest, edit)
	f.td().ManifestSHA256 = sha
	for _, step := range []string{teardownSettledStep, teardownLabStep, "steps/09d-image-remove.done.json"} {
		f.rewrite(step, func(v map[string]any) { v["manifest_sha256"] = sha })
	}
	f.td().ReceiptSHA256 = f.rewrite(teardownReceipt, func(v map[string]any) { v["manifest_sha256"] = sha })
	for _, a := range AnchorsOf(f.in.Name) {
		f.writeRecord(a+"/"+teardownAnchorOwner, map[string]string{"archive_id": f.in.Name, "manifest_sha256": sha})
	}
}

// TestColdLossEmptyStatementRefuses: a teardown whose manifest, receipt and
// 09a record all carry an empty not-archived statement is not the
// accept-loss record, even when every record agrees. The control rebinds
// the unchanged manifest and plans.
func TestColdLossEmptyStatementRefuses(t *testing.T) {
	c := newFixtureMode(t, modeColdLoss)
	c.rebindManifest(func(map[string]any) {})
	c.mustPlan()
	f := newFixtureMode(t, modeColdLoss)
	f.rebindManifest(func(m map[string]any) {
		m["m5"].(map[string]any)["cold"].(map[string]any)["accept_loss"].(map[string]any)["not_archived"] = ""
	})
	f.td().ReceiptSHA256 = f.rewrite(teardownReceipt, func(v map[string]any) {
		coldOf(v)["accept_loss"].(map[string]any)["not_archived"] = ""
		delete(labArchiveOf(v), "not_archived_statement")
	})
	f.rewrite(teardownLabStep, func(v map[string]any) { delete(v["detail"].(map[string]any), "not_archived_statement") })
	if _, _, err := f.plan(); err == nil {
		t.Fatal("plan accepted an empty not-archived statement")
	}
}

// TestColdLossColdBootRefuses: a manifest and receipt whose cold binding
// both name another boot (so they still agree with each other), while the
// receipt's own boot is the bound one, refuse at the boot check. The
// control is TestColdLossEmptyStatementRefuses's unchanged rebind.
func TestColdLossColdBootRefuses(t *testing.T) {
	const other = "a185ab02-0000-4000-8000-000000000000"
	f := newFixtureMode(t, modeColdLoss)
	f.rebindManifest(func(m map[string]any) { m["m5"].(map[string]any)["cold"].(map[string]any)["boot_id"] = other })
	f.td().ReceiptSHA256 = f.rewrite(teardownReceipt, func(v map[string]any) { coldOf(v)["boot_id"] = other })
	if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "boot, helper close") {
		t.Fatalf("plan with the cold binding on another boot: %v", err)
	}
}

// TestCopiedBindingRefusesAnAcceptLossRecord: a binding without Loss (the
// M-B shape) refuses a receipt that also records a not-archived image, a
// loss decision or an accept-loss cold binding, each bound by its digest
// (with the 09a record edited alike); the control rebinds it unchanged.
func TestCopiedBindingRefusesAnAcceptLossRecord(t *testing.T) {
	c := newFixtureMode(t, modeW5)
	c.td().ReceiptSHA256 = c.rewrite(teardownReceipt, func(map[string]any) {})
	c.mustPlan()
	for name, tc := range map[string]receiptEdit{
		"not archived": {edit: func(v map[string]any) {
			labArchiveOf(v)["not_archived"] = "/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs"
		},
			lab: func(la map[string]any) {
				la["not_archived"] = "/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs"
			}},
		"loss decision": {edit: func(v map[string]any) { labArchiveOf(v)["loss_decision_sha256"] = lossDecision },
			lab: func(la map[string]any) { la["loss_decision_sha256"] = lossDecision }},
		"accept-loss cold binding": {edit: func(v map[string]any) {
			m5Of(v)["cold"] = map[string]any{"boot_id": lossBoot, "accept_loss": map[string]any{"image": "/x", "loss_decision_sha256": lossDecision}}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureMode(t, modeW5)
			f.td().ReceiptSHA256 = f.rewrite(teardownReceipt, tc.edit)
			if tc.lab != nil {
				f.rewrite(teardownLabStep, func(v map[string]any) { tc.lab(v["detail"].(map[string]any)) })
			}
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "unmounted, detached and archived") {
				t.Fatalf("plan: %v", err)
			}
		})
	}
	// The manifest's accept-loss binding alone refuses as well.
	f := newFixtureMode(t, modeW5)
	f.rebindManifest(func(m map[string]any) {
		m["m5"].(map[string]any)["cold"] = map[string]any{"boot_id": lossBoot, "accept_loss": map[string]any{"image": "/x", "loss_decision_sha256": lossDecision}}
	})
	if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "unmounted, detached and archived") {
		t.Fatalf("manifest accept-loss: %v", err)
	}
}
