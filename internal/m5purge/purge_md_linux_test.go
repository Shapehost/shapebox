//go:build linux

package m5purge

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

// The M-D shape (InstallM5W5pppAbandon) with its exact rows and its two
// required lab files (coordinator decision, 2026-12-01: the M-D.7 observer
// listed only lab-fs's top level, so plan must find the transition's
// prepared ownership record in the quarantine and the release record 02n
// wrote, and stop if either is absent, before any removal).

// TestW5pppShapeIsTheMDShape: the fixture archives what M-D's receipt and
// binding name (20 targets with the three stages, the target jail's three
// payload copies verified in place beside the store's, the capture's and
// the source jail's images, six special files), plan lists the two
// required lab files as observed, and plan and apply remove exactly the
// exact rows and keep the required files.
func TestW5pppShapeIsTheMDShape(t *testing.T) {
	f := newFixtureMode(t, modeW5ppp)
	a := f.in.M5.Abandon
	before := f.snapshot()
	sha, p := f.mustPlan()
	tb := p.Teardown
	if tb.Abandon != "w5ppp-i5" || len(tb.Archived) != 21 || len(tb.LabSkipped) != 13 || len(tb.LabSpecials) != 6 {
		t.Fatalf("teardown binding %+v", tb)
	}
	if !reflect.DeepEqual(tb.LabRequired, requiredLabOf(f.in)) {
		t.Fatalf("binding's required lab files %v", tb.LabRequired)
	}
	if _, ok := tb.LabSkipped[launchMemory(f.td())]; !ok || launchMemory(f.td()) == "" {
		t.Fatalf("the target jail's checkpoint-memory.bin is not verified in place: %v", tb.LabSkipped)
	}
	data := AnchorsOf(f.in.Name)[3]
	if len(p.RequiredLabFiles) != 2 {
		t.Fatalf("plan's required lab files %+v", p.RequiredLabFiles)
	}
	for i, rel := range requiredLabOf(f.in) {
		rf := p.RequiredLabFiles[i]
		key := labFS + "/" + rel
		if rf.Path != data+"/"+key || rf.Record != before[data][key] || rf.Record.Kind != "file" || rf.Record.Inode == 0 {
			t.Fatalf("required lab file %d %+v, live %+v", i, rf, before[data][key])
		}
	}
	if !reflect.DeepEqual(removalPaths(p.Removals), expected(f.in)) {
		t.Fatalf("removals %v", removalPaths(p.Removals))
	}
	for _, r := range p.Removals {
		if f.td().Exact.Removals[r.Path] != r.Class {
			t.Fatalf("removal %s class %s", r.Path, r.Class)
		}
	}
	o := a.Quarantine + "/fleet/" + a.Owner
	wantGuest := sortedStrings([]string{f.secret(o + "/checkpoint-artifacts/" + a.Checkpoint + "/state.bin"),
		f.secret(o + "/checkpoint-captures/" + a.Checkpoint + "/state.bin"), f.secret("service-agent/guest-execs/e1.json")})
	if !reflect.DeepEqual(p.KeptGuestData, wantGuest) {
		t.Fatalf("kept guest data %v", p.KeptGuestData)
	}
	rc, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertOnlyRemoved(before, f.snapshot(), expected(f.in))
	if len(rc.Removed) != len(expected(f.in)) {
		t.Fatalf("receipt %+v", rc.Removed)
	}
	for _, rf := range p.RequiredLabFiles {
		if _, err := os.Lstat(f.p(rf.Path)); err != nil {
			t.Fatalf("required lab file removed: %v", err)
		}
	}
}

// TestW5pppExactSetRefuses: the derived removal set must be exactly the
// reviewed one. An unreviewed recorded secret, a dropped, added, moved or
// reclassed row, or an unreviewed secret-like name refuses at plan before
// anything is written, and at apply when the binding differs from what plan
// derived; the reviewed rows then apply.
func TestW5pppExactSetRefuses(t *testing.T) {
	in := m3teardown.InstallM5W5pppAbandon
	for _, tc := range []struct {
		name string
		opts fixtureOpts
	}{
		{"recorded certificate recovery", fixtureOpts{lab: []node{fl("service-agent/certificate-recovery.json", nodeID, nodeID, 0o600, `{"key_pem":"k"}`)}}},
		{"recorded copied guest memory", fixtureOpts{lab: []node{fl(w5Owner(in)+"/persistent-checkpoints/memory.bin", 0, nodeID, 0o600, "ram")}}},
		{"recorded publication credentials", fixtureOpts{tree: map[string][]node{m3teardown.ConfigRoot: {fl("publication-credentials.json", 0, 0, 0o600, "{}")}}}},
		{"recorded secret-like name in the delivery stage", fixtureOpts{tree: map[string][]node{in.M5.DeliveryStage: {fl("inputs/session.json", 0, 0, 0o600, "{}")}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixtureWith(t, modeW5ppp, tc.opts)
			before := f.snapshot()
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "exact") {
				t.Fatalf("plan: %v", err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			if ok, _ := exists(f.p(f.td().StateDir() + "/" + planName)); ok {
				t.Fatal("refused plan wrote a plan")
			}
			// Control: without the exact rows the same archive plans.
			o := tc.opts
			o.noExact = true
			if _, _, err := newFixtureWith(t, modeW5ppp, o).plan(); err != nil {
				t.Fatalf("control: %v", err)
			}
		})
	}
	for name, edit := range exactEdits {
		t.Run(name, func(t *testing.T) {
			f := newFixtureMode(t, modeW5ppp)
			good := f.td()
			td := *good
			td.Exact = cloneExact(good.Exact)
			td.Exact.RequiredLabFiles = append([]string(nil), good.Exact.RequiredLabFiles...)
			edit(f, td.Exact)
			before := f.snapshot()
			f.env.Teardown = &td
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "exact") {
				t.Fatalf("plan: %v", err)
			}
			f.env.Teardown = good
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			sha, _ := f.mustPlan()
			f.env.Teardown = &td
			if _, err := f.apply(sha); err == nil {
				t.Fatal("apply accepted changed exact rows")
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			f.env.Teardown = good
			if _, err := f.apply(sha); err != nil {
				t.Fatal(err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), expected(f.in))
		})
	}
}

// TestW5pppRequiredLabFileMissingRefuses: each required line, absent from
// the teardown's records, absent from the live copy at plan, changed at
// plan, or absent or changed between plan and apply, stops before any
// removal; the binding cannot name a directory or a path r4 did not record.
func TestW5pppRequiredLabFileMissingRefuses(t *testing.T) {
	for i, rel := range requiredLabOf(m3teardown.InstallM5W5pppAbandon) {
		t.Run("records lack "+rel, func(t *testing.T) {
			f := newFixtureWith(t, modeW5ppp, fixtureOpts{dropLab: []string{rel}})
			before := f.snapshot()
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "required lab file") || !strings.Contains(err.Error(), rel) ||
				!strings.Contains(err.Error(), "settled record") {
				t.Fatalf("plan: %v", err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			// Control: the same archive without the required rows plans.
			td := *f.td()
			td.Exact = cloneExact(f.td().Exact)
			td.Exact.RequiredLabFiles = nil
			f.env.Teardown = &td
			if _, _, err := f.plan(); err != nil {
				t.Fatalf("control: %v", err)
			}
		})
		t.Run("live copy lacks "+rel, func(t *testing.T) {
			f := newFixtureMode(t, modeW5ppp)
			p := labPath(f.in, rel)
			if err := os.Remove(f.p(p)); err != nil {
				t.Fatal(err)
			}
			before := f.snapshot()
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "required lab file "+p+" is absent") {
				t.Fatalf("plan: %v", err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			if ok, _ := exists(f.p(f.td().StateDir() + "/" + planName)); ok {
				t.Fatal("refused plan wrote a plan")
			}
		})
		t.Run("live copy changed "+rel, func(t *testing.T) {
			f := newFixtureMode(t, modeW5ppp)
			p := labPath(f.in, rel)
			if err := os.WriteFile(f.p(p), []byte(`{"other":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "required lab file "+p+" differs") {
				t.Fatalf("plan: %v", err)
			}
		})
		t.Run("removed between plan and apply "+rel, func(t *testing.T) {
			f := newFixtureMode(t, modeW5ppp)
			sha, pl := f.mustPlan()
			p := labPath(f.in, rel)
			if pl.RequiredLabFiles[i].Path != p {
				t.Fatalf("plan's required line %d %s", i, pl.RequiredLabFiles[i].Path)
			}
			if err := os.Remove(f.p(p)); err != nil {
				t.Fatal(err)
			}
			before := f.snapshot()
			if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "required lab file "+p+" is absent") {
				t.Fatalf("apply: %v", err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			if names, _ := os.ReadDir(f.p(f.td().StateDir() + "/" + stepsDirName)); len(names) != 0 {
				t.Fatalf("refused apply wrote journal records %v", names)
			}
		})
		t.Run("replaced between plan and apply "+rel, func(t *testing.T) {
			// Same bytes, new inode: only the plan's observation catches it.
			f := newFixtureMode(t, modeW5ppp)
			sha, _ := f.mustPlan()
			p := f.p(labPath(f.in, rel))
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			st := mustLstat(p)
			os.Remove(p)
			f.mk(fl(".", 0, nodeID, 0o600, string(raw)), labPath(f.in, rel))
			if mustLstat(p).Ino == st.Ino {
				t.Skip("the filesystem reused the inode")
			}
			before := f.snapshot()
			if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "required lab file changed since plan") {
				t.Fatalf("apply: %v", err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
		})
	}
	for name, req := range map[string][]string{
		"a directory":         {"workspace/persistent-network"},
		"an unrecorded path":  {"workspace/persistent-network/0000.released.json"},
		"one of two recorded": {requiredLabOf(m3teardown.InstallM5W5pppAbandon)[0], "workspace/zz.json"},
	} {
		t.Run("binding names "+name, func(t *testing.T) {
			f := newFixtureMode(t, modeW5ppp)
			td := *f.td()
			td.Exact = cloneExact(f.td().Exact)
			td.Exact.RequiredLabFiles = req
			f.env.Teardown = &td
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "is not a regular file in the teardown's settled record") {
				t.Fatalf("plan: %v", err)
			}
		})
	}
}

// TestW5pppRemovedAfterTheLastRemovalRefuses: a required lab file that
// goes during apply (after the last unlink, before the receipt) refuses
// the receipt.
func TestW5pppRemovedAfterTheLastRemovalRefuses(t *testing.T) {
	for _, rel := range requiredLabOf(m3teardown.InstallM5W5pppAbandon) {
		t.Run(rel, func(t *testing.T) {
			f := newFixtureMode(t, modeW5ppp)
			sha, _ := f.mustPlan()
			p := labPath(f.in, rel)
			f.env.Fault = func(point string) error {
				if point == "before-receipt" {
					os.Remove(f.p(p))
				}
				return nil
			}
			if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "required lab file "+p+" is absent") {
				t.Fatalf("apply: %v", err)
			}
			if ok, _ := exists(f.p(f.td().StateDir() + "/" + receiptName)); ok {
				t.Fatal("receipt written without a required lab file")
			}
		})
	}
}

// TestW5pppTamperedPlanRequiredLinesRefuse: the plan's required lines must
// be the binding's, at the records plan observed.
func TestW5pppTamperedPlanRequiredLinesRefuse(t *testing.T) {
	for name, edit := range map[string]func(p *Plan){
		"dropped": func(p *Plan) { p.RequiredLabFiles = p.RequiredLabFiles[:1] },
		"omitted": func(p *Plan) { p.RequiredLabFiles = nil },
		"reordered": func(p *Plan) {
			p.RequiredLabFiles[0], p.RequiredLabFiles[1] = p.RequiredLabFiles[1], p.RequiredLabFiles[0]
		},
		"inode": func(p *Plan) { p.RequiredLabFiles[1].Record.Inode++ },
		"path":  func(p *Plan) { p.RequiredLabFiles[0].Path = "/x" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureMode(t, modeW5ppp)
			_, p := f.mustPlan()
			edit(p)
			sha := f.replan(p)
			before := f.snapshot()
			if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "required lab files differ") {
				t.Fatalf("apply: %v", err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
		})
	}
}

// TestRequiredLabChecksEachRecord drives requiredLab directly: every field
// the line binds, the data anchor's device and the teardown's record.
func TestRequiredLabChecksEachRecord(t *testing.T) {
	const data = "/var/lib/agents-cloud/.recovery-x"
	want := Record{Kind: "file", UID: 0, GID: nodeID, Mode: 0o600, Size: 2, SHA256: hexA}
	mk := func() (*derived, map[string]Inventory) {
		d := &derived{Teardown: TeardownBinding{Anchors: []string{"/etc/a", "/opt/a", "/var/lib/a", data}, LabRequired: []string{"w/x.json"}},
			Expected: map[string]Inventory{data: {labFS + "/w/x.json": want}}}
		live := want
		live.Device, live.Inode = 7, 99
		return d, map[string]Inventory{data: {".": {Kind: "dir", Device: 7, Inode: 2, Mode: 0o700}, labFS + "/w/x.json": live}}
	}
	d, invs := mk()
	got, err := requiredLab(d, invs)
	if err != nil || len(got) != 1 || got[0].Path != data+"/"+labFS+"/w/x.json" || got[0].Record != invs[data][labFS+"/w/x.json"] {
		t.Fatalf("requiredLab %+v %v", got, err)
	}
	if got, err := requiredLab(&derived{Teardown: TeardownBinding{Anchors: d.Teardown.Anchors}}, invs); got != nil || err != nil {
		t.Fatalf("no required lines: %+v %v", got, err)
	}
	for name, tc := range map[string]struct {
		edit func(d *derived, inv Inventory)
		msg  string
	}{
		"absent":             {func(d *derived, inv Inventory) { delete(inv, labFS+"/w/x.json") }, "is absent"},
		"not in the records": {func(d *derived, inv Inventory) { delete(d.Expected[data], labFS+"/w/x.json") }, "is not in the teardown's records"},
		"another device":     {func(d *derived, inv Inventory) { r := inv[labFS+"/w/x.json"]; r.Device = 8; inv[labFS+"/w/x.json"] = r }, "differs"},
		"a symlink target": {func(d *derived, inv Inventory) {
			r := inv[labFS+"/w/x.json"]
			r.Target = "/x"
			inv[labFS+"/w/x.json"] = r
		}, "differs"},
		"a directory": {func(d *derived, inv Inventory) {
			inv[labFS+"/w/x.json"] = Record{Kind: "dir", Device: 7, GID: nodeID, Mode: 0o600}
		}, "differs"},
		"other content": {func(d *derived, inv Inventory) {
			r := inv[labFS+"/w/x.json"]
			r.SHA256 = digest(nil)
			inv[labFS+"/w/x.json"] = r
		}, "differs"},
		"other size":  {func(d *derived, inv Inventory) { r := inv[labFS+"/w/x.json"]; r.Size++; inv[labFS+"/w/x.json"] = r }, "differs"},
		"other owner": {func(d *derived, inv Inventory) { r := inv[labFS+"/w/x.json"]; r.GID = 0; inv[labFS+"/w/x.json"] = r }, "differs"},
		"other mode": {func(d *derived, inv Inventory) {
			r := inv[labFS+"/w/x.json"]
			r.Mode = 0o644
			inv[labFS+"/w/x.json"] = r
		}, "differs"},
		"required under the root": {func(d *derived, inv Inventory) { d.Teardown.LabRequired = []string{"w/y.json"} }, "is not in the teardown's records"},
	} {
		d, invs := mk()
		tc.edit(d, invs[data])
		if _, err := requiredLab(d, invs); err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// TestOnlyTheLaunchMemoryIsVerifiedInPlace: deriveLabCopy admits the
// transition launch's target-jail checkpoint-memory.bin as verified in
// place, and no other checkpoint-memory.bin (another jail, another
// operation), nor any path of a shape without a launch.
func TestOnlyTheLaunchMemoryIsVerifiedInPlace(t *testing.T) {
	defer m3teardown.Use(m3teardown.Current)
	notImage := "is not a settled guest or candidate image"
	derive := func(td *Teardown, k string) error {
		settled := map[string]Inventory{m3teardown.RuntimeRoot: {".": {Kind: "dir", Mode: 0o700}, k: {Kind: "file", GID: nodeID, Mode: 0o600, Size: 1, SHA256: hexA}}}
		la := m3teardown.LabArchive{Target: AnchorsOf(td.Archive())[3] + "/" + labFS, InventorySHA256: td.LabArchive.SHA256, Files: td.LabArchive.Files,
			Dirs: td.LabArchive.Dirs, Bytes: td.LabArchive.Bytes, VerifiedInPlace: map[string]string{k: hexA}}
		_, err := deriveLabCopy(td, settled, la, &TeardownBinding{})
		return err
	}
	a := MD.Install.M5.Abandon
	o := a.Quarantine + "/fleet/" + a.Owner
	if want := o + "/persistent-disks/" + a.Launch.Op + "/jails/firecracker/" + a.Launch.Op + "/root/checkpoint-memory.bin"; launchMemory(MD) != want {
		t.Fatalf("launch memory %q, want %q", launchMemory(MD), want)
	}
	if err := derive(MD, launchMemory(MD)); err == nil || strings.Contains(err.Error(), notImage) {
		t.Fatalf("the launch memory copy: %v", err)
	}
	for _, k := range []string{
		o + "/persistent-disks/" + a.Owner + "/jails/firecracker/" + a.Owner + "/root/checkpoint-memory.bin",
		o + "/persistent-disks/" + a.Launch.Op + "/jails/firecracker/" + a.Owner + "/root/checkpoint-memory.bin",
		o + "/persistent-disks/" + strings.Repeat("0", 32) + "/jails/firecracker/" + strings.Repeat("0", 32) + "/root/checkpoint-memory.bin",
		"workspace/fleet/" + a.Owner + "/persistent-disks/" + a.Launch.Op + "/jails/firecracker/" + a.Launch.Op + "/root/checkpoint-memory.bin",
		"checkpoint-memory.bin",
	} {
		if err := derive(MD, k); err == nil || !strings.Contains(err.Error(), notImage) {
			t.Fatalf("%s: %v", k, err)
		}
	}
	// M-B's shape has no launch: launchMemory is empty, and neither "" nor
	// any other path becomes an image.
	if MB.Install.M5.Abandon.Launch != nil || launchMemory(MB) != "" {
		t.Fatalf("M-B launch memory %q", launchMemory(MB))
	}
	for _, k := range []string{"x", "checkpoint-memory.bin"} {
		if err := derive(MB, k); err == nil || !strings.Contains(err.Error(), notImage) {
			t.Fatalf("M-B %s: %v", k, err)
		}
	}
}
