//go:build linux

package m3teardown

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

// The staged step-03 vmctl of the W6 resume (m5_staged_vmctl.go): plan binds
// exactly the pinned file at the fixed stage path, apply runs that path and
// no other, and every look-alike refuses before anything changes.

func (mf *m5Fixture) noManifest() {
	mf.t.Helper()
	if ok, _ := exists(mf.env.path(StateDir + "/" + manifestName)); ok {
		mf.t.Fatal("a refused plan wrote a manifest")
	}
}

// TestStagedVMCTLPlanBindsItAndApplyRunsIt: the success path's plan records
// the staged vmctl (path, full record, the installed pin it replaces at step
// 03), apply's step 03 executes it and nothing else, and its intent record
// names it.
func TestStagedVMCTLPlanBindsItAndApplyRunsIt(t *testing.T) {
	mf := newM5Fixture(t)
	if !TakesStagedVMCTL() || StagedVMCTL != Stage+"/teardown-r4/vmctl" {
		t.Fatalf("the W6 binding's staged vmctl is %q", StagedVMCTL)
	}
	sha, m, err := mf.planM5()
	if err != nil {
		t.Fatal(err)
	}
	s := m.M5.RecoverVMCTL
	if s == nil || s.Path != StagedVMCTL || s.Record.SHA256 != mf.vmctlSHA || s.Record.Mode != 0o500 || s.Record.Kind != "file" || s.InstalledSHA256 != VMCTLSHA256 || s.Record.SHA256 == VMCTLSHA256 {
		t.Fatalf("manifest staged vmctl %+v", s)
	}
	// The manifest on disk carries it (the M5-H6(h) review is of these bytes).
	var onDisk Manifest
	if err = mf.env.readPrivate(StateDir+"/"+manifestName, &onDisk); err != nil || !reflect.DeepEqual(onDisk.M5.RecoverVMCTL, s) {
		t.Fatalf("manifest file staged vmctl %+v (%v)", onDisk.M5, err)
	}
	if _, err = mf.apply(sha); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mf.host.recoverBin, []string{StagedVMCTL}) {
		t.Fatalf("step 03 executed %v, want only the staged vmctl", mf.host.recoverBin)
	}
	ok, detail, err := mf.env.readStep(stepForwarding, "intent", sha)
	var intent map[string]string
	if err != nil || !ok || json.Unmarshal(detail, &intent) != nil || intent["vmctl"] != StagedVMCTL || intent["vmctl_sha256"] != mf.vmctlSHA || intent["boot_id"] != BootID {
		t.Fatalf("step 03 intent %s (%v)", detail, err)
	}
	// The staged vmctl stays in the stage, untouched (the stage is not
	// archived; M.6 observes it).
	r, err := mf.env.fileRecord(StagedVMCTL, mf.env.rootOnly())
	if err != nil || r != s.Record {
		t.Fatalf("staged vmctl after apply %+v (%v)", r, err)
	}
}

// TestStagedVMCTLPlanRefuses: absent, other bytes, another pin, the
// installed pin, another mode, owner or link count, a symlink, an unsafe
// directory: plan refuses before it writes a manifest.
func TestStagedVMCTLPlanRefuses(t *testing.T) {
	cases := []struct {
		name  string
		setup func(mf *m5Fixture)
		want  string
	}{
		{"absent", func(mf *m5Fixture) { os.Remove(mf.env.path(StagedVMCTL)) }, "staged vmctl unavailable"},
		{"other bytes", func(mf *m5Fixture) {
			mf.file(StagedVMCTL, "the installed A5 vmctl, say", 0o500)
		}, "differs from its pin"},
		{"another pin", func(mf *m5Fixture) { mf.vmctlSHA = strings.Repeat("e", 64) }, "differs from its pin"},
		{"no pin", func(mf *m5Fixture) { mf.vmctlSHA = "" }, "plan requires the staged vmctl's SHA-256"},
		{"short pin", func(mf *m5Fixture) { mf.vmctlSHA = mf.vmctlSHA[:63] }, "plan requires the staged vmctl's SHA-256"},
		{"upper-case pin", func(mf *m5Fixture) { mf.vmctlSHA = strings.ToUpper(mf.vmctlSHA) }, "plan requires the staged vmctl's SHA-256"},
		{"the installed vmctl staged", func(mf *m5Fixture) {
			raw, _ := os.ReadFile(mf.env.path(VMCTL))
			mf.vmctlSHA = mf.file(StagedVMCTL, string(raw), 0o500)
		}, "is the installed release's vmctl"},
		{"mode 0555", func(mf *m5Fixture) { os.Chmod(mf.env.path(StagedVMCTL), 0o555) }, "is not root:root 0500"},
		{"mode 0700", func(mf *m5Fixture) { os.Chmod(mf.env.path(StagedVMCTL), 0o700) }, "is not root:root 0500"},
		{"mode 0400", func(mf *m5Fixture) { os.Chmod(mf.env.path(StagedVMCTL), 0o400) }, "is not root:root 0500"},
		{"group", func(mf *m5Fixture) { mf.chown(StagedVMCTL, 0, NodeGID) }, "staged vmctl unavailable"},
		{"owner", func(mf *m5Fixture) { mf.chown(StagedVMCTL, NodeUID, 0) }, "staged vmctl unavailable"},
		{"hardlink", func(mf *m5Fixture) {
			if err := os.Link(mf.env.path(StagedVMCTL), mf.env.path(Stage+"/vmctl-link")); err != nil {
				mf.t.Fatal(err)
			}
		}, "hardlinked"},
		{"symlink", func(mf *m5Fixture) {
			p := mf.env.path(StagedVMCTL)
			os.Rename(p, p+".real")
			if err := os.Symlink("vmctl.real", p); err != nil {
				mf.t.Fatal(err)
			}
		}, "refusing symlink"},
		{"directory", func(mf *m5Fixture) {
			os.Remove(mf.env.path(StagedVMCTL))
			mf.dir(StagedVMCTL, 0o500)
		}, "regular file required"},
		{"binary directory 0755", func(mf *m5Fixture) { os.Chmod(mf.env.path(filepath.Dir(StagedVMCTL)), 0o755) }, "is not a root 0700 directory"},
		// The stage itself is r4's state parent: prepareState refuses first.
		{"stage 0750", func(mf *m5Fixture) { os.Chmod(mf.env.path(Stage), 0o750) }, "teardown stage must be a root-owned 0700 directory"},
		{"binary directory owner", func(mf *m5Fixture) { mf.chown(filepath.Dir(StagedVMCTL), NodeUID, 0) }, "is not a root 0700 directory"},
		{"lab root writable", func(mf *m5Fixture) { os.Chmod(mf.env.path(LabRoot), 0o777) }, "staged vmctl ancestor is not root-protected: " + LabRoot},
		// Group-writable is unsafe too, not only other-writable.
		{"lab root group-writable", func(mf *m5Fixture) { os.Chmod(mf.env.path(LabRoot), 0o770) }, "staged vmctl ancestor is not root-protected: " + LabRoot},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mf := newM5Fixture(t)
			c.setup(mf)
			_, _, err := mf.planM5()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v, want %q", err, c.want)
			}
			mf.noManifest()
		})
	}
}

// TestStagedVMCTLApplyRefusesAChange: a staged vmctl changed after plan
// (other bytes, a new inode with the same bytes, another mode, removed)
// refuses apply before step 01 stops anything, and step 03 never runs it.
func TestStagedVMCTLApplyRefusesAChange(t *testing.T) {
	cases := []struct {
		name   string
		change func(mf *m5Fixture)
		want   string
	}{
		{"other bytes", func(mf *m5Fixture) { mf.file(StagedVMCTL, "other vmctl", 0o500) }, "differs from its pin"},
		{"new inode", func(mf *m5Fixture) {
			// Write the same bytes beside the original and rename them
			// over: the original's inode is still allocated when the
			// replacement's is, so the numbers differ on every filesystem.
			// Removing first lets ext4 or XFS (a TMPDIR under the container
			// overlay) hand the freed number straight back, and the same
			// device, inode, owner, mode and bytes are the planned record.
			p := mf.env.path(StagedVMCTL)
			var before, after syscall.Stat_t
			if err := syscall.Lstat(p, &before); err != nil {
				mf.t.Fatal(err)
			}
			raw, _ := os.ReadFile(p)
			mf.file(StagedVMCTL+".new", string(raw), 0o500)
			if err := os.Rename(p+".new", p); err != nil {
				mf.t.Fatal(err)
			}
			if err := syscall.Lstat(p, &after); err != nil {
				mf.t.Fatal(err)
			}
			if after.Ino == before.Ino || after.Dev != before.Dev {
				mf.t.Fatalf("replacement is not a new inode on the same device (%d:%d, was %d:%d)", after.Dev, after.Ino, before.Dev, before.Ino)
			}
		}, "changed since plan"},
		{"mode", func(mf *m5Fixture) { os.Chmod(mf.env.path(StagedVMCTL), 0o555) }, "is not root:root 0500"},
		{"removed", func(mf *m5Fixture) { os.Remove(mf.env.path(StagedVMCTL)) }, "staged vmctl unavailable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mf := newM5Fixture(t)
			sha := mf.mustPlan()
			c.change(mf)
			_, err := mf.apply(sha)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.HasPrefix(err.Error(), stepForwarding+": ") {
				t.Fatalf("apply: %v, want %s: %q", err, stepForwarding, c.want)
			}
			if mf.host.recovers != 0 || len(mf.host.stops) != 0 {
				t.Fatalf("apply changed something: recovers %d stops %v", mf.host.recovers, mf.host.stops)
			}
		})
	}
}

// TestStagedVMCTLStep03RechecksBeforeItRuns: a change between apply's start
// and step 03 (after the node and helper stops) still refuses at step 03,
// before network-recover runs; the rerun after restoring the file goes on.
func TestStagedVMCTLStep03RechecksBeforeItRuns(t *testing.T) {
	mf := newM5Fixture(t)
	sha := mf.mustPlan()
	p := mf.env.path(StagedVMCTL)
	orig, _ := os.ReadFile(p)
	hit := false
	mf.env.Fault = func(point string) error {
		if point == stopStepFor(HelperUnit)+":after-gone" && !hit {
			hit = true
			os.Chmod(p, 0o700)
			os.WriteFile(p, []byte("swapped vmctl"), 0o500)
			os.Chmod(p, 0o500)
		}
		return nil
	}
	_, err := mf.apply(sha)
	if !hit || err == nil || !strings.Contains(err.Error(), "differs from its pin") || !strings.HasPrefix(err.Error(), stepForwarding+": ") {
		t.Fatalf("apply: %v (fault hit %v)", err, hit)
	}
	if mf.host.recovers != 0 {
		t.Fatal("network-recover ran over a swapped vmctl")
	}
	if ok, _, _ := mf.env.readStep(stepForwarding, "intent", sha); ok {
		t.Fatal("step 03 recorded its intent over a swapped vmctl")
	}
	// The same bytes again on the same inode: the planned record holds.
	os.Chmod(p, 0o700)
	os.WriteFile(p, orig, 0o500)
	os.Chmod(p, 0o500)
	mf.env.Fault = nil
	if _, err = mf.apply(sha); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mf.host.recoverBin, []string{StagedVMCTL}) {
		t.Fatalf("step 03 executed %v", mf.host.recoverBin)
	}
}

// TestStagedVMCTLManifestConsistency: apply refuses a manifest whose staged
// vmctl binding is missing or not this binding's.
func TestStagedVMCTLManifestConsistency(t *testing.T) {
	mf := newM5Fixture(t)
	_, m, err := mf.planM5()
	if err != nil {
		t.Fatal(err)
	}
	if !m5ManifestConsistent(m) {
		t.Fatal("the planned manifest is not consistent")
	}
	good := *m.M5.RecoverVMCTL
	for name, edit := range map[string]func(s *StagedVMCTLManifest){
		"path":      func(s *StagedVMCTLManifest) { s.Path = VMCTL },
		"installed": func(s *StagedVMCTLManifest) { s.InstalledSHA256 = strings.Repeat("a", 64) },
		"pin":       func(s *StagedVMCTLManifest) { s.Record.SHA256 = VMCTLSHA256 },
		"no pin":    func(s *StagedVMCTLManifest) { s.Record.SHA256 = "" },
		"mode":      func(s *StagedVMCTLManifest) { s.Record.Mode = 0o555 },
		"kind":      func(s *StagedVMCTLManifest) { s.Record.Kind = "symlink" },
		"empty":     func(s *StagedVMCTLManifest) { s.Record.Size = 0 },
	} {
		s := good
		edit(&s)
		m.M5.RecoverVMCTL = &s
		if m5ManifestConsistent(m) {
			t.Fatalf("%s: a changed staged vmctl binding is consistent", name)
		}
	}
	// Step 03 never executes another path than the bound one, even if a
	// manifest named it.
	for _, p := range []string{VMCTL, Stage + "/teardown-r4/lab-m5-teardown"} {
		s := good
		s.Path = p
		m.M5.RecoverVMCTL = &s
		if exe, _, err := mf.env.recoverVMCTL(m); err == nil || !strings.Contains(err.Error(), "not this binding's") {
			t.Fatalf("step 03 would execute %q (%v)", exe, err)
		}
	}
	m.M5.RecoverVMCTL = &good
	if exe, sha, err := mf.env.recoverVMCTL(m); err != nil || exe != StagedVMCTL || sha != good.Record.SHA256 {
		t.Fatalf("recoverVMCTL %q %q %v", exe, sha, err)
	}
	m.M5.RecoverVMCTL = nil
	if m5ManifestConsistent(m) {
		t.Fatal("a manifest without the staged vmctl is consistent for the W6 binding")
	}
	if _, _, err = mf.env.recoverVMCTL(m); err == nil {
		t.Fatal("step 03 would fall back to the installed vmctl")
	}
}

// TestStagedVMCTLNotTakenByTheRecords: every earlier binding runs the
// installed vmctl at step 03 as before and refuses a staged-vmctl pin.
func TestStagedVMCTLNotTakenByTheRecords(t *testing.T) {
	mf := newM5W5AbandonFixture(t).m5Fixture
	if TakesStagedVMCTL() || StagedVMCTL != "" {
		t.Fatal("the W5 abandon binding takes a staged vmctl")
	}
	mf.vmctlSHA = strings.Repeat("b", 64)
	if _, _, err := mf.env.Plan(context.Background(), PlanOptions{BootID: BootID, Revocation: RevocationRevoked, Database: DatabaseDrop, VMCTLSHA256: mf.vmctlSHA}); err == nil || !strings.Contains(err.Error(), "a staged vmctl is an input of the W6 resume only") {
		t.Fatalf("plan: %v", err)
	}
	mf.noManifest()
	// A record binding's manifest never carries a staged vmctl, and step 03
	// runs the installed one.
	_, m, err := mf.env.Plan(context.Background(), PlanOptions{BootID: BootID, Revocation: RevocationRevoked, Database: DatabaseDrop})
	if err != nil {
		t.Fatalf("record plan: %v", err)
	}
	if m.M5.RecoverVMCTL != nil || !m5ManifestConsistent(m) {
		t.Fatalf("record plan bound a staged vmctl %+v", m.M5.RecoverVMCTL)
	}
	if exe, pin, err := mf.env.recoverVMCTL(m); err != nil || exe != VMCTL || pin != VMCTLSHA256 {
		t.Fatalf("record step 03 vmctl %q %q %v", exe, pin, err)
	}
	m.M5.RecoverVMCTL = &StagedVMCTLManifest{Path: CurrentM5.Stage + "/" + stagedVMCTLName, Record: Record{Kind: "file", Mode: 0o500, Size: 1, SHA256: mf.vmctlSHA}, InstalledSHA256: VMCTLSHA256}
	if m5ManifestConsistent(m) {
		t.Fatal("a record binding's manifest with a staged vmctl is consistent")
	}
	if _, _, err := mf.env.recoverVMCTL(m); err == nil {
		t.Fatal("a record binding would run a staged vmctl")
	}
}
