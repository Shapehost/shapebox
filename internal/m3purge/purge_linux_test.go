//go:build linux

package m3purge

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

func TestPlanApplyRemovesExactlyTheRecordedSecrets(t *testing.T) {
	f := newFixture(t, nil)
	before := f.snapshot()
	sha, p := f.mustPlan()
	if got := removalPaths(p.Removals); !reflect.DeepEqual(got, expectedRemovals) {
		t.Fatalf("removals\n got %v\nwant %v", got, expectedRemovals)
	}
	if len(p.KeptSecretLike) != 0 {
		t.Fatalf("kept secret-like names %v", p.KeptSecretLike)
	}
	// Plan changes nothing outside its own state.
	f.assertOnlyRemoved(before, f.snapshot(), nil)
	for _, r := range p.Removals {
		want := before[r.Anchor][strings.TrimPrefix(r.Path, r.Anchor+"/")]
		if r.Record != want {
			t.Fatalf("removal record for %s is not the archived file's", r.Path)
		}
	}
	rc, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	after := f.snapshot()
	f.assertOnlyRemoved(before, after, expectedRemovals)
	if len(rc.Removed) != len(expectedRemovals) || !rc.RetainedUnchanged || !rc.TeardownStateUnchanged || rc.PlanSHA256 != sha {
		t.Fatalf("receipt %+v", rc)
	}
	for _, r := range rc.Removed {
		if r.AbsentAtResume {
			t.Fatalf("clean run recorded absent-at-resume for %s", r.Path)
		}
	}
	// The retained anchors still hold their own secrets.
	for _, p := range []string{"/etc/.agents-cloud-recovery-m3-20261118/control-plane-configuration/private/server-key.pem",
		"/var/lib/.agents-cloud-recovery-m3-20261118/server-ca/ca-key.pem", "/var/lib/agents-cloud/.recovery-m3-20261118/service-agent/identity.json"} {
		if _, err := os.Lstat(f.p(p)); err != nil {
			t.Fatalf("retained secret touched: %s", p)
		}
	}
	// Directory listings: before has the secret, after does not.
	var priv *DirListing
	for i := range rc.Directories {
		if strings.HasSuffix(rc.Directories[i].Path, "control-plane-configuration/private") {
			priv = &rc.Directories[i]
		}
	}
	if priv == nil {
		t.Fatal("no listing for private/")
	}
	if _, ok := priv.Before["server-key.pem"]; !ok {
		t.Fatal("before listing lacks the secret")
	}
	if _, ok := priv.After["server-key.pem"]; ok {
		t.Fatal("after listing still holds the secret")
	}
	if _, ok := priv.After["server.pem"]; !ok {
		t.Fatal("after listing lost the certificate")
	}
	// Idempotent: a second apply verifies and returns the same receipt.
	again, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if string(canonical(again)) != string(canonical(rc)) {
		t.Fatal("second apply returned a different receipt")
	}
	f.assertOnlyRemoved(after, f.snapshot(), nil)
	// One run: plan refuses existing state.
	if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "one-run") {
		t.Fatalf("second plan: %v", err)
	}
}

func TestPlanInputsMustBeTheReport(t *testing.T) {
	f := newFixture(t, nil)
	if _, _, err := f.env.Plan(context.Background(), PlanOptions{ManifestSHA256: strings.Repeat("b", 64), Anchors: Bound.Anchors}); err == nil {
		t.Fatal("accepted another manifest sha")
	}
	if _, _, err := f.env.Plan(context.Background(), PlanOptions{ManifestSHA256: Bound.ManifestSHA256, Anchors: AnchorsOf(Retained)}); err == nil {
		t.Fatal("accepted the retained anchors")
	}
	if _, _, err := f.env.Plan(context.Background(), PlanOptions{ManifestSHA256: Bound.ManifestSHA256, Anchors: Bound.Anchors[:3]}); err == nil {
		t.Fatal("accepted three anchors")
	}
}

// TestRefusesTheRetainedInstallation: a teardown state for 18 November in
// the purge's input directory is refused even when Bound is (wrongly) set
// to its values, and nothing is removed anywhere.
func TestRefusesTheRetainedInstallation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root required")
	}
	root := t.TempDir()
	os.Chmod(root, 0o755)
	f := &fixture{t: t, env: testEnv(root)}
	for _, p := range []string{"/etc", "/opt", "/var", "/var/lib", m3teardown.DataRoot} {
		f.mk(d(".", 0, 0, 0o755), p)
	}
	b := f.writeArchive(Retained, true, nil)
	f.mk(d(".", 0, 0, 0o700), Stage)
	setBound(t, b)
	before := f.snapshot()
	if _, _, err := f.plan(); err == nil {
		t.Fatal("plan accepted the 18 November teardown")
	}
	f.assertOnlyRemoved(before, f.snapshot(), nil)
}

func TestRefusesAReceiptPointingAtRetainedAnchors(t *testing.T) {
	f := newFixture(t, nil)
	var rc m3teardown.Receipt
	b, _, _ := f.env.readTeardown(teardownReceipt)
	json.Unmarshal(b, &rc)
	rc.Archived[9].Target = strings.Replace(rc.Archived[9].Target, Installation, Retained, 1)
	rc.Anchors[0] = AnchorsOf(Retained)[0]
	os.Remove(f.p(TeardownState + "/" + teardownReceipt))
	f.writeRecord(TeardownState+"/"+teardownReceipt, rc)
	if _, _, err := f.plan(); err == nil {
		t.Fatal("accepted a receipt naming a retained anchor")
	}
}

// tamper cases, each applied before plan (plan must refuse) and between plan
// and apply (apply must refuse); nothing is ever removed.
var tamperCases = []struct {
	name string
	do   func(f *fixture)
}{
	{"secret rewritten in place", func(f *fixture) {
		os.WriteFile(f.p(expectedRemovals[6]), []byte("leaf kez"), 0o600)
	}},
	{"secret replaced by a symlink", func(f *fixture) {
		os.Remove(f.p(expectedRemovals[5]))
		os.Symlink("/etc/shadow", f.p(expectedRemovals[5]))
	}},
	{"secret hardlinked", func(f *fixture) {
		os.Link(f.p(expectedRemovals[7]), f.p("/var/lib/.agents-cloud-recovery-m3-20261119/server-ca/copy"))
	}},
	{"secret replaced by an equal copy", func(f *fixture) { f.replaceWithCopy(expectedRemovals[3], cpID) }},
	{"secret mode widened", func(f *fixture) { os.Chmod(f.p(expectedRemovals[0]), 0o644) }},
	{"secret owner changed", func(f *fixture) { os.Chown(f.p(expectedRemovals[9]), 0, 0) }},
	{"unexpected file in a target", func(f *fixture) {
		os.WriteFile(f.p("/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/extra"), []byte("x"), 0o600)
	}},
	{"unexpected file in an anchor", func(f *fixture) {
		os.WriteFile(f.p("/opt/.agents-cloud-recovery-m3-20261119/stray"), []byte("x"), 0o600)
	}},
	{"evidence changed", func(f *fixture) {
		os.WriteFile(f.p("/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/server-ca.pem"), []byte("other ca"), 0o644)
	}},
	{"evidence removed", func(f *fixture) {
		os.Remove(f.p("/var/lib/.agents-cloud-recovery-m3-20261119/install-journal/journal.jsonl"))
	}},
	{"anchor owner record changed", func(f *fixture) {
		p := f.p("/var/lib/agents-cloud/.recovery-m3-20261119/owner.json")
		os.WriteFile(p, []byte(`{"archive_id":"m3-20261118"}`+"\n"), 0o600)
	}},
	{"anchor mode widened", func(f *fixture) { os.Chmod(f.p("/etc/.agents-cloud-recovery-m3-20261119"), 0o755) }},
	{"anchor directory replaced by a symlink", func(f *fixture) {
		a := f.p("/var/lib/.agents-cloud-recovery-m3-20261119")
		os.Rename(a, a+".moved")
		os.Symlink(a+".moved", a)
	}},
	{"retained anchor changed", func(f *fixture) {
		os.Remove(f.p("/etc/.agents-cloud-recovery-m3-20261118/control-plane-configuration/private/server-key.pem"))
	}},
	{"teardown receipt changed", func(f *fixture) {
		p := f.p(TeardownState + "/" + teardownReceipt)
		b, _ := os.ReadFile(p)
		os.WriteFile(p, []byte(strings.Replace(string(b), `"listener_absent":true`, `"listener_absent":false`, 1)), 0o600)
	}},
	{"teardown manifest changed", func(f *fixture) {
		p := f.p(TeardownState + "/" + teardownManifest)
		b, _ := os.ReadFile(p)
		os.WriteFile(p, append(b[:len(b)-1], ' ', '\n'), 0o600)
	}},
	{"teardown settled record changed", func(f *fixture) {
		p := f.p(TeardownState + "/" + teardownSettledStep)
		b, _ := os.ReadFile(p)
		os.WriteFile(p, []byte(strings.Replace(string(b), `"mode":384`, `"mode":256`, 1)), 0o600)
	}},
	{"teardown running", nil}, // an exclusive flock held by another process (see exclusiveLock)
	{"secret held open", func(f *fixture) { f.held = append(f.held, f.p(expectedRemovals[8])) }},
	{"mount under an anchor", func(f *fixture) {
		f.env.Mounts = func() ([]string, error) { return []string{"/", f.p(AnchorsOf(Installation)[2] + "/server-ca")}, nil }
	}},
	{"other filesystem type", func(f *fixture) {
		f.env.FSType = func(string) (int64, error) { return 0x794c7630, nil } // overlayfs
	}},
	{"wrong host", func(f *fixture) {
		f.env.Identity = func() (Identity, error) { return Identity{"other", m3teardown.VMUUID, "b"}, nil }
	}},
}

// hold keeps files open (flocked for the teardown lock) in a child process.
func (f *fixture) hold() func() {
	if len(f.held) == 0 {
		return func() {}
	}
	script := ""
	for i, p := range f.held {
		script += fmt.Sprintf("exec %d<'%s'; flock -s %d; ", i+3, p, i+3)
	}
	cmd := exec.Command("sh", "-c", script+"echo ready; sleep 60")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		f.t.Fatal(err)
	}
	buf := make([]byte, 6)
	out.Read(buf)
	return func() { cmd.Process.Kill(); cmd.Wait() }
}

func TestTamperingBeforePlanRefuses(t *testing.T) {
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			if tc.name == "teardown running" {
				stop := exclusiveLock(t, f.p(TeardownState+"/"+teardownLock))
				defer stop()
			} else if tc.name == "retained anchor changed" {
				t.Skip("plan records the retained anchors; a change is only observable after plan")
			} else {
				tc.do(f)
			}
			defer f.hold()()
			before := f.snapshotLoose()
			if _, _, err := f.plan(); err == nil {
				t.Fatal("plan accepted a tampered archive")
			}
			if after := f.snapshotLoose(); !reflect.DeepEqual(before, after) {
				t.Fatal("refused plan changed the archive")
			}
			for _, p := range expectedRemovals {
				if _, err := os.Lstat(f.p(p)); err != nil && !strings.Contains(tc.name, "symlink") {
					t.Fatalf("refused plan removed %s", p)
				}
			}
		})
	}
}

func TestTamperingBetweenPlanAndApplyRefuses(t *testing.T) {
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			sha, _ := f.mustPlan()
			if tc.name == "teardown running" {
				stop := exclusiveLock(t, f.p(TeardownState+"/"+teardownLock))
				defer stop()
			} else {
				tc.do(f)
			}
			defer f.hold()()
			if _, err := f.apply(sha); err == nil {
				t.Fatal("apply accepted a tampered archive")
			}
			// Nothing was removed: every secret (or what replaced it) is present.
			for _, p := range expectedRemovals {
				if _, err := os.Lstat(f.p(p)); err != nil && !strings.Contains(tc.name, "anchor directory") {
					t.Fatalf("refused apply removed %s", p)
				}
			}
			if ok, _ := exists(f.p(stepFile(0, "done"))); ok {
				t.Fatal("refused apply recorded a completion")
			}
		})
	}
}

func exclusiveLock(t *testing.T, p string) func() {
	cmd := exec.Command("sh", "-c", fmt.Sprintf("exec 3<'%s'; flock -x 3; echo ready; sleep 60", p))
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	out.Read(buf)
	return func() { cmd.Process.Kill(); cmd.Wait() }
}

// snapshotLoose lists every path under the root with its lstat identity
// (it tolerates the symlinks and hardlinks the tamper cases create).
func (f *fixture) snapshotLoose() map[string]string {
	out := map[string]string{}
	filepathWalk(f.env.Root, func(p string, fi os.FileInfo) {
		if strings.Contains(p, "/m3-purge-20261119") {
			return
		}
		st := fi.Sys().(*syscall.Stat_t)
		out[p] = fmt.Sprintf("%v %d %d %d %d:%d %v %v", fi.Mode(), fi.Size(), st.Ino, st.Nlink, st.Uid, st.Gid, st.Mtim, st.Ctim)
	})
	return out
}

func TestTamperedPlanRefuses(t *testing.T) {
	f := newFixture(t, nil)
	_, p := f.mustPlan()
	// Add a non-secret archived file to the removals and re-hash the plan:
	// apply re-derives the removals from the teardown records and refuses.
	cert := "/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/server.pem"
	inv := p.Before["/etc/.agents-cloud-recovery-m3-20261119"]
	p.Removals = append(p.Removals, Removal{Index: len(p.Removals), Class: "server-tls-key", Source: m3teardown.CPEtc, Anchor: "/etc/.agents-cloud-recovery-m3-20261119",
		Target: "/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration", Rel: "private/server.pem", Path: cert, Owner: OwnerCP,
		Record: inv["control-plane-configuration/private/server.pem"]})
	os.Remove(f.p(StateDir + "/" + planName))
	sha := f.writeRecord(StateDir+"/"+planName, p)
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "differs from what the teardown records") {
		t.Fatalf("apply of a widened plan: %v", err)
	}
	if _, err := os.Lstat(f.p(cert)); err != nil {
		t.Fatal("certificate removed")
	}
	// An unreviewed plan sha is refused before anything is read.
	if _, err := f.apply(strings.Repeat("c", 64)); err == nil {
		t.Fatal("accepted an unreviewed plan sha")
	}
}

func TestOptionalAndPatternSecrets(t *testing.T) {
	f := newFixture(t, func(sh map[string][]node) {
		sh[m3teardown.NodeState] = append(sh[m3teardown.NodeState], fl(".identity-12345", nodeID, nodeID, 0o600, "tmp key"),
			fl("certificate-recovery.json", nodeID, nodeID, 0o600, "pending"), fl("private-key.bak", nodeID, nodeID, 0o600, "unknown"),
			fl("certificate-recovery-"+strings.Repeat("A", 64)+".json", nodeID, nodeID, 0o600, "upper"))
		sh[m3teardown.ConfigRoot] = append(sh[m3teardown.ConfigRoot], fl("publication-credentials.json", 0, 0, 0o600, "creds"))
	})
	_, p := f.mustPlan()
	got := map[string]string{}
	for _, r := range p.Removals {
		got[r.Path] = r.Class
	}
	sa := "/var/lib/agents-cloud/.recovery-m3-20261119/service-agent/"
	for path, class := range map[string]string{
		sa + ".identity-12345": "node-identity", sa + "certificate-recovery.json": "node-certificate-recovery",
		"/etc/.agents-cloud-recovery-m3-20261119/services-configuration/publication-credentials.json": "publication-credentials",
	} {
		if got[path] != class {
			t.Fatalf("%s classified %q", path, got[path])
		}
	}
	for _, kept := range []string{sa + "private-key.bak", sa + "certificate-recovery-" + strings.Repeat("A", 64) + ".json"} {
		if _, ok := got[kept]; ok {
			t.Fatalf("removal outside the allowlist: %s", kept)
		}
	}
	if !reflect.DeepEqual(p.KeptSecretLike, []string{sa + "private-key.bak"}) {
		t.Fatalf("kept secret-like %v", p.KeptSecretLike)
	}
	if len(p.Removals) != len(expectedRemovals)+3 {
		t.Fatalf("%d removals", len(p.Removals))
	}
}

func TestRequiredSecretMissingRefuses(t *testing.T) {
	f := newFixture(t, func(sh map[string][]node) {
		var keep []node
		for _, n := range sh[m3teardown.NodeState] {
			if n.rel != "identity.json" {
				keep = append(keep, n)
			}
		}
		sh[m3teardown.NodeState] = keep
	})
	if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "required secret") {
		t.Fatalf("plan without the node identity: %v", err)
	}
}

func TestMidApplyTamperStopsAtThatFile(t *testing.T) {
	f := newFixture(t, nil)
	sha, _ := f.mustPlan()
	f.env.Fault = func(point string) error {
		if point == "after-sync:2" {
			os.WriteFile(f.p(expectedRemovals[4]), []byte("changed"), 0o600)
		}
		return nil
	}
	if _, err := f.apply(sha); err == nil {
		t.Fatal("apply removed a changed file")
	}
	for i, p := range expectedRemovals {
		_, err := os.Lstat(f.p(p))
		if (i <= 3) != os.IsNotExist(err) {
			t.Fatalf("after refusal %s: %v", p, err)
		}
	}
	f.env.Fault = nil
	if _, err := f.apply(sha); err == nil {
		t.Fatal("resume removed a changed file")
	}
}

// TestCrashResume interrupts apply at every fault point of several removals
// and requires the resumed run to reach exactly the clean result.
func TestCrashResume(t *testing.T) {
	clean := newFixture(t, nil)
	csha, _ := clean.mustPlan()
	cleanBefore := clean.snapshot()
	want, err := clean.apply(csha)
	if err != nil {
		t.Fatal(err)
	}
	clean.assertOnlyRemoved(cleanBefore, clean.snapshot(), expectedRemovals)
	points := []string{"after-intent", "before-unlink", "after-unlink", "after-sync"}
	for _, idx := range []int{0, 4, 9} {
		for _, pt := range points {
			t.Run(fmt.Sprintf("%s:%d", pt, idx), func(t *testing.T) {
				f := newFixture(t, nil)
				sha, _ := f.mustPlan()
				before := f.snapshot()
				point := fmt.Sprintf("%s:%d", pt, idx)
				f.env.Fault = func(p string) error {
					if p == point {
						return errCrash
					}
					return nil
				}
				if _, err := f.apply(sha); err == nil {
					t.Fatal("fault did not interrupt")
				}
				// Nothing beyond the interrupted removal is gone.
				for i, p := range expectedRemovals {
					_, err := os.Lstat(f.p(p))
					gone := os.IsNotExist(err)
					expectGone := i < idx || (i == idx && (pt == "after-unlink" || pt == "after-sync"))
					if gone != expectGone {
						t.Fatalf("%s after crash: gone=%v", p, gone)
					}
				}
				f.env.Fault = nil
				rc, err := f.apply(sha)
				if err != nil {
					t.Fatal(err)
				}
				f.assertOnlyRemoved(before, f.snapshot(), expectedRemovals)
				for _, r := range rc.Removed {
					wantAbsent := r.Index == idx && (pt == "after-unlink" || pt == "after-sync")
					if r.AbsentAtResume != wantAbsent {
						t.Fatalf("removal %d absent_at_resume %v", r.Index, r.AbsentAtResume)
					}
				}
				if len(rc.Removed) != len(want.Removed) || rc.KeptPaths != want.KeptPaths {
					t.Fatalf("resumed receipt differs: %d/%d removed, %d/%d kept", len(rc.Removed), len(want.Removed), rc.KeptPaths, want.KeptPaths)
				}
			})
		}
	}
	t.Run("before-receipt", func(t *testing.T) {
		f := newFixture(t, nil)
		sha, _ := f.mustPlan()
		f.env.Fault = func(p string) error {
			if p == "before-receipt" {
				return errCrash
			}
			return nil
		}
		if _, err := f.apply(sha); err == nil {
			t.Fatal("fault did not interrupt")
		}
		f.env.Fault = nil
		if _, err := f.apply(sha); err != nil {
			t.Fatal(err)
		}
	})
}

func TestResumeRefusesAReplacedFileAfterIntent(t *testing.T) {
	f := newFixture(t, nil)
	sha, _ := f.mustPlan()
	f.env.Fault = func(p string) error {
		if p == "after-intent:1" {
			return errCrash
		}
		return nil
	}
	f.apply(sha)
	f.env.Fault = nil
	// The intent's file is swapped for another inode with the same bytes.
	p := f.p(expectedRemovals[1])
	f.replaceWithCopy(expectedRemovals[1], 0)
	if _, err := f.apply(sha); err == nil {
		t.Fatal("resume removed a replaced file")
	}
	if _, err := os.Lstat(p); err != nil {
		t.Fatal("replacement removed")
	}
}

func TestTornJournalRecordRefuses(t *testing.T) {
	f := newFixture(t, nil)
	sha, _ := f.mustPlan()
	f.env.Fault = func(p string) error {
		if p == "after-sync:0" {
			return errCrash
		}
		return nil
	}
	f.apply(sha)
	f.env.Fault = nil
	os.WriteFile(f.p(stepFile(0, "done")), []byte(`{"plan_sha256":`), 0o600)
	if _, err := f.apply(sha); err == nil {
		t.Fatal("accepted a torn journal record")
	}
	if _, err := os.Lstat(f.p(expectedRemovals[1])); err != nil {
		t.Fatal("removal continued past a torn record")
	}
}

func TestUnexpectedJournalEntryRefuses(t *testing.T) {
	f := newFixture(t, nil)
	sha, _ := f.mustPlan()
	os.Mkdir(f.p(StateDir+"/"+stepsDirName), 0o700)
	os.WriteFile(f.p(StateDir+"/"+stepsDirName+"/999.done.json"), []byte("{}\n"), 0o600)
	if _, err := f.apply(sha); err == nil {
		t.Fatal("accepted an unexpected journal entry")
	}
	// A completion without an intent is refused too.
	os.Remove(f.p(StateDir + "/" + stepsDirName + "/999.done.json"))
	p, err := f.env.loadPlan(sha)
	if err != nil {
		t.Fatal(err)
	}
	r := p.Removals[0]
	f.writeRecord(stepFile(0, "done"), stepRecord{PlanSHA256: sha, Index: 0, Path: r.Path, Class: r.Class, Record: r.Record, Removed: true})
	if _, err := f.apply(sha); err == nil {
		t.Fatal("accepted a completion without intent")
	}
	if _, err := os.Lstat(f.p(expectedRemovals[0])); err != nil {
		t.Fatal("removed despite a bad journal")
	}
}

func filepathWalk(root string, fn func(string, os.FileInfo)) {
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err == nil {
			fn(p, fi)
		}
		return nil
	})
}

// replaceWithCopy replaces a file by a new inode with the same bytes, owner
// and mode (created before the old one is unlinked, so the inode differs).
func (f *fixture) replaceWithCopy(logical string, uid int) {
	p := f.p(logical)
	b, err := os.ReadFile(p)
	if err != nil {
		f.t.Fatal(err)
	}
	os.WriteFile(p+".new", b, 0o600)
	os.Chmod(p+".new", 0o600)
	os.Chown(p+".new", uid, uid)
	if err = os.Rename(p+".new", p); err != nil {
		f.t.Fatal(err)
	}
}
