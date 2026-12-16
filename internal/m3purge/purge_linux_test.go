//go:build linux

package m3purge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/m3teardown"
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
		// The second name is outside every anchor: only the link count shows it.
		os.Link(f.p(expectedRemovals[7]), f.p("/hardlink-copy"))
	}},
	{"secret replaced by an equal copy", func(f *fixture) { f.replaceWithCopy(expectedRemovals[3], cpID) }},
	{"secret mode widened", func(f *fixture) { os.Chmod(f.p(expectedRemovals[0]), 0o644) }},
	{"secret deleted by someone else", func(f *fixture) { os.Remove(f.p(expectedRemovals[2])) }},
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
	{"teardown database dump changed", func(f *fixture) {
		p := f.p(TeardownState + "/" + teardownDump)
		os.Chmod(p, 0o600)
		os.WriteFile(p, []byte("PGDMQ"), 0o600)
		os.Chmod(p, 0o400)
	}},
	{"teardown database dump removed", func(f *fixture) { os.Remove(f.p(TeardownState + "/" + teardownDump)) }},
	{"teardown state gained a file", func(f *fixture) {
		os.WriteFile(f.p(TeardownState+"/steps/99-extra.json"), []byte("{}\n"), 0o600)
	}},
	{"teardown running", nil}, // an exclusive flock held by another process (see exclusiveLock)
	{"secret held open", func(f *fixture) { f.held = append(f.held, f.p(expectedRemovals[8])) }},
	{"mount under an anchor", func(f *fixture) {
		f.env.Mounts = func() ([]string, error) { return []string{"/", f.p(AnchorsOf(Installation)[2] + "/server-ca")}, nil }
	}},
	{"mount under the teardown state", func(f *fixture) {
		f.env.Mounts = func() ([]string, error) { return []string{"/", f.p(TeardownState + "/steps")}, nil }
	}},
	{"mount under the purge stage", func(f *fixture) {
		f.env.Mounts = func() ([]string, error) { return []string{"/", f.p(Stage + "/state")}, nil }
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
			} else if tc.name == "retained anchor changed" || tc.name == "teardown state gained a file" {
				t.Skip("plan records the retained anchors and the teardown state; a change is only observable after plan")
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
				if _, err := os.Lstat(f.p(p)); err != nil && !strings.Contains(tc.name, "symlink") && tc.name != "secret deleted by someone else" {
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
				if _, err := os.Lstat(f.p(p)); err != nil && !strings.Contains(tc.name, "anchor directory") && !(tc.name == "secret deleted by someone else" && p == expectedRemovals[2]) {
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
	// A plan whose reviewed kept-secret-like list hides a name is refused too.
	_, p = f.mustPlanAgain()
	p.KeptSecretLike = []string{"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/hidden.key"}
	os.Remove(f.p(StateDir + "/" + planName))
	sha = f.writeRecord(StateDir+"/"+planName, p)
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "differs from what the teardown records") {
		t.Fatalf("apply of a plan with an edited kept list: %v", err)
	}
	if ok, _ := exists(f.p(StateDir + "/" + stepsDirName + "/000.intent.json")); ok {
		t.Fatal("intent written for an edited plan")
	}
}

// mustPlanAgain clears a refused plan's state and plans again.
func (f *fixture) mustPlanAgain() (string, *Plan) {
	f.t.Helper()
	os.RemoveAll(f.p(StateDir))
	return f.mustPlan()
}

func TestOptionalAndPatternSecrets(t *testing.T) {
	f := newFixture(t, func(sh map[string][]node) {
		sh[m3teardown.NodeState] = append(sh[m3teardown.NodeState], fl(".identity-12345", nodeID, nodeID, 0o600, "tmp key"),
			fl("certificate-recovery.json", nodeID, nodeID, 0o600, "pending"), fl("private-key.bak", nodeID, nodeID, 0o600, "unknown"),
			fl(".certificate-recovery-678", nodeID, nodeID, 0o600, "tmp recovery"),
			fl("certificate-recovery-"+strings.Repeat("A", 64)+".json", nodeID, nodeID, 0o600, "upper"))
		sh[m3teardown.ConfigRoot] = append(sh[m3teardown.ConfigRoot], fl("publication-credentials.json", 0, 0, 0o600, "creds"),
			fl("old-ticket", 0, 0, 0o600, "not the ticket"))
	})
	_, p := f.mustPlan()
	got := map[string]string{}
	for _, r := range p.Removals {
		got[r.Path] = r.Class
	}
	sa := "/var/lib/agents-cloud/.recovery-m3-20261119/service-agent/"
	for path, class := range map[string]string{
		sa + ".identity-12345": "node-identity", sa + "certificate-recovery.json": "node-certificate-recovery",
		sa + ".certificate-recovery-678": "node-certificate-recovery",
		"/etc/.agents-cloud-recovery-m3-20261119/services-configuration/publication-credentials.json": "publication-credentials",
	} {
		if got[path] != class {
			t.Fatalf("%s classified %q", path, got[path])
		}
	}
	for _, kept := range []string{sa + "private-key.bak", "/etc/.agents-cloud-recovery-m3-20261119/services-configuration/old-ticket", sa + "certificate-recovery-" + strings.Repeat("A", 64) + ".json"} {
		if _, ok := got[kept]; ok {
			t.Fatalf("removal outside the allowlist: %s", kept)
		}
	}
	if !reflect.DeepEqual(p.KeptSecretLike, []string{"/etc/.agents-cloud-recovery-m3-20261119/services-configuration/old-ticket", sa + "private-key.bak"}) {
		t.Fatalf("kept secret-like %v", p.KeptSecretLike)
	}
	if len(p.Removals) != len(expectedRemovals)+4 {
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
				sha, plan := f.mustPlan()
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
				// The unlinked file's inode stays allocated through the
				// fixture's keeper, so the resume's holder check cannot meet
				// another process's file that reused its number (TST-147).
				if pt == "after-unlink" || pt == "after-sync" {
					kept := 0
					for _, r := range plan.Removals {
						if r.Index == idx {
							f.assertKept(r)
							kept++
						}
					}
					if kept != 1 {
						t.Fatalf("plan has %d removals with index %d", kept, idx)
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

func TestMountGuardLiteralWhitespace(t *testing.T) {
	point := Stage + "/state\u00a0copy"
	line := "15 9 8:1 /bind\u00a0root " + point + " rw - xfs /dev/test rw\n"
	e := &Env{Root: "/", Mounts: func() ([]string, error) {
		return m3teardown.ReadMountPoints(strings.NewReader(line))
	}}
	if err := e.checkMounts(); err == nil || err.Error() != "refusing mount at "+point {
		t.Fatalf("nested mount missing from guard: %v", err)
	}
}

// TestProductionAdapters exercises the real host adapters in the container.
func TestProductionAdapters(t *testing.T) {
	mounts, err := mountPoints()
	if err != nil {
		t.Fatal(err)
	}
	root := false
	for _, m := range mounts {
		root = root || m == "/"
	}
	if !root {
		t.Fatalf("mount table lacks /: %v", mounts)
	}
	if ty, err := fsType("/"); err != nil || ty == 0 {
		t.Fatalf("statfs: %x %v", ty, err)
	}
	dir := t.TempDir()
	p := dir + "/held"
	os.WriteFile(p, []byte("x"), 0o600)
	var st syscall.Stat_t
	syscall.Stat(p, &st)
	if pids, err := openHolders(uint64(st.Dev), st.Ino); err != nil || len(pids) != 0 {
		t.Fatalf("holders of an unopened file: %v %v", pids, err)
	}
	for _, how := range []string{"exec 3<'%s'"} {
		cmd := exec.Command("sh", "-c", fmt.Sprintf(how+"; echo ready; exec sleep 60", p))
		out, _ := cmd.StdoutPipe()
		cmd.Start()
		buf := make([]byte, 6)
		out.Read(buf)
		pids, err := openHolders(uint64(st.Dev), st.Ino)
		cmd.Process.Kill()
		cmd.Wait()
		if err != nil || len(pids) != 1 || pids[0] != cmd.Process.Pid {
			t.Fatalf("holder not found: %v %v", pids, err)
		}
	}
	// A mapping without a descriptor is found through /proc/<pid>/maps.
	f, _ := os.Open(p)
	data, err := syscall.Mmap(int(f.Fd()), 0, 1, syscall.PROT_READ, syscall.MAP_SHARED)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	pids, err := openHolders(uint64(st.Dev), st.Ino)
	syscall.Munmap(data)
	if err != nil || len(pids) != 1 || pids[0] != os.Getpid() {
		t.Fatalf("mapping holder not found: %v %v", pids, err)
	}
}

// rewriteTeardown changes the teardown's manifest and receipt and re-binds
// everything that names the manifest (receipt, step records, owner records,
// Bound), so that only the change itself can be refused.
func (f *fixture) rewriteTeardown(mm func(*m3teardown.Manifest), rm func(*m3teardown.Receipt)) {
	f.t.Helper()
	read := func(name string, v any) {
		b, err := os.ReadFile(f.p(TeardownState + "/" + name))
		if err != nil || json.Unmarshal(b, v) != nil {
			f.t.Fatal(name, err)
		}
	}
	var m m3teardown.Manifest
	read(teardownManifest, &m)
	if mm != nil {
		mm(&m)
	}
	sha := f.writeRecord(TeardownState+"/"+teardownManifest, m)
	var rc m3teardown.Receipt
	read(teardownReceipt, &rc)
	rc.ManifestSHA256 = sha
	if rm != nil {
		rm(&rc)
	}
	f.writeRecord(TeardownState+"/"+teardownReceipt, rc)
	for _, n := range []string{teardownSettledStep, teardownForwardStep} {
		var st teardownStep
		read(n, &st)
		st.ManifestSHA256 = sha
		f.writeRecord(TeardownState+"/"+n, st)
	}
	for _, a := range AnchorsOf(Installation) {
		f.writeRecord(a+"/"+teardownAnchorOwner, map[string]string{"archive_id": Installation, "manifest_sha256": sha})
	}
	Bound.ManifestSHA256 = sha
}

func TestTeardownRecordBindings(t *testing.T) {
	t.Run("rewritten unchanged is accepted", func(t *testing.T) {
		f := newFixture(t, nil)
		f.rewriteTeardown(nil, nil)
		f.mustPlan()
	})
	for name, change := range map[string]func(f *fixture){
		"manifest is not the reviewed one": func(f *fixture) { Bound.ManifestSHA256 = strings.Repeat("d", 64) },
		"manifest installation": func(f *fixture) {
			f.rewriteTeardown(func(m *m3teardown.Manifest) { m.Installation = Retained }, nil)
		},
		"receipt installation": func(f *fixture) {
			f.rewriteTeardown(nil, func(rc *m3teardown.Receipt) { rc.Installation = Retained })
		},
		"receipt inventory digest": func(f *fixture) {
			f.rewriteTeardown(nil, func(rc *m3teardown.Receipt) { rc.Archived[9].InventorySHA256 = strings.Repeat("e", 64) })
		},
		"receipt not completed": func(f *fixture) {
			f.rewriteTeardown(nil, func(rc *m3teardown.Receipt) { rc.InstallPathsAbsent = false })
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, nil)
			change(f)
			if _, _, err := f.plan(); err == nil {
				t.Fatal("plan accepted")
			}
		})
	}
}

func TestRecordedSecretOwnerAndModeRefuse(t *testing.T) {
	for name, extra := range map[string]func(map[string][]node){
		"node identity owned by root": func(sh map[string][]node) {
			for i, n := range sh[m3teardown.NodeState] {
				if n.rel == "identity.json" {
					sh[m3teardown.NodeState][i].uid, sh[m3teardown.NodeState][i].gid = 0, 0
				}
			}
		},
		"ticket group-readable": func(sh map[string][]node) {
			for i, n := range sh[m3teardown.ConfigRoot] {
				if n.rel == "ticket" {
					sh[m3teardown.ConfigRoot][i].mode = 0o640
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, extra)
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "owner-only file") {
				t.Fatalf("plan: %v", err)
			}
		})
	}
}

// TestInventoryRefuses: the walker itself refuses what the teardown's
// inventory refused, independently of the comparison with its records.
func TestInventoryRefuses(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root required")
	}
	for name, mk := range map[string]func(dir string) error{
		"symlink child": func(dir string) error { return os.Symlink("/etc", dir+"/l") },
		"hardlink":      func(dir string) error { os.WriteFile(dir+"/a", nil, 0o600); return os.Link(dir+"/a", dir+"/../b") },
		"fifo":          func(dir string) error { return syscall.Mkfifo(dir+"/p", 0o600) },
		"setuid file": func(dir string) error {
			os.WriteFile(dir+"/s", nil, 0o600)
			return os.Chmod(dir+"/s", os.ModeSetuid|0o700)
		},
		"nested mount": func(dir string) error {
			os.Mkdir(dir+"/m", 0o700)
			return syscall.Mount("tmpfs", dir+"/m", "tmpfs", 0, "size=1m,mode=0700")
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			e := testEnv(root)
			os.MkdirAll(root+"/x/tree", 0o700)
			if err := mk(root + "/x/tree"); err != nil {
				if name == "nested mount" && errors.Is(err, syscall.EPERM) {
					// A root without CAP_SYS_ADMIN (an unprivileged container,
					// such as the lab-host runner) cannot mount; the M5 purge
					// tool's copy of this fixture skips the same way.
					t.Skipf("nested mount not testable here: %v", err)
				}
				t.Fatal(err)
			}
			defer syscall.Unmount(root+"/x/tree/m", 0)
			if _, err := e.inventory("/x/tree"); err == nil {
				t.Fatal("inventory accepted it")
			}
		})
	}
}

// TestMidApplyChangesRefuse changes a later file (or a kept one) while apply
// runs, after its whole-archive check, and requires the per-file and final
// checks to refuse.
func TestMidApplyChangesRefuse(t *testing.T) {
	cases := []struct {
		name, point string
		do          func(f *fixture)
		check       func(t *testing.T, f *fixture)
	}{
		{"later secret chmod", "after-sync:2", func(f *fixture) { os.Chmod(f.p(expectedRemovals[3]), 0o400) }, func(t *testing.T, f *fixture) {
			if ok, _ := exists(f.p(stepFile(3, "intent"))); ok {
				t.Fatal("intent written for a file that is not the recorded one")
			}
		}},
		{"later secret deleted", "after-sync:2", func(f *fixture) { os.Remove(f.p(expectedRemovals[3])) }, nil},
		{"secret opened after the pre-flight holder check", "after-intent:3", func(f *fixture) {
			f.held = append(f.held, f.p(expectedRemovals[3]))
			f.t.Cleanup(f.hold())
		}, func(t *testing.T, f *fixture) {
			if _, err := os.Lstat(f.p(expectedRemovals[3])); err != nil {
				t.Fatal("a held file was removed")
			}
			if ok, _ := exists(f.p(stepFile(3, "done"))); ok {
				t.Fatal("completion recorded for a held file")
			}
		}},
		{"teardown dump changed during the purge", "after-sync:4", func(f *fixture) {
			p := f.p(TeardownState + "/" + teardownDump)
			os.Chmod(p, 0o600)
			os.WriteFile(p, []byte("PGDMQ"), 0o600)
			os.Chmod(p, 0o400)
		}, func(t *testing.T, f *fixture) {
			if ok, _ := exists(f.p(StateDir + "/" + receiptName)); ok {
				t.Fatal("receipt written")
			}
		}},
		{"retained anchor changed during the purge", "after-sync:4", func(f *fixture) {
			os.WriteFile(f.p("/etc/.agents-cloud-recovery-m3-20261118/control-plane-configuration/server-ca.pem"), []byte("other"), 0o644)
		}, func(t *testing.T, f *fixture) {
			if ok, _ := exists(f.p(StateDir + "/" + receiptName)); ok {
				t.Fatal("receipt written")
			}
		}},
		{"kept file changed before the receipt", "before-receipt", func(f *fixture) {
			os.WriteFile(f.p("/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/server-ca.pem"), []byte("other"), 0o644)
		}, func(t *testing.T, f *fixture) {
			if ok, _ := exists(f.p(StateDir + "/" + receiptName)); ok {
				t.Fatal("receipt written")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			sha, _ := f.mustPlan()
			f.env.Fault = func(p string) error {
				if p == tc.point {
					tc.do(f)
				}
				return nil
			}
			if _, err := f.apply(sha); err == nil {
				t.Fatal("apply accepted a change made while it ran")
			}
			if tc.check != nil {
				tc.check(t, f)
			}
		})
	}
}

func TestCompletionWithoutIntentRefuses(t *testing.T) {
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
	p, _ := f.env.loadPlan(sha)
	r := p.Removals[0]
	os.Remove(f.p(stepFile(0, "intent")))
	f.writeRecord(stepFile(0, "done"), stepRecord{PlanSHA256: sha, Index: 0, Path: r.Path, Class: r.Class, Record: r.Record, Removed: true})
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "without intent") {
		t.Fatalf("apply: %v", err)
	}
}

func TestChangedReceiptRefuses(t *testing.T) {
	f := newFixture(t, nil)
	sha, _ := f.mustPlan()
	rc, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	rc.KeptPaths++
	os.Remove(f.p(StateDir + "/" + receiptName))
	f.writeRecord(StateDir+"/"+receiptName, rc)
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "receipt differs") {
		t.Fatalf("apply over a changed receipt: %v", err)
	}
}
