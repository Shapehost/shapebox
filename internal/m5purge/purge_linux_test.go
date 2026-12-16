//go:build linux

package m5purge

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

var modes = []struct {
	name string
	mode fixtureMode
}{{"abandon", modeAbandon}, {"abandon-w5", modeW5}, {"success", modeSuccess}, {"cold-loss", modeColdLoss}, {"abandon-w5ppp", modeW5ppp}}

// labCopyCase reports whether a tamper case acts on the lab filesystem copy
// or its settled tree, which the accept-loss route does not have (its own
// cases are in purge_mc_linux_test.go).
func labCopyCase(name string) bool {
	return strings.HasPrefix(name, "lab ") || strings.HasSuffix(name, "the lab copy") || name == "teardown settled record changed"
}

func TestPlanApplyRemovesExactlyTheRecordedSecrets(t *testing.T) {
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			f := newFixtureMode(t, md.mode)
			want := expected(f.in)
			before := f.snapshot()
			sha, p := f.mustPlan()
			if got := removalPaths(p.Removals); !reflect.DeepEqual(got, want) {
				t.Fatalf("removals\n got %v\nwant %v", got, want)
			}
			loss := md.mode == modeColdLoss
			wantKept := []string{f.secret("service-agent/identity.json.bak")}
			if loss {
				wantKept = []string{}
			}
			if !reflect.DeepEqual(p.KeptSecretLike, wantKept) {
				t.Fatalf("kept secret-like %v", p.KeptSecretLike)
			}
			wantGuest := []string{f.secret("service-agent/guest-execs/e1.json")}
			if loss {
				// No lab filesystem copy: no guest data, no lab target.
				wantGuest = []string{}
				for _, at := range p.Teardown.Archived {
					if at.Copy || at.Target == AnchorsOf(f.in.Name)[3]+"/"+labFS {
						t.Fatalf("accept-loss plan binds a lab copy: %+v", at)
					}
				}
				if p.Teardown.LabNotArchived != f.in.M5.Image || p.Teardown.LossDecisionSHA256 != lossDecision || len(p.Teardown.Archived) != 17 {
					t.Fatalf("accept-loss binding %+v", p.Teardown)
				}
			} else if a := f.in.M5.Abandon; a != nil {
				o := a.Quarantine + "/fleet/" + a.Owner
				wantGuest = append([]string{f.secret(o + "/checkpoint-artifacts/" + a.Checkpoint + "/state.bin"), f.secret(o + "/checkpoint-captures/" + a.Checkpoint + "/state.bin")}, wantGuest...)
			} else {
				o := "workspace/fleet/" + owner2
				wantGuest = append(wantGuest, f.secret(o+"/checkpoint-captures/"+ckpt2+"/state.bin"), f.secret(o+"/guest-exec/x.result.json"))
			}
			if got, w := p.KeptGuestData, sortedStrings(wantGuest); len(got) != len(w) || (len(w) != 0 && !reflect.DeepEqual(got, w)) {
				t.Fatalf("kept guest data %v, want %v", p.KeptGuestData, sortedStrings(wantGuest))
			}
			if len(p.Retained) != len(retainedNames) {
				t.Fatalf("retained anchors %+v", p.Retained)
			}
			// Plan changes nothing outside its own state.
			f.assertOnlyRemoved(before, f.snapshot(), nil)
			for _, r := range p.Removals {
				live := before[r.Anchor][strings.TrimPrefix(r.Path, r.Anchor+"/")]
				if r.Record != live {
					t.Fatalf("removal record for %s is not the archived file's", r.Path)
				}
			}
			rc, err := f.apply(sha)
			if err != nil {
				t.Fatal(err)
			}
			after := f.snapshot()
			f.assertOnlyRemoved(before, after, want)
			if len(rc.Removed) != len(want) || !rc.RetainedUnchanged || !rc.TeardownStateUnchanged || rc.PlanSHA256 != sha || len(rc.Retained) != 2 {
				t.Fatalf("receipt %+v", rc)
			}
			for _, r := range rc.Removed {
				if r.AbsentAtResume {
					t.Fatalf("clean run recorded absent-at-resume for %s", r.Path)
				}
			}
			if rc.FilesystemTypes[AnchorsOf(f.in.Name)[3]] != "xfs" || rc.FilesystemTypes[AnchorsOf(f.in.Name)[0]] != "ext4" {
				t.Fatalf("filesystem types %v", rc.FilesystemTypes)
			}
			// The retained anchor still holds its own secret.
			if _, err := os.Lstat(f.p(retainedNames[0] + "/control-plane-configuration/execution.key")); err != nil {
				t.Fatal("retained secret touched")
			}
			var sa *DirListing
			for i := range rc.Directories {
				if strings.HasSuffix(rc.Directories[i].Path, labFS+"/service-agent") {
					sa = &rc.Directories[i]
				}
			}
			switch {
			case loss && sa != nil:
				t.Fatal("accept-loss receipt lists a lab directory")
			case loss:
			case sa == nil:
				t.Fatal("no listing for service-agent")
			default:
				if _, ok := sa.Before["identity.json"]; !ok {
					t.Fatal("before listing lacks the identity")
				}
				if _, ok := sa.After["identity.json"]; ok {
					t.Fatal("after listing still holds the identity")
				}
				if _, ok := sa.After["revoked.json"]; !ok {
					t.Fatal("after listing lost the revoked marker")
				}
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
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "one-run") {
				t.Fatalf("second plan: %v", err)
			}
		})
	}
}

func TestPlanInputsMustBeTheReport(t *testing.T) {
	f := newFixture(t, true)
	a := AnchorsOf(f.in.Name)
	for _, o := range []PlanOptions{
		{ManifestSHA256: strings.Repeat("b", 64), Anchors: a},
		{ManifestSHA256: f.td().ManifestSHA256, Anchors: AnchorsOf("m3-20261118")},
		{ManifestSHA256: f.td().ManifestSHA256, Anchors: a[:3]},
		{ManifestSHA256: f.td().ManifestSHA256, Anchors: append(append([]string(nil), a[1:]...), a[0])},
	} {
		if _, _, err := f.env.Plan(context.Background(), o); err == nil {
			t.Fatalf("accepted %+v", o)
		}
	}
}

func TestPendingTeardownRefuses(t *testing.T) {
	// A binding with pending values (as W6 was before its binding PR).
	pending := &Teardown{Name: "pending", Report: "a later report", Pending: []string{"Install: a later window"}}
	e := &Env{Teardown: pending, Root: t.TempDir()}
	if _, _, err := e.Plan(context.Background(), PlanOptions{}); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("plan of a pending binding: %v", err)
	}
	if _, err := e.Apply(context.Background(), strings.Repeat("a", 64)); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("apply of a pending binding: %v", err)
	}
}

// TestBindingsRefuse: every value of the Teardown binding is checked against
// the teardown's records; each one changed alone refuses plan.
func TestBindingsRefuse(t *testing.T) {
	for name, edit := range map[string]func(td *Teardown){
		"manifest sha":       func(td *Teardown) { td.ManifestSHA256 = strings.Repeat("e", 64) },
		"receipt sha":        func(td *Teardown) { td.ReceiptSHA256 = strings.Repeat("e", 64) },
		"journal sha":        func(td *Teardown) { td.JournalSHA256 = strings.Repeat("e", 64) },
		"dump sha":           func(td *Teardown) { td.DumpSHA256 = strings.Repeat("e", 64) },
		"lab archive sha":    func(td *Teardown) { td.LabArchive.SHA256 = strings.Repeat("e", 64) },
		"lab archive files":  func(td *Teardown) { td.LabArchive.Files++ },
		"lab archive dirs":   func(td *Teardown) { td.LabArchive.Dirs++ },
		"lab archive bytes":  func(td *Teardown) { td.LabArchive.Bytes++ },
		"archived target":    func(td *Teardown) { td.Archived[AnchorsOf(td.Install.Name)[2]+"/server-ca"] = strings.Repeat("e", 64) },
		"archived missing":   func(td *Teardown) { delete(td.Archived, AnchorsOf(td.Install.Name)[2]+"/server-ca") },
		"archived extra":     func(td *Teardown) { td.Archived["/opt/.agents-cloud-recovery-x/y"] = strings.Repeat("e", 64) },
		"abandon name":       func(td *Teardown) { td.Abandon = "other" },
		"abandon dropped":    func(td *Teardown) { td.Abandon = "" },
		"pending":            func(td *Teardown) { td.Pending = []string{"x"} },
		"another install":    func(td *Teardown) { in := *td.Install; in.Name = "m5-20261121"; td.Install = &in },
		"installation unset": func(td *Teardown) { td.Install = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, true)
			td := *f.td()
			td.Archived = map[string]string{}
			for k, v := range f.td().Archived {
				td.Archived[k] = v
			}
			edit(&td)
			orig := f.env.Teardown
			before := f.snapshot()
			f.env.Teardown = &td
			if td.Install != nil {
				f.mk(d(".", 0, 0, 0o700), td.Stage())
			}
			_, _, err := f.env.Plan(context.Background(), PlanOptions{ManifestSHA256: td.ManifestSHA256, Anchors: AnchorsOf(td.Archive())})
			f.env.Teardown = orig
			if err == nil {
				t.Fatal("plan accepted a changed binding")
			}
			f.assertOnlyRemoved(before, f.snapshot(), nil)
		})
	}
}

// tamper cases, each applied before plan (plan must refuse) and between plan
// and apply (apply must refuse); nothing is ever removed. after marks the
// cases that are only observable once plan recorded the state.
var tamperCases = []struct {
	name  string
	after bool
	do    func(f *fixture)
}{
	{"secret rewritten in place", false, func(f *fixture) { os.WriteFile(f.p(expected(f.in)[6]), []byte("leaf kez"), 0o600) }},
	{"lab secret rewritten in place", false, func(f *fixture) {
		os.WriteFile(f.p(expected(f.in)[9]), []byte(`{"key_pem":"node kez"}`), 0o600)
	}},
	{"secret replaced by a symlink", false, func(f *fixture) {
		os.Remove(f.p(expected(f.in)[5]))
		os.Symlink("/etc/shadow", f.p(expected(f.in)[5]))
	}},
	{"lab secret replaced by a symlink", false, func(f *fixture) {
		os.Remove(f.p(expected(f.in)[9]))
		os.Symlink("/etc/shadow", f.p(expected(f.in)[9]))
	}},
	{"secret hardlinked", false, func(f *fixture) { os.Link(f.p(expected(f.in)[7]), f.p("/hardlink-copy")) }},
	{"lab secret hardlinked", false, func(f *fixture) { os.Link(f.p(expected(f.in)[8]), f.p("/hardlink-copy")) }},
	{"secret replaced by an equal copy", false, func(f *fixture) { f.replaceWithCopy(expected(f.in)[3], cpID) }},
	// The lab copy's inodes are plan's observation: only apply sees this.
	{"lab secret replaced by an equal copy", true, func(f *fixture) { f.replaceWithCopy(expected(f.in)[9], nodeID) }},
	{"secret mode widened", false, func(f *fixture) { os.Chmod(f.p(expected(f.in)[0]), 0o644) }},
	{"lab secret mode widened", false, func(f *fixture) { os.Chmod(f.p(expected(f.in)[9]), 0o640) }},
	{"secret deleted by someone else", false, func(f *fixture) { os.Remove(f.p(expected(f.in)[2])) }},
	{"lab secret deleted by someone else", false, func(f *fixture) { os.Remove(f.p(expected(f.in)[8])) }},
	{"secret owner changed", false, func(f *fixture) { os.Chown(f.p(expected(f.in)[7]), cpID, cpID) }},
	{"lab secret owner changed", false, func(f *fixture) { os.Chown(f.p(expected(f.in)[9]), 0, 0) }},
	{"unexpected file in a target", false, func(f *fixture) {
		os.WriteFile(f.p(AnchorsOf(f.in.Name)[0]+"/control-plane-configuration/private/extra"), []byte("x"), 0o600)
	}},
	{"unexpected file in the lab copy", false, func(f *fixture) { os.WriteFile(f.p(f.secret("service-agent/extra")), []byte("x"), 0o600) }},
	{"unexpected file in an anchor", false, func(f *fixture) { os.WriteFile(f.p(AnchorsOf(f.in.Name)[1]+"/stray"), []byte("x"), 0o600) }},
	{"interrupted lab copy left beside the archive", false, func(f *fixture) {
		os.Mkdir(f.p(AnchorsOf(f.in.Name)[3]+"/"+labFSPartial), 0o700)
	}},
	{"evidence changed", false, func(f *fixture) {
		os.WriteFile(f.p(AnchorsOf(f.in.Name)[0]+"/control-plane-configuration/server-ca.pem"), []byte("other ca"), 0o644)
	}},
	{"lab evidence changed", false, func(f *fixture) {
		os.WriteFile(f.p(f.secret("service-agent/revoked.json")), []byte(`{"node_id":"other"}`), 0o600)
	}},
	{"lab evidence removed", false, func(f *fixture) { os.Remove(f.p(f.secret("service-install/complete.json"))) }},
	{"lab directory mode changed", false, func(f *fixture) { os.Chmod(f.p(f.secret("workspace")), 0o700) }},
	{"evidence removed", false, func(f *fixture) {
		os.Remove(f.p(AnchorsOf(f.in.Name)[2] + "/install-journal/journal.jsonl"))
	}},
	{"anchor owner record changed", false, func(f *fixture) {
		os.WriteFile(f.p(AnchorsOf(f.in.Name)[3]+"/owner.json"), []byte(`{"archive_id":"m3-20261118"}`+"\n"), 0o600)
	}},
	{"anchor mode widened", false, func(f *fixture) { os.Chmod(f.p(AnchorsOf(f.in.Name)[0]), 0o755) }},
	{"anchor directory replaced by a symlink", false, func(f *fixture) {
		a := f.p(AnchorsOf(f.in.Name)[2])
		os.Rename(a, a+".moved")
		os.Symlink(a+".moved", a)
	}},
	{"retained anchor changed", true, func(f *fixture) {
		os.Remove(f.p(retainedNames[0] + "/control-plane-configuration/execution.key"))
	}},
	{"retained anchor touched (chmod)", true, func(f *fixture) { os.Chmod(f.p(retainedNames[1]+"/unreadable"), 0o400) }},
	{"new retained anchor", true, func(f *fixture) { os.Mkdir(f.p("/opt/.agents-cloud-recovery-m5-20261199"), 0o700) }},
	{"teardown receipt changed", false, func(f *fixture) {
		p := f.p(f.td().TeardownState() + "/" + teardownReceipt)
		b, _ := os.ReadFile(p)
		os.WriteFile(p, []byte(strings.Replace(string(b), `"listener_absent":true`, `"listener_absent":false`, 1)), 0o600)
	}},
	{"teardown manifest changed", false, func(f *fixture) {
		p := f.p(f.td().TeardownState() + "/" + teardownManifest)
		b, _ := os.ReadFile(p)
		os.WriteFile(p, append(b[:len(b)-1], ' ', '\n'), 0o600)
	}},
	{"teardown settled record changed", false, func(f *fixture) {
		p := f.p(f.td().TeardownState() + "/" + teardownSettledStep)
		b, _ := os.ReadFile(p)
		// A copied directory's record (the skipped images are files).
		os.WriteFile(p, []byte(strings.Replace(string(b), `"mode":448`, `"mode":456`, 1)), 0o600)
	}},
	{"teardown lab archive record changed", false, func(f *fixture) {
		p := f.p(f.td().TeardownState() + "/" + teardownLabStep)
		b, _ := os.ReadFile(p)
		os.WriteFile(p, []byte(strings.Replace(string(b), `"files":`, `"files":1`, 1)), 0o600)
	}},
	{"teardown database dump changed", false, func(f *fixture) {
		p := f.p(f.td().TeardownState() + "/" + teardownDump)
		os.Chmod(p, 0o600)
		os.WriteFile(p, []byte("PGDMQ"), 0o600)
		os.Chmod(p, 0o400)
	}},
	{"teardown database dump removed", false, func(f *fixture) { os.Remove(f.p(f.td().TeardownState() + "/" + teardownDump)) }},
	{"teardown state gained a file", true, func(f *fixture) {
		os.WriteFile(f.p(f.td().TeardownState()+"/steps/99-extra.json"), []byte("{}\n"), 0o600)
	}},
	{"teardown running", false, nil}, // an exclusive flock held (see exclusiveLock)
	{"secret held open", false, func(f *fixture) { f.held = append(f.held, f.p(expected(f.in)[4])) }},
	{"lab secret held open", false, func(f *fixture) { f.held = append(f.held, f.p(expected(f.in)[9])) }},
	{"mount under an anchor", false, func(f *fixture) { f.mounts = append(f.mounts, AnchorsOf(f.in.Name)[2]+"/server-ca") }},
	{"mount under the lab copy", false, func(f *fixture) { f.mounts = append(f.mounts, f.secret("workspace")) }},
	{"mount under a retained anchor", false, func(f *fixture) { f.mounts = append(f.mounts, retainedNames[0]) }},
	{"mount under the teardown state", false, func(f *fixture) { f.mounts = append(f.mounts, f.td().TeardownState()+"/steps") }},
	{"mount under the purge stage", false, func(f *fixture) { f.mounts = append(f.mounts, f.td().StateDir()) }},
	{"other filesystem type", false, func(f *fixture) { f.fstype[AnchorsOf(f.in.Name)[3]] = 0x794c7630 }}, // overlayfs
	{"wrong host", false, func(f *fixture) { f.host.Hostname = "other" }},
}

func TestTamperingBeforePlanRefuses(t *testing.T) {
	for _, md := range modes {
		for _, tc := range tamperCases {
			t.Run(md.name+"/"+tc.name, func(t *testing.T) {
				if tc.after {
					t.Skip("plan records this state; a change is only observable after plan")
				}
				if md.mode == modeColdLoss && labCopyCase(tc.name) {
					t.Skip("no lab filesystem copy on the accept-loss route")
				}
				f := newFixtureMode(t, md.mode)
				if tc.do == nil {
					defer exclusiveLock(t, f.p(f.td().TeardownState()+"/"+teardownLock))()
				} else {
					tc.do(f)
				}
				before := f.snapshotLoose()
				if _, _, err := f.plan(); err == nil {
					t.Fatal("plan accepted a tampered archive")
				}
				if after := f.snapshotLoose(); !reflect.DeepEqual(before, after) {
					t.Fatal("refused plan changed the archive")
				}
				if ok, _ := exists(f.p(f.td().StateDir() + "/" + planName)); ok {
					t.Fatal("refused plan wrote a plan")
				}
			})
		}
	}
}

func TestTamperingBetweenPlanAndApplyRefuses(t *testing.T) {
	for _, md := range modes {
		for _, tc := range tamperCases {
			t.Run(md.name+"/"+tc.name, func(t *testing.T) {
				if md.mode == modeColdLoss && labCopyCase(tc.name) {
					t.Skip("no lab filesystem copy on the accept-loss route")
				}
				f := newFixtureMode(t, md.mode)
				sha, _ := f.mustPlan()
				if tc.do == nil {
					defer exclusiveLock(t, f.p(f.td().TeardownState()+"/"+teardownLock))()
				} else {
					tc.do(f)
				}
				before := f.snapshotLoose()
				if _, err := f.apply(sha); err == nil {
					t.Fatal("apply accepted a tampered archive")
				}
				if after := f.snapshotLoose(); !reflect.DeepEqual(before, after) {
					t.Fatal("refused apply changed the archive")
				}
				names, _ := os.ReadDir(f.p(f.td().StateDir() + "/" + stepsDirName))
				if len(names) != 0 {
					t.Fatalf("refused apply wrote journal records %v", names)
				}
			})
		}
	}
}

// exclusiveLock holds the teardown lock (a separate open file description:
// flock conflicts with the purge's own open of it).
func exclusiveLock(t *testing.T, p string) func() {
	fd, err := unix.Open(p, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.Flock(fd, unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	return func() { unix.Close(fd) }
}

// snapshotLoose lists every path under the root except the purge stage with
// its lstat identity (it tolerates the symlinks and hardlinks the tamper
// cases create).
func (f *fixture) snapshotLoose() map[string]string {
	out := map[string]string{}
	stage := f.p(f.td().Stage())
	filepath.Walk(f.env.Root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || under(p, stage) {
			return nil
		}
		st := fi.Sys().(*syscall.Stat_t)
		sum := ""
		if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			sum = digest(b)
		}
		out[p] = fmt.Sprintf("%v %d %d %d %d:%d %v %v %s", fi.Mode(), fi.Size(), st.Ino, st.Nlink, st.Uid, st.Gid, st.Mtim, st.Ctim, sum)
		return nil
	})
	return out
}

func TestTamperedPlanRefuses(t *testing.T) {
	f := newFixture(t, true)
	_, p := f.mustPlan()
	// Add a non-secret archived file to the removals and re-hash the plan:
	// apply re-derives the removals from the teardown records and refuses.
	etc := AnchorsOf(f.in.Name)[0]
	cert := etc + "/control-plane-configuration/private/server.pem"
	p.Removals = append(p.Removals, Removal{Index: len(p.Removals), Class: "server-tls-key", Source: m3teardown.CPEtc, Anchor: etc,
		Target: etc + "/control-plane-configuration", Rel: "private/server.pem", Path: cert, Owner: OwnerCP,
		Record: p.Before[etc]["control-plane-configuration/private/server.pem"]})
	sha := f.replan(p)
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "from what the teardown records") {
		t.Fatalf("apply of a widened plan: %v", err)
	}
	if _, err := os.Lstat(f.p(cert)); err != nil {
		t.Fatal("certificate removed")
	}
	if _, err := f.apply(strings.Repeat("c", 64)); err == nil {
		t.Fatal("accepted an unreviewed plan sha")
	}
	// A lab copy removal pointed at another inode (the copy's sibling) is refused.
	_, p = f.mustPlanAgain()
	for i, r := range p.Removals {
		if strings.HasSuffix(r.Path, "/service-agent/identity.json") {
			p.Removals[i].Record = p.Before[r.Anchor][labFS+"/service-agent/revoked.json"]
		}
	}
	if _, err := f.apply(f.replan(p)); err == nil {
		t.Fatal("apply accepted a lab removal bound to another inode")
	}
	// The same file's record with another inode number: only the plan
	// binding check sees it before the removal.
	_, p = f.mustPlanAgain()
	for i, r := range p.Removals {
		if strings.HasSuffix(r.Path, "/service-agent/identity.json") {
			p.Removals[i].Record.Inode++
		}
	}
	if _, err := f.apply(f.replan(p)); err == nil || !strings.Contains(err.Error(), "inode plan observed") {
		t.Fatalf("apply of a lab removal with another inode: %v", err)
	}
	// A removal's class changed: the removals are compared whole.
	_, p = f.mustPlanAgain()
	p.Removals[0].Class = "server-ca-key"
	if _, err := f.apply(f.replan(p)); err == nil || !strings.Contains(err.Error(), "from what the teardown records") {
		t.Fatalf("apply of a plan with a changed class: %v", err)
	}
	// A plan whose reviewed kept lists hide a name is refused too.
	for _, edit := range []func(p *Plan){
		func(p *Plan) { p.KeptSecretLike = []string{etc + "/control-plane-configuration/private/hidden.key"} },
		func(p *Plan) { p.KeptGuestData = nil },
		func(p *Plan) { p.Retained = p.Retained[:1] },
		func(p *Plan) { p.Teardown.LabSkipped = map[string]string{} },
	} {
		_, p = f.mustPlanAgain()
		edit(p)
		if _, err := f.apply(f.replan(p)); err == nil {
			t.Fatal("apply accepted an edited plan")
		}
	}
	if ok, _ := exists(f.p(f.td().StateDir() + "/" + stepsDirName + "/000.intent.json")); ok {
		t.Fatal("intent written for an edited plan")
	}
}

// replan replaces the plan with p and returns its sha256.
func (f *fixture) replan(p *Plan) string {
	os.Remove(f.p(f.td().StateDir() + "/" + planName))
	return f.writeRecord(f.td().StateDir()+"/"+planName, p)
}

// mustPlanAgain clears a refused plan's state and plans again.
func (f *fixture) mustPlanAgain() (string, *Plan) {
	f.t.Helper()
	os.RemoveAll(f.p(f.td().StateDir()))
	return f.mustPlan()
}

// TestRecordedSecretIdentityRefuses: a recorded secret r4 recorded with
// another owner or a group-readable mode refuses plan (the tree equals the
// records, so only the class rule catches it).
func TestRecordedSecretIdentityRefuses(t *testing.T) {
	for name, change := range map[string]func(f *fixture){
		"lab secret group readable": func(f *fixture) { os.Chmod(f.p(expected(f.in)[9]), 0o640) },
		"lab secret root owned":     func(f *fixture) { os.Chown(f.p(expected(f.in)[9]), 0, 0) },
		"memory image other owner":  func(f *fixture) { os.Chown(f.p(expected(f.in)[10]), cpID, cpID) },
		"memory image root:cp":      func(f *fixture) { os.Chown(f.p(expected(f.in)[10]), 0, cpID) },
		"memory image world write":  func(f *fixture) { os.Chmod(f.p(expected(f.in)[11]), 0o446) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, false)
			change(f)
			f.rebuildLabRecords()
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "recorded secret") {
				t.Fatalf("plan: %v", err)
			}
		})
	}
}

// rebuildLabRecords re-records the lab copy as it now is (the settled
// record, the lab archive record and receipt, and the binding), as if r4
// had archived it that way.
func (f *fixture) rebuildLabRecords() {
	f.t.Helper()
	live := f.inv(AnchorsOf(f.in.Name)[3] + "/" + labFS)
	st := f.td().TeardownState()
	var step teardownStep
	raw, _ := os.ReadFile(f.p(st + "/" + teardownSettledStep))
	json.Unmarshal(raw, &step)
	var settled map[string]Inventory
	json.Unmarshal(step.Detail, &settled)
	inv := settled[m3teardown.RuntimeRoot]
	var la m3teardown.LabArchive
	raw, _ = os.ReadFile(f.p(st + "/" + teardownLabStep))
	json.Unmarshal(raw, &step)
	json.Unmarshal(step.Detail, &la)
	for k, r := range live {
		old := inv[k]
		r.Device, r.Inode = old.Device, old.Inode
		inv[k] = r
	}
	la.InventorySHA256 = labDigest(live)
	settledRaw, _ := json.Marshal(settled)
	f.writeRecord(st+"/"+teardownSettledStep, teardownStep{f.td().ManifestSHA256, teardownStepSettled, settledRaw})
	labRaw, _ := json.Marshal(la)
	f.writeRecord(st+"/"+teardownLabStep, teardownStep{f.td().ManifestSHA256, teardownStepLab, labRaw})
	var rc m3teardown.Receipt
	raw, _ = os.ReadFile(f.p(st + "/" + teardownReceipt))
	json.Unmarshal(raw, &rc)
	rc.M5.LabArchive = la
	f.td().ReceiptSHA256 = f.writeRecord(st+"/"+teardownReceipt, rc)
	f.td().LabArchive.SHA256 = la.InventorySHA256
}

func TestRequiredSecretMissingRefuses(t *testing.T) {
	f := newFixture(t, true)
	os.Remove(f.p(expected(f.in)[9]))
	f.dropFromLabRecords("service-agent/identity.json")
	if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "required secret") {
		t.Fatalf("plan without the node identity: %v", err)
	}
}

// dropFromLabRecords removes a path from the lab records as if r4 had never
// seen it.
func (f *fixture) dropFromLabRecords(rel string) {
	f.t.Helper()
	f.rebuildLabRecords()
	st := f.td().TeardownState()
	var step teardownStep
	raw, _ := os.ReadFile(f.p(st + "/" + teardownSettledStep))
	json.Unmarshal(raw, &step)
	var settled map[string]Inventory
	json.Unmarshal(step.Detail, &settled)
	r := settled[m3teardown.RuntimeRoot][rel]
	delete(settled[m3teardown.RuntimeRoot], rel)
	settledRaw, _ := json.Marshal(settled)
	f.writeRecord(st+"/"+teardownSettledStep, teardownStep{f.td().ManifestSHA256, teardownStepSettled, settledRaw})
	var rc m3teardown.Receipt
	raw, _ = os.ReadFile(f.p(st + "/" + teardownReceipt))
	json.Unmarshal(raw, &rc)
	rc.M5.LabArchive.Files--
	rc.M5.LabArchive.Bytes -= r.Size
	la := rc.M5.LabArchive
	labRaw, _ := json.Marshal(la)
	f.writeRecord(st+"/"+teardownLabStep, teardownStep{f.td().ManifestSHA256, teardownStepLab, labRaw})
	f.td().ReceiptSHA256 = f.writeRecord(st+"/"+teardownReceipt, rc)
	f.td().LabArchive.Files, f.td().LabArchive.Bytes = la.Files, la.Bytes
}

// TestLabRecordsMustDeriveTheArchive: the settled record less the skipped
// images must give the receipt's lab archive digest and counts, the skipped
// paths must be the candidate's and (abandon) the abandoned owner's images,
// and the receipt and the 09a record must agree.
func TestLabRecordsMustDeriveTheArchive(t *testing.T) {
	msgs := map[string]string{"settled path added": "does not derive", "settled mode changed": "does not derive", "skip a copied file": "not a settled guest or candidate image",
		"skip a non-image": "not a settled guest or candidate image", "skipped digest differs": "not a settled guest or candidate image",
		"special file recorded": "special file", "target elsewhere": "differs from the teardown report"}
	for name, edit := range map[string]func(settled Inventory, la *m3teardown.LabArchive){
		"settled path added": func(s Inventory, la *m3teardown.LabArchive) { s["service-agent/new.json"] = s["service-agent/lock"] },
		"settled mode changed": func(s Inventory, la *m3teardown.LabArchive) {
			r := s["service-agent"]
			r.Mode = 0o750
			s["service-agent"] = r
		},
		"skip a copied file": func(s Inventory, la *m3teardown.LabArchive) {
			la.VerifiedInPlace["service-agent/revoked.json"] = s["service-agent/revoked.json"].SHA256
		},
		"skip a non-image": func(s Inventory, la *m3teardown.LabArchive) {
			s["linux-images/x"] = s["service-agent/lock"]
			la.VerifiedInPlace["linux-images/x"] = s["service-agent/lock"].SHA256
		},
		"skipped digest differs": func(s Inventory, la *m3teardown.LabArchive) {
			la.VerifiedInPlace["linux-images/"+m3teardown.InstallM520261120.M5.CandidateName+"/root.ext4"] = hexA
		},
		"special file recorded": func(s Inventory, la *m3teardown.LabArchive) { la.SpecialNotCopied[0].Path = "service-agent/lock" },
		"target elsewhere":      func(s Inventory, la *m3teardown.LabArchive) { la.Target += ".partial" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, true)
			st := f.td().TeardownState()
			var step teardownStep
			raw, _ := os.ReadFile(f.p(st + "/" + teardownSettledStep))
			json.Unmarshal(raw, &step)
			var settled map[string]Inventory
			json.Unmarshal(step.Detail, &settled)
			var rc m3teardown.Receipt
			raw, _ = os.ReadFile(f.p(st + "/" + teardownReceipt))
			json.Unmarshal(raw, &rc)
			la := rc.M5.LabArchive
			edit(settled[m3teardown.RuntimeRoot], &la)
			settledRaw, _ := json.Marshal(settled)
			f.writeRecord(st+"/"+teardownSettledStep, teardownStep{f.td().ManifestSHA256, teardownStepSettled, settledRaw})
			labRaw, _ := json.Marshal(la)
			f.writeRecord(st+"/"+teardownLabStep, teardownStep{f.td().ManifestSHA256, teardownStepLab, labRaw})
			rc.M5.LabArchive = la
			f.td().ReceiptSHA256 = f.writeRecord(st+"/"+teardownReceipt, rc)
			if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), msgs[name]) {
				t.Fatalf("plan with inconsistent lab records: %v", err)
			}
		})
	}
	// The copy and the settled record agree with each other but not with
	// the receipt's digest: only the derivation check sees it.
	t.Run("copy and settled agree, receipt does not", func(t *testing.T) {
		f := newFixture(t, true)
		rel := "service-agent/revoked.json"
		os.WriteFile(f.p(f.secret(rel)), []byte(`{"node_id":"another"}`), 0o600)
		live := f.inv(AnchorsOf(f.in.Name)[3] + "/" + labFS)[rel]
		st := f.td().TeardownState()
		var step teardownStep
		raw, _ := os.ReadFile(f.p(st + "/" + teardownSettledStep))
		json.Unmarshal(raw, &step)
		var settled map[string]Inventory
		json.Unmarshal(step.Detail, &settled)
		r := settled[m3teardown.RuntimeRoot][rel]
		r.Size, r.SHA256 = live.Size, live.SHA256
		settled[m3teardown.RuntimeRoot][rel] = r
		settledRaw, _ := json.Marshal(settled)
		f.writeRecord(st+"/"+teardownSettledStep, teardownStep{f.td().ManifestSHA256, teardownStepSettled, settledRaw})
		if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "does not derive the receipt's lab archive") {
			t.Fatalf("plan: %v", err)
		}
	})
	t.Run("settled record names another tree", func(t *testing.T) {
		f := newFixture(t, true)
		st := f.td().TeardownState()
		var step teardownStep
		raw, _ := os.ReadFile(f.p(st + "/" + teardownSettledStep))
		json.Unmarshal(raw, &step)
		var settled map[string]Inventory
		json.Unmarshal(step.Detail, &settled)
		settled["/var/lib/agents-cloud-node"] = Inventory{".": {Kind: "dir"}}
		settledRaw, _ := json.Marshal(settled)
		f.writeRecord(st+"/"+teardownSettledStep, teardownStep{f.td().ManifestSHA256, teardownStepSettled, settledRaw})
		if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "not exactly the lab filesystem") {
			t.Fatalf("plan: %v", err)
		}
	})
	// The 09a record and the receipt must be the same record.
	f := newFixture(t, true)
	st := f.td().TeardownState()
	var step teardownStep
	raw, _ := os.ReadFile(f.p(st + "/" + teardownLabStep))
	json.Unmarshal(raw, &step)
	var la m3teardown.LabArchive
	json.Unmarshal(step.Detail, &la)
	la.SpecialNotCopied = nil
	labRaw, _ := json.Marshal(la)
	f.writeRecord(st+"/"+teardownLabStep, teardownStep{f.td().ManifestSHA256, teardownStepLab, labRaw})
	if _, _, err := f.plan(); err == nil || !strings.Contains(err.Error(), "differs from the receipt") {
		t.Fatalf("plan with a 09a record unlike the receipt: %v", err)
	}
}

// recordMsgs are the refusals of the cases another check would also catch.
var recordMsgs = map[string]string{"cp account name (both)": "not a system account", "receipt archived inventory": "receipt inventory differs from its records",
	"manifest entry origin": "differs from the allowlist", "receipt anchors": "teardown receipt anchors"}

// TestTeardownRecordBindings: each receipt or manifest binding changed with
// the record re-hashed and the Teardown re-bound to it refuses.
func TestTeardownRecordBindings(t *testing.T) {
	for name, edit := range map[string]func(rc, m map[string]any){
		"receipt version":         func(rc, m map[string]any) { rc["version"] = 3 },
		"receipt scope":           func(rc, m map[string]any) { rc["scope"] = "other" },
		"receipt installation":    func(rc, m map[string]any) { rc["installation"] = "m5-20261121" },
		"receipt vm":              func(rc, m map[string]any) { rc["vm_uuid"] = "other" },
		"receipt services":        func(rc, m map[string]any) { rc["services_absent"] = false },
		"receipt paths":           func(rc, m map[string]any) { rc["install_paths_absent"] = false },
		"receipt accounts":        func(rc, m map[string]any) { rc["accounts_removed"] = []string{"a"} },
		"receipt not unmounted":   func(rc, m map[string]any) { rc["m5"].(map[string]any)["lab_fs_unmounted"] = false },
		"receipt loop attached":   func(rc, m map[string]any) { rc["m5"].(map[string]any)["loop_detached"] = false },
		"receipt image kept":      func(rc, m map[string]any) { rc["m5"].(map[string]any)["image_removed"] = false },
		"receipt secret purge":    func(rc, m map[string]any) { rc["m5"].(map[string]any)["secret_purge"] = "purged" },
		"receipt no abandon":      func(rc, m map[string]any) { delete(rc["m5"].(map[string]any), "abandon") },
		"receipt dump path":       func(rc, m map[string]any) { rc["database_dump"].(map[string]any)["path"] = "/tmp/database.dump" },
		"receipt database":        func(rc, m map[string]any) { rc["database"] = "keep" },
		"receipt anchors":         func(rc, m map[string]any) { a := rc["anchors"].([]any); a[0], a[1] = a[1], a[0] },
		"receipt archived target": func(rc, m map[string]any) { rc["archived"].([]any)[3].(map[string]any)["target"] = "/etc/other" },
		"manifest installation":   func(rc, m map[string]any) { m["installation"] = "m5-20261121" },
		"manifest host":           func(rc, m map[string]any) { m["hostname"] = "other" },
		"manifest no m5":          func(rc, m map[string]any) { delete(m, "m5") },
		"manifest no abandon":     func(rc, m map[string]any) { delete(m["m5"].(map[string]any), "abandon") },
		"manifest cp account":     func(rc, m map[string]any) { m["control_plane_account"].(map[string]any)["uid"] = 5 },
		"manifest journal":        func(rc, m map[string]any) { m["install_journal"].(map[string]any)["sha256"] = hexA },
		"manifest entry dropped":  func(rc, m map[string]any) { m["entries"] = m["entries"].([]any)[1:] },
		"cp account name (both)": func(rc, m map[string]any) {
			rc["control_plane_account"].(map[string]any)["name"] = "other"
			m["control_plane_account"].(map[string]any)["name"] = "other"
		},
		"receipt archived inventory": func(rc, m map[string]any) { rc["archived"].([]any)[3].(map[string]any)["inventory_sha256"] = hexA },
		"manifest entry origin":      func(rc, m map[string]any) { m["entries"].([]any)[2].(map[string]any)["origin"] = "product" },
		"manifest entry mutation": func(rc, m map[string]any) {
			m["entries"].([]any)[2].(map[string]any)["mutation"] = "service_state_settled"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, true)
			st := f.td().TeardownState()
			var rc, m map[string]any
			raw, _ := os.ReadFile(f.p(st + "/" + teardownReceipt))
			json.Unmarshal(raw, &rc)
			raw, _ = os.ReadFile(f.p(st + "/" + teardownManifest))
			json.Unmarshal(raw, &m)
			edit(rc, m)
			f.td().ManifestSHA256 = f.writeRecord(st+"/"+teardownManifest, m)
			rc["manifest_sha256"] = f.td().ManifestSHA256
			f.td().ReceiptSHA256 = f.writeRecord(st+"/"+teardownReceipt, rc)
			// The step records and the owner records follow the new manifest.
			for _, s := range []struct{ name, step string }{{teardownSettledStep, teardownStepSettled}, {teardownLabStep, teardownStepLab}} {
				var step teardownStep
				raw, _ = os.ReadFile(f.p(st + "/" + s.name))
				json.Unmarshal(raw, &step)
				step.ManifestSHA256 = f.td().ManifestSHA256
				f.writeRecord(st+"/"+s.name, step)
			}
			for _, a := range AnchorsOf(f.in.Name) {
				f.writeRecord(a+"/"+teardownAnchorOwner, map[string]string{"archive_id": f.in.Name, "manifest_sha256": f.td().ManifestSHA256})
			}
			if _, _, err := f.plan(); err == nil || (recordMsgs[name] != "" && !strings.Contains(err.Error(), recordMsgs[name])) {
				t.Fatalf("plan with a changed teardown record: %v", err)
			}
		})
	}
	// The unchanged records, re-written the same way, are accepted (the
	// rewrite itself is not what refuses).
	f := newFixture(t, true)
	st := f.td().TeardownState()
	var rc map[string]any
	raw, _ := os.ReadFile(f.p(st + "/" + teardownReceipt))
	json.Unmarshal(raw, &rc)
	f.td().ReceiptSHA256 = f.writeRecord(st+"/"+teardownReceipt, rc)
	if _, _, err := f.plan(); err != nil {
		t.Fatalf("control rewrite refused: %v", err)
	}
}

func TestMidApplyTamperStopsAtThatFile(t *testing.T) {
	f := newFixture(t, true)
	want := expected(f.in)
	sha, _ := f.mustPlan()
	f.env.Fault = func(point string) error {
		if point == "after-sync:2" {
			os.WriteFile(f.p(want[9]), []byte("changed"), 0o600)
		}
		return nil
	}
	if _, err := f.apply(sha); err == nil {
		t.Fatal("apply removed a changed file")
	}
	for i, p := range want {
		_, err := os.Lstat(f.p(p))
		if (i <= 8) != os.IsNotExist(err) {
			t.Fatalf("after refusal %s: %v", p, err)
		}
	}
	f.env.Fault = nil
	if _, err := f.apply(sha); err == nil {
		t.Fatal("resume removed a changed file")
	}
}

// TestSameSizeRewriteJustBeforeItsRemovalRefuses: a later secret rewritten
// in place with bytes of the same length after the whole-anchor check keeps
// its inode, size and mode: only the hash before the intent refuses it.
func TestSameSizeRewriteJustBeforeItsRemovalRefuses(t *testing.T) {
	f := newFixture(t, true)
	sha, _ := f.mustPlan()
	p := f.p(expected(f.in)[9])
	orig, _ := os.ReadFile(p)
	f.env.Fault = func(point string) error {
		if point == "after-sync:8" {
			b := append([]byte(nil), orig...)
			b[len(b)-3] ^= 1
			os.WriteFile(p, b, 0o600)
		}
		return nil
	}
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "content differs from the teardown's record") {
		t.Fatalf("apply: %v", err)
	}
	if ok, _ := exists(f.p(f.env.stepFile(9, "intent"))); ok {
		t.Fatal("intent written for a rewritten file")
	}
}

// TestRemovalVanishedWithoutIntentRefuses: a planned file that something
// else removes after the whole-anchor check, before the purge wrote its
// intent, is a refusal: never a completion recorded as absent at resume.
func TestRemovalVanishedWithoutIntentRefuses(t *testing.T) {
	f := newFixture(t, true)
	sha, _ := f.mustPlan()
	p := f.p(expected(f.in)[9])
	f.env.Fault = func(point string) error {
		if point == "after-sync:8" {
			os.Remove(p)
		}
		return nil
	}
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "absent without a purge intent") {
		t.Fatalf("apply: %v", err)
	}
	for _, kind := range []string{"intent", "done"} {
		if ok, _ := exists(f.p(f.env.stepFile(9, kind))); ok {
			t.Fatalf("%s record written for a file the purge did not remove", kind)
		}
	}
}

// TestHeldOpenJustBeforeItsRemovalRefuses: a process that opens a planned
// file after the pre-removal holder scan is seen by the re-check just before
// its unlink; the file stays, and the resume completes once it is released.
func TestHeldOpenJustBeforeItsRemovalRefuses(t *testing.T) {
	f := newFixture(t, true)
	sha, _ := f.mustPlan()
	p := f.p(expected(f.in)[9])
	f.env.Fault = func(point string) error {
		if point == "after-intent:9" {
			f.held = append(f.held, p)
		}
		return nil
	}
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "held open") {
		t.Fatalf("apply: %v", err)
	}
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("held file removed: %v", err)
	}
	f.held, f.env.Fault = nil, nil
	if _, err := f.apply(sha); err != nil {
		t.Fatalf("resume after release: %v", err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("released file not removed: %v", err)
	}
}

func TestChangeAfterVerifyRefuses(t *testing.T) {
	f := newFixture(t, true)
	sha, _ := f.mustPlan()
	f.env.Fault = func(point string) error {
		if point == "after-intent:9" {
			p := f.p(expected(f.in)[9])
			awaitCtimeTick(t, ctimeOf(t, p))
			os.Chmod(p, 0o600) // same mode: only ctime moves
		}
		return nil
	}
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "changed after it was verified") {
		t.Fatalf("apply: %v", err)
	}
	if _, err := os.Lstat(f.p(expected(f.in)[9])); err != nil {
		t.Fatal("removed a file changed after verification")
	}
}

// TestChangesBeforeTheReceiptRefuse: a retained anchor or the teardown state
// changed while apply ran refuses the receipt.
func TestChangesBeforeTheReceiptRefuse(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(f *fixture)
		msg    string
	}{
		"retained anchor": {func(f *fixture) { os.Chmod(f.p(retainedNames[1]+"/unreadable"), 0o400) }, "retained anchor"},
		"teardown state": {func(f *fixture) {
			os.WriteFile(f.p(f.td().TeardownState()+"/steps/99-extra.json"), []byte("{}\n"), 0o600)
		}, "teardown state changed during"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, true)
			sha, _ := f.mustPlan()
			f.env.Fault = func(point string) error {
				if point == "before-receipt" {
					tc.change(f)
				}
				return nil
			}
			if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("apply: %v", err)
			}
			if ok, _ := exists(f.p(f.td().StateDir() + "/" + receiptName)); ok {
				t.Fatal("receipt written")
			}
		})
	}
}

// TestReplacedJustBeforeItsRemovalRefuses: a later secret replaced by an
// equal copy after apply's whole-anchor check is refused by its own inode
// check, through the directory descriptor.
func TestReplacedJustBeforeItsRemovalRefuses(t *testing.T) {
	f := newFixture(t, true)
	sha, _ := f.mustPlan()
	f.env.Fault = func(point string) error {
		if point == "after-sync:8" {
			f.replaceWithCopy(expected(f.in)[9], nodeID)
		}
		return nil
	}
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "not the file the teardown recorded") {
		t.Fatalf("apply: %v", err)
	}
	if _, err := os.Lstat(f.p(expected(f.in)[9])); err != nil {
		t.Fatal("the replacement was removed")
	}
}

func TestKeptFileChangedDuringApplyRefuses(t *testing.T) {
	f := newFixture(t, true)
	sha, _ := f.mustPlan()
	f.env.Fault = func(point string) error {
		if point == "before-receipt" {
			os.WriteFile(f.p(f.secret("service-agent/revoked.json")), []byte("{}"), 0o600)
		}
		return nil
	}
	if _, err := f.apply(sha); err == nil {
		t.Fatal("receipt written over a changed kept file")
	}
	if ok, _ := exists(f.p(f.td().StateDir() + "/" + receiptName)); ok {
		t.Fatal("receipt written")
	}
}

// TestCrashResume interrupts apply at every fault point of several removals
// (a renamed tree's and the lab copy's) and requires the resumed run to
// reach exactly the clean result.
func TestCrashResume(t *testing.T) {
	for _, md := range modes {
		clean := newFixtureMode(t, md.mode)
		want := expected(clean.in)
		csha, _ := clean.mustPlan()
		cleanBefore := clean.snapshot()
		wantRc, err := clean.apply(csha)
		if err != nil {
			t.Fatal(err)
		}
		clean.assertOnlyRemoved(cleanBefore, clean.snapshot(), want)
		points := []string{"after-intent", "before-unlink", "after-unlink", "after-sync"}
		for _, idx := range []int{0, 4, 9, len(want) - 1} {
			if idx >= len(want) {
				continue
			}
			for _, pt := range points {
				t.Run(fmt.Sprintf("%s/%s:%d", md.name, pt, idx), func(t *testing.T) {
					f := newFixtureMode(t, md.mode)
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
					for i, p := range want {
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
					f.assertOnlyRemoved(before, f.snapshot(), want)
					for _, r := range rc.Removed {
						wantAbsent := r.Index == idx && (pt == "after-unlink" || pt == "after-sync")
						if r.AbsentAtResume != wantAbsent {
							t.Fatalf("removal %d absent_at_resume %v", r.Index, r.AbsentAtResume)
						}
					}
					if len(rc.Removed) != len(wantRc.Removed) || rc.KeptPaths != wantRc.KeptPaths {
						t.Fatalf("resumed receipt differs: %d/%d removed, %d/%d kept", len(rc.Removed), len(wantRc.Removed), rc.KeptPaths, wantRc.KeptPaths)
					}
				})
			}
		}
	}
	t.Run("before-receipt", func(t *testing.T) {
		f := newFixture(t, true)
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
	for _, idx := range []int{1, 9} {
		f := newFixture(t, true)
		sha, _ := f.mustPlan()
		point := fmt.Sprintf("after-intent:%d", idx)
		f.env.Fault = func(p string) error {
			if p == point {
				return errCrash
			}
			return nil
		}
		f.apply(sha)
		f.env.Fault = nil
		owner := 0
		if idx == 9 {
			owner = nodeID
		}
		f.replaceWithCopy(expected(f.in)[idx], owner)
		if _, err := f.apply(sha); err == nil {
			t.Fatalf("resume removed a replaced file (%d)", idx)
		}
		if _, err := os.Lstat(f.p(expected(f.in)[idx])); err != nil {
			t.Fatal("replacement removed")
		}
	}
}

func TestTornJournalRecordRefuses(t *testing.T) {
	f := newFixture(t, true)
	sha, _ := f.mustPlan()
	f.env.Fault = func(p string) error {
		if p == "after-sync:0" {
			return errCrash
		}
		return nil
	}
	f.apply(sha)
	f.env.Fault = nil
	os.WriteFile(f.p(f.env.stepFile(0, "done")), []byte(`{"plan_sha256":`), 0o600)
	if _, err := f.apply(sha); err == nil {
		t.Fatal("accepted a torn journal record")
	}
	if _, err := os.Lstat(f.p(expected(f.in)[1])); err != nil {
		t.Fatal("removal continued past a torn record")
	}
}

func TestUnexpectedJournalEntryRefuses(t *testing.T) {
	f := newFixture(t, true)
	sha, _ := f.mustPlan()
	steps := f.td().StateDir() + "/" + stepsDirName
	os.Mkdir(f.p(steps), 0o700)
	os.WriteFile(f.p(steps+"/999.done.json"), []byte("{}\n"), 0o600)
	if _, err := f.apply(sha); err == nil {
		t.Fatal("accepted an unexpected journal entry")
	}
	os.Remove(f.p(steps + "/999.done.json"))
	p, err := f.env.loadPlan(sha)
	if err != nil {
		t.Fatal(err)
	}
	r := p.Removals[0]
	f.writeRecord(f.env.stepFile(0, "done"), stepRecord{PlanSHA256: sha, Index: 0, Path: r.Path, Class: r.Class, Record: r.Record, Removed: true})
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "completion without intent") {
		t.Fatalf("accepted a completion without intent: %v", err)
	}
	if _, err := os.Lstat(f.p(expected(f.in)[0])); err != nil {
		t.Fatal("removed despite a bad journal")
	}
}

func TestChangedReceiptRefuses(t *testing.T) {
	f := newFixture(t, true)
	sha, _ := f.mustPlan()
	if _, err := f.apply(sha); err != nil {
		t.Fatal(err)
	}
	p := f.p(f.td().StateDir() + "/" + receiptName)
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), `"kept_paths":`, `"kept_paths":1`, 1)), 0o600)
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "receipt differs") {
		t.Fatalf("apply over a changed receipt: %v", err)
	}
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

// awaitCtimeTick returns once a metadata change made now gets a ctime later
// than ctime (ns). Without multigrain timestamps an inode's ctime comes from
// the kernel's coarse clock (one jiffy), so a change in the same tick as the
// last one keeps the old ctime and a ctime-only change made at once is
// invisible to any stat (TST-146). The probe is a file of its own, on the
// fixture's filesystem (TMPDIR) and outside every anchor, so the test's own
// change stays the only one the code under test sees.
func awaitCtimeTick(t *testing.T, ctime int64) {
	t.Helper()
	probe := filepath.Join(t.TempDir(), "ctime-probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if err := os.Chmod(probe, 0o600); err != nil {
			t.Fatal(err)
		}
		if ctimeOf(t, probe) > ctime {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ctime clock did not pass %d within 10s", ctime)
		}
	}
}

func ctimeOf(t *testing.T, p string) int64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ctim.Nano()
}

func TestRetainedAnchorsAreDiscovered(t *testing.T) {
	f := newFixture(t, true)
	got, err := f.env.retainedAnchors()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, sortedStrings(retainedNames)) {
		t.Fatalf("retained %v", got)
	}
	// Look-alikes that are not anchor names are not retained anchors.
	os.Mkdir(f.p("/etc/agents-cloud-recovery-x"), 0o700)
	os.Mkdir(f.p("/var/lib/.recovery-x"), 0o700)
	if got, _ = f.env.retainedAnchors(); len(got) != 2 {
		t.Fatalf("retained %v", got)
	}
	// The stat walk reads no content (a 0000 file is fine) and sees a
	// ctime-only change.
	inv1, err := f.env.statInventory(retainedNames[1])
	if err != nil {
		t.Fatal(err)
	}
	awaitCtimeTick(t, inv1["unreadable"].Ctime)
	os.Chmod(f.p(retainedNames[1]+"/unreadable"), 0)
	inv2, _ := f.env.statInventory(retainedNames[1])
	if reflect.DeepEqual(inv1, inv2) {
		t.Fatal("ctime change not seen")
	}
}

// TestWalker: the anchor walker refuses what r4's never recorded.
func TestWalker(t *testing.T) {
	f := newFixture(t, true)
	a := AnchorsOf(f.in.Name)[0] + "/services-configuration"
	for name, mk := range map[string]func(p string) error{
		"symlink child": func(p string) error { return os.Symlink("/etc/passwd", p) },
		"hardlink": func(p string) error {
			return os.Link(f.p(a+"/node.json"), p)
		},
		"fifo":   func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"setuid": func(p string) error { os.WriteFile(p, []byte("x"), 0o600); return syscall.Chmod(p, 0o4700) },
	} {
		p := f.p(a + "/walker-" + strings.ReplaceAll(name, " ", "-"))
		if err := mk(p); err != nil {
			t.Fatal(err)
		}
		if _, err := f.env.inventory(a); err == nil {
			t.Fatalf("walker accepted a %s", name)
		}
		os.Remove(p)
	}
	if _, err := f.env.inventory(a); err != nil {
		t.Fatal(err)
	}
	// A nested filesystem (needs mount rights; skipped without them).
	dir := t.TempDir()
	os.Mkdir(dir+"/m", 0o700)
	if err := syscall.Mount("tmpfs", dir+"/m", "tmpfs", 0, "size=1m,mode=0700"); err != nil {
		t.Logf("nested mount not testable here: %v", err)
		return
	}
	defer syscall.Unmount(dir+"/m", 0)
	e := &Env{Root: "/", Teardown: f.td()}
	if _, err := e.inventory(dir); err == nil || !strings.Contains(err.Error(), "nested filesystem") {
		t.Fatalf("walker crossed a mount: %v", err)
	}
}

func TestMountGuardLiteralWhitespace(t *testing.T) {
	point := MA.Stage() + "/state\u00a0copy"
	line := "15 9 8:1 /bind\u00a0root " + point + " rw - xfs /dev/test rw\n"
	e := &Env{Root: "/", Teardown: MA, Mounts: func() ([]string, error) {
		return m3teardown.ReadMountPoints(strings.NewReader(line))
	}}
	if err := e.checkMounts(nil); err == nil || err.Error() != "refusing mount at "+point {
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
	fh, _ := os.Open(p)
	pids, err := openHolders(uint64(st.Dev), st.Ino)
	fh.Close()
	if err != nil || !containsPID(pids, os.Getpid()) {
		t.Fatalf("holder by fd not seen: %v %v", pids, err)
	}
	mm, err := syscall.Mmap(int(must(os.Open(p)).Fd()), 0, 1, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	if held, _ := mapsHold("/proc/self/maps", uint64(st.Dev), st.Ino); !held {
		t.Fatal("holder by mapping not seen")
	}
	syscall.Munmap(mm)
	if p := Production(MA); p.Teardown != MA || p.Root != "/" || p.Holders == nil || p.Mounts == nil || p.FSType == nil || p.Identity == nil {
		t.Fatal("production env incomplete")
	}
}

func must(f *os.File, err error) *os.File {
	if err != nil {
		panic(err)
	}
	return f
}

func containsPID(pids []int, pid int) bool {
	for _, p := range pids {
		if p == pid {
			return true
		}
	}
	return false
}
