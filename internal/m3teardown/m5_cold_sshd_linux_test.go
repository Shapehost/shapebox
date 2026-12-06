//go:build linux

package m3teardown

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The post-reboot state of lab02 for w3pp-e4-cold's accept-loss route, as the
// observations recorded it (draft PR #798, report sections "Post-reset state
// facts", "MC-R r2" and "MC-R r3"; evidence m5-lab02-obs-reboot-20261128,
// m5-lab02-mc-20261129-cold, m5-lab02-mc-20261130-cold-r3), and r4 planning
// and applying through to its receipt there (m5_cold_sshd.go).

// requirePostReboot checks every simulated fact of the fixture against the
// observation that backs it.
func (cf *coldFixture) requirePostReboot(t *testing.T) {
	t.Helper()
	h, l := cf.host, cf.host.lab
	// A boot other than the installation's (r3 state-a: c1613882…; the
	// fixture's accepted test boot stands for it).
	if h.id.BootID != coldTestBoot || h.id.BootID == BootID {
		t.Fatalf("boot %s", h.id.BootID)
	}
	// The CP active/running and enabled (r3 state-a: MainPID 1088), its
	// port listening (state-a: one 127.0.0.1:18443 listener).
	if u := h.units[CPUnit]; !running(u) || u.UnitFileState != "enabled" || !h.listening {
		t.Fatalf("CP %+v listening %v", u, h.listening)
	}
	// Node, helper and network inactive/dead, never started: MainPID 0, no
	// exec record (r3 state-a and runtime-a; nj-00…nj-26 lines=0 for node
	// and helper over the whole boot).
	for _, u := range coldUnits {
		if s := h.units[u]; !cleanlyStopped(s) || !neverStarted(l.details[u]) {
			t.Fatalf("%s %+v %+v", u, s, l.details[u])
		}
	}
	// ssh.service never started on this boot (r3 report: "ssh.service has
	// not started on boot c1613882…"; every lab02 send goes through QGA).
	if u := h.units[SSHUnit]; u.LoadState != "loaded" || !cleanlyStopped(u) {
		t.Fatalf("ssh.service %+v", u)
	}
	// /run is tmpfs (r3 survey-a ===TMPFS): route-account's /run/sshd is
	// gone (r3 plan stderr: "Missing privilege separation directory:
	// /run/sshd"); no /run/user/999 (r3 tunnel-closed: "cannot access
	// '/run/user/999'"); the node's credentials and the helper's runtime
	// directory never made (the units never started).
	for _, p := range []string{RunSSHD, fmtRunUser(ForwardUID), NodeCredentials, HelperRuntimeDir} {
		if ok, _ := exists(cf.env.path(p)); ok {
			t.Fatalf("%s exists after the reboot", p)
		}
	}
	// No session of the forwarding account (r3 MC-R.2: 0 established SSH,
	// no_forward_procs) and no runtime process (runtime-a:
	// vmm_processes=0, kvm_holders=0, runtime_uid_processes=0).
	if h.residue["/user.slice/user-"+itoa(ForwardUID)+".slice"] || len(h.extra) != 0 {
		t.Fatal("a session or runtime process")
	}
	if _, ok := h.procs[nodePID]; ok {
		t.Fatal("a node process")
	}
	// ip_forward 0, the boot default (r3 state-a), as the post-reboot
	// forwarding check's snapshot.
	var fwd struct {
		Values map[string]int `json:"values"`
	}
	if json.Unmarshal(l.coldFwd, &fwd) != nil || fwd.Values["ip_forward"] != 0 {
		t.Fatalf("forwarding %s", l.coldFwd)
	}
	// No managed namespace or firewall rule: no pinned observer prints them
	// (r3 deviation 2); r3's plan ran the network absence check and passed.
	for _, n := range h.netns {
		if strings.HasPrefix(n, "ac") {
			t.Fatalf("namespace %s", n)
		}
	}
	if h.fw != (FirewallState{}) {
		t.Fatal("firewall rules")
	}
	// No loop device, the lab XFS not mounted, the image present (r3
	// survey-a: ===LOOP-DEVICES empty, four mounts, workspace.xfs
	// 68,719,476,736 B); the mount point the empty directory.
	if l.attached || l.mounted || len(l.extraLoops) != 0 {
		t.Fatal("a loop device or mount of the image")
	}
	if names, err := readNames(cf.env.path(labMount())); err != nil || len(names) != 0 {
		t.Fatalf("mount point %v %v", names, err)
	}
	if st, err := os.Stat(cf.env.path(m5().Image)); err != nil || st.Size() != m5().ImageBytes {
		t.Fatalf("image %v", err)
	}
	// The CP rows unchanged (r3 holds-a: OPEN-HOLDS 1 3584 10944 0 0 0, no
	// new row) and the node Revoked (M5-H7 at M-C r2).
	if !reflect.DeepEqual(l.abandon, expectedAbandonCP(cf.a)) || !h.cp.Nodes[0].Revoked || h.cp.Nodes[0].State != "Revoked" {
		t.Fatal("the CP rows or the node")
	}
	// PostgreSQL running (the CP's restart at 08:16:24Z served).
	if u := h.units[PostgresUnit]; !running(u) || !h.catalog.DatabaseExists {
		t.Fatal("PostgreSQL")
	}
}

func fmtRunUser(uid uint32) string { return "/run/user/" + itoa(uid) }

// requireRunSSHD requires /run/sshd to be the root:root 0755 directory.
func (cf *coldFixture) requireRunSSHD(t *testing.T) {
	t.Helper()
	if err := cf.env.runSSHDIs(); err != nil {
		t.Fatal(err)
	}
}

// TestM5W3ppColdLossPostReboot: on the observed post-reboot lab02, the
// fixture's sshd refuses exactly as lab02's did at MC-R r3; then plan and
// apply of the accept-loss route pass through the receipt. Plan makes
// /run/sshd once; apply leaves a stopped ssh.service stopped (no reload) and
// /run/sshd in place.
func TestM5W3ppColdLossPostReboot(t *testing.T) {
	cf := newLossFixture(t)
	cf.requirePostReboot(t)
	// The fake sshd is faithful to the refusal r3 saw.
	err := cf.host.SSHDTest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exit status 255: Missing privilege separation directory: /run/sshd") {
		t.Fatalf("the fixture's sshd -t gave %v", err)
	}
	if _, err = cf.host.SSHDEffective(context.Background(), "root", "127.0.0.1"); err == nil {
		t.Fatal("the fixture's sshd -T ran without /run/sshd")
	}
	sha, m := cf.mustPlanCold()
	if m.M5.Cold.RunSSHD != runSSHDRecreated || m.SSHActive || cf.host.sshdRuns == 0 {
		t.Fatalf("run_sshd %q ssh active %v sshd runs %d", m.M5.Cold.RunSSHD, m.SSHActive, cf.host.sshdRuns)
	}
	cf.requireRunSSHD(t)
	r, err := cf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if r.SSHDReloaded || cf.host.sshReloads != 0 || !r.SSHDOthersUnchanged || !reflect.DeepEqual(r.M5.RunSSHDRecreated, []string{"plan"}) {
		t.Fatalf("reloaded %v (%d), recreated %v", r.SSHDReloaded, cf.host.sshReloads, r.M5.RunSSHDRecreated)
	}
	if r.LeftInPlace[RunSSHD] == "" || r.BootID != coldTestBoot || !r.M5.ImageRemoved || r.DatabasePresent {
		t.Fatalf("receipt %+v", r)
	}
	if u := cf.host.units[SSHUnit]; !cleanlyStopped(u) {
		t.Fatalf("ssh.service %+v", u)
	}
	cf.requireRunSSHD(t)
	for _, phase := range []string{runSSHDBefore, runSSHDAfter} {
		if ok, _ := exists(cf.env.path(cf.env.stepFile(sshdStep(), runSSHDKind(phase)))); ok {
			t.Fatalf("apply journaled a re-creation %s with /run/sshd present", phase)
		}
	}
	if ok, _ := exists(cf.env.path(SSHDFragment)); ok {
		t.Fatal("the fragment remains")
	}
	again, err := cf.apply(sha)
	if err != nil || !reflect.DeepEqual(again.M5.RunSSHDRecreated, r.M5.RunSSHDRecreated) {
		t.Fatal("re-run of a completed apply differs", err)
	}
}

// TestM5W3ppColdLossPostRebootVariants: /run/sshd gone again after plan or
// during 10-archive-00, made by ssh.service at plan, or ssh.service running.
func TestM5W3ppColdLossPostRebootVariants(t *testing.T) {
	removeRunSSHD := func(cf *coldFixture) {
		// ssh.service started by its socket and stopped: systemd removes its
		// RuntimeDirectory.
		if err := os.Remove(cf.env.path(RunSSHD)); err != nil {
			cf.t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name      string
		before    func(cf *coldFixture) // before plan
		afterPlan func(cf *coldFixture)
		fault     func(cf *coldFixture, p string) error
		bound     string
		recreated []string
		reloads   int
	}{
		{name: "gone again after plan", afterPlan: removeRunSSHD, bound: runSSHDRecreated,
			recreated: []string{"plan", sshdStep() + ":" + runSSHDBefore}},
		{name: "gone after the move", bound: runSSHDRecreated,
			fault: func(cf *coldFixture, p string) error {
				if p == "archive:after-rename:"+SSHDFragment {
					removeRunSSHD(cf)
				}
				return nil
			}, recreated: []string{"plan", sshdStep() + ":" + runSSHDAfter}},
		{name: "present at plan", before: func(cf *coldFixture) { cf.dir(RunSSHD, 0o755) }, bound: runSSHDPresent, recreated: []string{}},
		{name: "ssh.service running at apply", bound: runSSHDRecreated, recreated: []string{"plan"}, reloads: 1,
			afterPlan: func(cf *coldFixture) {
				u := cf.host.units[SSHUnit]
				u.ActiveState, u.SubState, u.MainPID = "active", "running", 812
				cf.host.units[SSHUnit] = u
			}},
		{name: "ssh.service running at plan", bound: runSSHDPresent, recreated: []string{}, reloads: 1,
			before: func(cf *coldFixture) {
				cf.dir(RunSSHD, 0o755)
				u := cf.host.units[SSHUnit]
				u.ActiveState, u.SubState, u.MainPID = "active", "running", 812
				cf.host.units[SSHUnit] = u
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cf := newLossFixture(t)
			if c.before != nil {
				c.before(cf)
			}
			sha, m := cf.mustPlanCold()
			if m.M5.Cold.RunSSHD != c.bound {
				t.Fatalf("run_sshd %q", m.M5.Cold.RunSSHD)
			}
			if c.afterPlan != nil {
				c.afterPlan(cf)
			}
			if c.fault != nil {
				cf.env.Fault = func(p string) error { return c.fault(cf, p) }
			}
			r, err := cf.apply(sha)
			if err != nil {
				t.Fatal(err)
			}
			got := r.M5.RunSSHDRecreated
			if got == nil {
				got = []string{}
			}
			if !reflect.DeepEqual(got, c.recreated) || cf.host.sshReloads != c.reloads || r.SSHDReloaded != (c.reloads == 1) {
				t.Fatalf("recreated %v reloads %d (%v)", got, cf.host.sshReloads, r.SSHDReloaded)
			}
			cf.requireRunSSHD(t)
		})
	}
	// A crash right after the move: the resumed 10-archive-00 keeps its
	// recorded comparison, re-makes /run/sshd and finishes.
	t.Run("a crash after the move resumes", func(t *testing.T) {
		cf := newLossFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.env.Fault = func(p string) error {
			if p == "archive:after-rename:"+SSHDFragment {
				removeRunSSHD(cf)
				return errors.New("injected crash")
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.Contains(err.Error(), "injected crash") {
			t.Fatalf("got %v", err)
		}
		cf.env.Fault = nil
		r, err := cf.apply(sha)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r.M5.RunSSHDRecreated, []string{"plan", sshdStep() + ":" + runSSHDAfter}) || r.SSHDReloaded {
			t.Fatalf("recreated %v reloaded %v", r.M5.RunSSHDRecreated, r.SSHDReloaded)
		}
	})
}

// TestM5W3ppColdLossRunSSHDPlanRefuses: plan makes /run/sshd only absent
// beside a loaded, inactive/dead ssh.service, and accepts only the root:root
// 0755 directory; anything else refuses with no manifest (sshd itself would
// accept a symlink, a root 0700 directory or another group: r4 is stricter).
func TestM5W3ppColdLossRunSSHDPlanRefuses(t *testing.T) {
	unit := func(active, sub string, pid int) func(cf *coldFixture) {
		return func(cf *coldFixture) {
			u := cf.host.units[SSHUnit]
			u.ActiveState, u.SubState, u.MainPID = active, sub, pid
			cf.host.units[SSHUnit] = u
		}
	}
	for _, c := range []struct {
		name, want string
		edit       func(cf *coldFixture)
		made       bool // /run/sshd present after the refusal (the edit made it)
	}{
		{"0775", "not the root:root 0755 directory", func(cf *coldFixture) { cf.dir(RunSSHD, 0o775) }, true},
		{"0757", "not the root:root 0755 directory", func(cf *coldFixture) { cf.dir(RunSSHD, 0o757) }, true},
		{"0700", "not the root:root 0755 directory", func(cf *coldFixture) { cf.dir(RunSSHD, 0o700) }, true},
		{"another owner", "not the root:root 0755 directory", func(cf *coldFixture) { cf.dir(RunSSHD, 0o755); cf.chown(RunSSHD, 1000, 0) }, true},
		{"another group", "not the root:root 0755 directory", func(cf *coldFixture) { cf.dir(RunSSHD, 0o755); cf.chown(RunSSHD, 0, 1000) }, true},
		{"a file", "not the root:root 0755 directory", func(cf *coldFixture) { cf.file(RunSSHD, "", 0o755) }, true},
		{"a symlink", "not the root:root 0755 directory", func(cf *coldFixture) {
			cf.dir("/srv-sshd", 0o755)
			if err := os.Symlink("/srv-sshd", cf.env.path(RunSSHD)); err != nil {
				cf.t.Fatal(err)
			}
		}, true},
		{"/run a symlink", "symlink or non-directory ancestor", func(cf *coldFixture) {
			if err := os.Rename(cf.env.path("/run"), cf.env.path("/run-real")); err != nil {
				cf.t.Fatal(err)
			}
			if err := os.Symlink("run-real", cf.env.path("/run")); err != nil {
				cf.t.Fatal(err)
			}
		}, false},
		{"ssh.service failed", "neither inactive/dead nor active/running", unit("failed", "failed", 0), false},
		{"ssh.service starting", "neither inactive/dead nor active/running", unit("activating", "start-pre", 0), false},
		{"ssh.service stopping", "neither inactive/dead nor active/running", unit("deactivating", "stop", 812), false},
		{"ssh.service active/exited", "neither inactive/dead nor active/running", unit("active", "exited", 0), false},
		{"ssh.service not found", "neither inactive/dead nor active/running", func(cf *coldFixture) {
			u := cf.host.units[SSHUnit]
			u.LoadState = "not-found"
			cf.host.units[SSHUnit] = u
		}, false},
		{"ssh.service running without its directory", "RuntimeDirectory /run/sshd is missing", unit("active", "running", 812), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cf := newLossFixture(t)
			c.edit(cf)
			_, _, err := cf.planCold()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if ok, _ := exists(cf.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
			if ok, _ := exists(cf.env.path(RunSSHD)); ok != c.made {
				t.Fatalf("/run/sshd present %v after the refusal", ok)
			}
			cf.requireUnchanged(t)
		})
	}
}

// TestM5W3ppColdLossRunSSHDApplyRefuses: at 10-archive-00 a /run/sshd or an
// ssh.service that is not in an accepted form refuses before sshd runs; the
// fragment stays where the refusal found it.
func TestM5W3ppColdLossRunSSHDApplyRefuses(t *testing.T) {
	failed := func(cf *coldFixture) {
		u := cf.host.units[SSHUnit]
		u.ActiveState, u.SubState = "failed", "failed"
		cf.host.units[SSHUnit] = u
	}
	for _, c := range []struct {
		name, want, point string
		edit              func(cf *coldFixture)
		fragment          bool // still at its source
	}{
		{"made 0777 after plan", "not the root:root 0755 directory", "", func(cf *coldFixture) { os.Chmod(cf.env.path(RunSSHD), 0o777) }, true},
		{"replaced by a file after plan", "not the root:root 0755 directory", "", func(cf *coldFixture) {
			os.Remove(cf.env.path(RunSSHD))
			cf.file(RunSSHD, "", 0o644)
		}, true},
		{"ssh.service failed before the move", "neither inactive/dead nor active/running", "", failed, true},
		{"ssh.service failed after the move", "neither inactive/dead nor active/running", "after the move", failed, false},
		{"another owner after the move", "not the root:root 0755 directory", "after the move", func(cf *coldFixture) { cf.chown(RunSSHD, 1000, 0) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cf := newLossFixture(t)
			sha, _ := cf.mustPlanCold()
			switch c.point {
			case "":
				// Before 10-archive-00: after 09e, the step before the
				// archive steps.
				c.point = "lab-dirs:after-remove:" + labMount()
			case "after the move":
				// (SSHDFragment is the selected installation's.)
				c.point = "archive:after-rename:" + SSHDFragment
			}
			cf.env.Fault = func(p string) error {
				if p == c.point {
					c.edit(cf)
				}
				return nil
			}
			_, err := cf.apply(sha)
			if err == nil || !strings.HasPrefix(err.Error(), "archive: ") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if ok, _ := exists(cf.env.path(SSHDFragment)); ok != c.fragment {
				t.Fatalf("fragment at its source %v", ok)
			}
			if ok, _ := exists(cf.env.path(cf.env.stepFile(sshdStep(), "done"))); ok {
				t.Fatal("10-archive-00-sshd completed")
			}
			if cf.host.sshReloads != 0 {
				t.Fatal("ssh reloaded")
			}
		})
	}
	// ssh.service changes state between 10-archive-00's /run/sshd check and
	// its reload decision: the reload rule refuses on its own read.
	t.Run("ssh.service changed before the reload", func(t *testing.T) {
		cf := newLossFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.env.Fault = func(p string) error {
			if p == "archive:after-rename:"+SSHDFragment {
				reads := 0
				cf.host.unitHook = func(n string) {
					if n != SSHUnit {
						return
					}
					if reads++; reads == 2 {
						u := cf.host.units[SSHUnit]
						u.ActiveState, u.SubState = "reloading", "reload"
						cf.host.units[SSHUnit] = u
					}
				}
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.Contains(err.Error(), "after the fragment's removal, neither active/running") {
			t.Fatalf("got %v", err)
		}
		if ok, _ := exists(cf.env.path(cf.env.stepFile(sshdStep(), "done"))); ok || cf.host.sshReloads != 0 {
			t.Fatal("10-archive-00-sshd completed or reloaded")
		}
	})
	// A re-creation record that is not r4's refuses the receipt.
	t.Run("a malformed re-creation record", func(t *testing.T) {
		cf := newLossFixture(t)
		sha, _ := cf.mustPlanCold()
		os.Remove(cf.env.path(RunSSHD))
		cf.env.Fault = func(p string) error {
			if p == "archive:after-rename:"+SSHDFragment {
				f := cf.env.stepFile(sshdStep(), runSSHDKind(runSSHDBefore))
				if err := os.Remove(cf.env.path(f)); err != nil {
					return err
				}
				return cf.env.writeStep(sshdStep(), runSSHDKind(runSSHDBefore), sha, "made", false)
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.Contains(err.Error(), "is malformed") {
			t.Fatalf("got %v", err)
		}
		if ok, _ := exists(cf.env.path(StateDir + "/" + receiptName)); ok {
			t.Fatal("a receipt was written")
		}
	})
	t.Run("a tampered run_sshd", func(t *testing.T) {
		for _, v := range []any{nil, "", "absent"} {
			cf := newLossFixture(t)
			cf.mustPlanCold()
			p := StateDir + "/" + manifestName
			var m map[string]any
			raw, err := os.ReadFile(cf.env.path(p))
			if err != nil || json.Unmarshal(raw, &m) != nil {
				t.Fatal(err)
			}
			c := m["m5"].(map[string]any)["cold"].(map[string]any)
			if v == nil {
				delete(c, "run_sshd")
			} else {
				c["run_sshd"] = v
			}
			out, _ := json.Marshal(m)
			if err = os.WriteFile(cf.env.path(p), out, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err = cf.apply(digest(out)); err == nil || !strings.Contains(err.Error(), "manifest M5 binding differs") {
				t.Fatalf("%v: got %v", v, err)
			}
			cf.requireUnchanged(t)
		}
	})
}

// TestEnsureRunSSHDRace: ssh.service's RuntimeDirectory made /run/sshd
// between the check and r4's mkdir. r4 takes it as present, but only in the
// root:root 0755 form; a failed journal record makes nothing.
func TestEnsureRunSSHDRace(t *testing.T) {
	for _, c := range []struct {
		mode os.FileMode
		want string
	}{{0o755, ""}, {0o777, "not the root:root 0755 directory"}} {
		cf := newLossFixture(t)
		got, err := cf.env.ensureRunSSHD(context.Background(), func() error {
			cf.dir(RunSSHD, c.mode)
			return nil
		})
		if c.want == "" {
			if err != nil || got != runSSHDPresent {
				t.Fatalf("%o: %q %v", c.mode, got, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%o: got %v", c.mode, err)
		}
	}
	cf := newLossFixture(t)
	if _, err := cf.env.ensureRunSSHD(context.Background(), func() error { return errors.New("journal full") }); err == nil || !strings.Contains(err.Error(), "journal full") {
		t.Fatalf("a failed journal record: %v", err)
	}
	if ok, _ := exists(cf.env.path(RunSSHD)); ok {
		t.Fatal("r4 made /run/sshd after its journal record failed")
	}
}

// TestM5W3ppColdLossRunSSHDUnderUmask077: r4's mkdir is followed by its own
// chmod, so a restrictive umask in the caller (the stage payloads run under
// umask 077) still makes the root:root 0755 directory at plan and at
// 10-archive-00.
func TestM5W3ppColdLossRunSSHDUnderUmask077(t *testing.T) {
	cf := newLossFixture(t)
	old := unix.Umask(0o077)
	t.Cleanup(func() { unix.Umask(old) })
	sha, m := cf.mustPlanCold()
	if m.M5.Cold.RunSSHD != runSSHDRecreated {
		t.Fatalf("run_sshd %q", m.M5.Cold.RunSSHD)
	}
	cf.requireRunSSHD(t)
	if err := os.Remove(cf.env.path(RunSSHD)); err != nil {
		t.Fatal(err)
	}
	r, err := cf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.M5.RunSSHDRecreated, []string{"plan", sshdStep() + ":" + runSSHDBefore}) {
		t.Fatalf("recreated %v", r.M5.RunSSHDRecreated)
	}
	cf.requireRunSSHD(t)
}

// TestRunSSHDJournalRematchesOnResume: a crash after 10-archive-00's
// re-creation record and before its mkdir leaves the record without the
// directory; the resumed phase matches its own record and makes it.
func TestRunSSHDJournalRematchesOnResume(t *testing.T) {
	cf := newLossFixture(t)
	sha, m := cf.mustPlanCold()
	if err := os.Mkdir(cf.env.path(StateDir+"/"+stepsDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := os.Remove(cf.env.path(RunSSHD)); err != nil {
			t.Fatal(err)
		}
		if err := cf.env.runSSHDAtApply(context.Background(), m, sha, runSSHDBefore); err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
		cf.requireRunSSHD(t)
	}
	got, err := cf.env.runSSHDRecreatedBy(m, sha)
	if err != nil || !reflect.DeepEqual(got, []string{"plan", sshdStep() + ":" + runSSHDBefore}) {
		t.Fatalf("recreated %v %v", got, err)
	}
}
