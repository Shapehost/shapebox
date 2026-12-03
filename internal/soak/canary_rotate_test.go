package soak

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// canaryRunner is a drain runner with canaries on and a deterministic pick.
func canaryRunner(t *testing.T, f *fakeCluster, preserve bool) (*Runner, Config) {
	t.Helper()
	r, c := drainRunner(t, f, preserve, nil, nil)
	r.Cfg.StateCanary = &StateCanary{}
	if err := r.Cfg.StateCanary.validate(); err != nil {
		t.Fatal(err)
	}
	r.Rand = func(int) int { return 0 }
	return r, c
}

func machineLabelled(t *testing.T, r *Runner, label string) *fleetMachine {
	t.Helper()
	for _, m := range r.fleet.all() {
		if m.label == label {
			return m
		}
	}
	t.Fatalf("no machine %s", label)
	return nil
}

// guestState copies a fake guest's disk and RAM files.
func guestState(f *fakeCluster, id string) (disk, ram map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.guests[id]
	return maps.Clone(g.disk), maps.Clone(g.ram)
}

// canarySteps renders the canary events as "action/step/outcome[/error]".
func canarySteps(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	for _, e := range eventsOf(t, dir) {
		if !strings.HasPrefix(e.Action, "canary_") {
			continue
		}
		s := e.Action + "/" + e.Step + "/" + e.Outcome
		if e.Error != "" {
			s += "/" + e.Error
		}
		out = append(out, s)
	}
	return out
}

func mustRun(t *testing.T, r *Runner, action string) {
	t.Helper()
	if !r.runAction(context.Background(), 1, action) {
		t.Fatalf("%s did not run", action)
	}
}

// opsOf returns the arguments that followed op in the recorded canary
// commands, one slice per occurrence.
func opsOf(f *fakeCluster, op string, n int) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for i, a := range f.canaryArgs {
		if a == op && i+n < len(f.canaryArgs)+1 {
			out = append(out, append([]string(nil), f.canaryArgs[i+1:i+n]...))
		}
	}
	return out
}

func wantContent(t *testing.T, what, content string, gen uint64, sha string) {
	t.Helper()
	if !regexp.MustCompile(`^g`+strconv.FormatUint(gen, 10)+`-[0-9a-f]{32}$`).MatchString(content) || shaHex(content) != sha {
		t.Fatalf("%s holds %q, want generation %d with SHA %s", what, content, gen, sha)
	}
}

func TestStateCanaryRotatesAfterEveryVerification(t *testing.T) {
	f := newFakeCluster()
	r, c := canaryRunner(t, f, false)
	mustRun(t, r, "create")
	m := machineLabelled(t, r, "m00001")
	dir := DefaultCanaryRAMDirectory

	// create: disk markers of generation 1, then the RAM canary of 2.
	c0 := r.canaryOf(m)
	disk, ram := guestState(f, m.id)
	if c0.gen != 2 || len(c0.disk) != 2 || c0.ram == "" || c0.ramFile.gen != 2 || c0.ramFile.pend != nil {
		t.Fatalf("after create: %+v", c0)
	}
	for i, d := range c0.disk {
		if d.path != DefaultCanaryDiskPaths[i] || d.gen != 1 || d.pend != nil {
			t.Fatalf("disk marker %+v", d)
		}
		wantContent(t, d.path, disk[d.path], 1, d.sha)
	}
	if c0.disk[0].sha == c0.disk[1].sha {
		t.Fatal("two disk markers share content")
	}
	wantContent(t, "RAM canary", ram[dir], 2, c0.ramFile.sha)

	// stop_start: verify the disk, rotate it to 3, plant RAM at 4.
	mustRun(t, r, "stop_start")
	c1 := r.canaryOf(m)
	disk, ram = guestState(f, m.id)
	if c1.gen != 4 || c1.ram == "" || c1.ram == c0.ram || c1.ramFile.gen != 4 {
		t.Fatalf("after stop_start: %+v", c1)
	}
	for i, d := range c1.disk {
		if d.path != c0.disk[i].path || d.gen != 3 || d.sha == c0.disk[i].sha || d.pend != nil {
			t.Fatalf("rotated disk marker %+v (was %+v)", d, c0.disk[i])
		}
		wantContent(t, d.path, disk[d.path], 3, d.sha)
	}
	wantContent(t, "RAM canary", ram[dir], 4, c1.ramFile.sha)

	// checkpoint_cycle: verify disk and RAM, rotate both to 5; the RAM
	// canary process stays.
	mustRun(t, r, "checkpoint_cycle")
	c2 := r.canaryOf(m)
	disk, ram = guestState(f, m.id)
	if c2.gen != 5 || c2.ram != c1.ram || c2.ramFile.gen != 5 || c2.ramFile.sha == c1.ramFile.sha || c2.ramFile.pend != nil {
		t.Fatalf("after checkpoint_cycle: %+v", c2)
	}
	for i, d := range c2.disk {
		if d.gen != 5 || d.sha == c1.disk[i].sha || d.pend != nil {
			t.Fatalf("rotated disk marker %+v", d)
		}
		wantContent(t, d.path, disk[d.path], 5, d.sha)
	}
	wantContent(t, "RAM canary", ram[dir], 5, c2.ramFile.sha)

	// The checks asked for exactly the latest generation, with no pending
	// content.
	verifies := opsOf(f, "disk-verify", 5)
	if len(verifies) != 4 || fmt.Sprint(verifies[2]) != fmt.Sprint([]string{c1.disk[0].path, "3", c1.disk[0].sha, "-"}) {
		t.Fatalf("disk verifications %q", verifies)
	}
	if rv := opsOf(f, "ram-verify", 6); len(rv) != 1 || fmt.Sprint(rv[0]) != fmt.Sprint([]string{dir, "4", c1.ramFile.sha, "-", c1.ram}) {
		t.Fatalf("RAM verifications %q", rv)
	}
	f.mu.Lock()
	log := strings.Join(f.canaryLog, " ")
	f.mu.Unlock()
	want := strings.Join([]string{
		"disk-write:m0001 disk-write:m0001 ram-plant:m0001",
		"disk-verify:m0001 disk-verify:m0001 disk-write:m0001 disk-write:m0001 ram-plant:m0001",
		"disk-verify:m0001 disk-verify:m0001 ram-verify:m0001 disk-write:m0001 disk-write:m0001 ram-write:m0001",
	}, " ")
	if log != want {
		t.Fatalf("guest operations\n got %s\nwant %s", log, want)
	}
	if got := strings.Join(canarySteps(t, c.OutputDirectory), " "); got != strings.Join([]string{
		"canary_plant/create/success", "canary_plant/create/success",
		"canary_verify/stop_start/success", "canary_rotate/stop_start/success", "canary_plant/stop_start/success",
		"canary_verify/checkpoint_cycle/success", "canary_rotate/checkpoint_cycle/success",
	}, " ") {
		t.Fatalf("canary events %s", got)
	}
}

// rollback creates a machine, runs before, saves the guest's disk and RAM
// files, runs after (each step verifying and rotating), then runs final with
// the saved files put back at transition on by revert.
func rollback(t *testing.T, before, after []string, final, on string, revert func(g *fakeGuest, disk, ram map[string]string)) (*Runner, *fakeCluster, Config, machineCanary) {
	t.Helper()
	f := newFakeCluster()
	r, c := canaryRunner(t, f, false)
	mustRun(t, r, "create")
	m := machineLabelled(t, r, "m00001")
	for _, a := range before {
		mustRun(t, r, a)
	}
	disk, ram := guestState(f, m.id)
	for _, a := range after {
		mustRun(t, r, a)
	}
	for _, s := range canarySteps(t, c.OutputDirectory) {
		if !strings.HasSuffix(s, "/success") {
			t.Fatalf("a step before the rollback failed: %s", s)
		}
	}
	prior := r.canaryOf(m)
	f.mu.Lock()
	f.onTransition = func(action string, g *fakeGuest) {
		if action == on {
			revert(g, maps.Clone(disk), maps.Clone(ram))
		}
	}
	f.mu.Unlock()
	mustRun(t, r, final)
	return r, f, c, prior
}

func revertDisk(g *fakeGuest, disk, _ map[string]string) { g.disk = disk }
func revertRAM(g *fakeGuest, _, ram map[string]string)   { g.ram = ram }
func revertBoth(g *fakeGuest, disk, ram map[string]string) {
	g.disk, g.ram = disk, ram
}

func TestStateCanaryRollbackIsTyped(t *testing.T) {
	cases := []struct {
		name          string
		before, after []string
		final, on     string
		revert        func(g *fakeGuest, disk, ram map[string]string)
		kind          StateLossKind
	}{
		{"disk reverted one stop_start generation", []string{"stop_start"}, []string{"stop_start"}, "stop_start", "start", revertDisk, StateDiskRolledBack},
		{"disk reverted to the create generation", nil, []string{"stop_start"}, "stop_start", "start", revertDisk, StateDiskRolledBack},
		{"disk reverted across a resume", []string{"checkpoint_cycle"}, []string{"checkpoint_cycle"}, "checkpoint_cycle", "resume", revertDisk, StateDiskRolledBack},
		{"disk reverted across mixed steps", []string{"checkpoint_cycle"}, []string{"stop_start", "checkpoint_cycle"}, "stop_start", "start", revertDisk, StateDiskRolledBack},
		{"resume from the previous checkpoint", []string{"checkpoint_cycle"}, []string{"checkpoint_cycle"}, "checkpoint_cycle", "resume", revertRAM, StateRAMRolledBack},
		{"resume from the create-time RAM", nil, []string{"checkpoint_cycle", "checkpoint_cycle"}, "checkpoint_cycle", "resume", revertRAM, StateRAMRolledBack},
		{"RAM reverted after a restart", []string{"stop_start", "checkpoint_cycle"}, []string{"checkpoint_cycle"}, "checkpoint_cycle", "resume", revertRAM, StateRAMRolledBack},
		{"older checkpoint of disk and RAM", []string{"checkpoint_cycle"}, []string{"checkpoint_cycle"}, "checkpoint_cycle", "resume", revertBoth, StateDiskRolledBack},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, f, c, prior := rollback(t, tc.before, tc.after, tc.final, tc.on, tc.revert)
			steps := canarySteps(t, c.OutputDirectory)
			last := steps[len(steps)-1]
			if want := ActionCanaryVerify + "/" + tc.final + "/failure/state_" + string(tc.kind); last != want {
				t.Fatalf("last canary event %s, want %s (all: %v)", last, want, steps)
			}
			for _, s := range steps[:len(steps)-1] {
				if !strings.HasSuffix(s, "/success") {
					t.Fatalf("another canary event failed: %v", steps)
				}
			}
			// No rotation or plant follows a failed check, and the record
			// still expects the latest generation.
			m := machineLabelled(t, r, "m00001")
			now := r.canaryOf(m)
			if fmt.Sprint(now.disk) != fmt.Sprint(prior.disk) || now.gen != prior.gen {
				t.Fatalf("record changed after the failed check: %+v, was %+v", now, prior)
			}
			if tc.final == "checkpoint_cycle" && (now.ram != prior.ram || now.ramFile != prior.ramFile) {
				t.Fatalf("RAM record changed: %+v, was %+v", now, prior)
			}
			if tc.final == "stop_start" && now.ram != "" {
				t.Fatalf("a RAM canary was planted after the failed check: %+v", now)
			}
			s := stateLossOf(eventsOf(t, c.OutputDirectory))
			if len(s.Losses) != 1 || s.ByKind[tc.kind] != 1 || s.ByStep[tc.final] != 1 || s.Losses[0].Machine != "m00001" {
				t.Fatalf("summary %+v", s)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if last := f.canaryLog[len(f.canaryLog)-1]; !strings.Contains(last, "-verify:") {
				t.Fatalf("a guest write followed the failed check: %v", f.canaryLog)
			}
		})
	}
}

func TestStateCanaryRestoreOfOlderSnapshot(t *testing.T) {
	// The restore yields the disk as it was two rotations ago, as a restore
	// of an older snapshot would.
	f := newFakeCluster()
	r, c := canaryRunner(t, f, false)
	mustRun(t, r, "create")
	mustRun(t, r, "stop_start")
	src := machineLabelled(t, r, "m00001")
	older, _ := guestState(f, src.id)
	mustRun(t, r, "stop_start")
	latest := r.canaryOf(src)
	f.mu.Lock()
	f.onTransition = func(action string, g *fakeGuest) {
		if action == "restore" {
			g.disk = maps.Clone(older)
		}
	}
	f.mu.Unlock()
	mustRun(t, r, "snapshot_restore")
	restored := machineLabelled(t, r, "m00002")
	steps := canarySteps(t, c.OutputDirectory)
	if got := steps[len(steps)-1]; got != "canary_verify/snapshot_restore/failure/state_disk_rolled_back" {
		t.Fatalf("last canary event %s (all %v)", got, steps)
	}
	rc := r.canaryOf(restored)
	if rc.ram != "" || fmt.Sprint(rc.disk) != fmt.Sprint(latest.disk) || rc.disk[0].gen != 5 {
		t.Fatalf("restored record %+v, snapshot held %+v", rc, latest)
	}
	r.fleet.mu.Lock()
	n := len(r.fleet.snapCanary)
	r.fleet.mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.snapshots["s0002"] != "deleted" || n != 0 {
		t.Fatalf("snapshot left: %v, %d records", f.snapshots, n)
	}
}

func TestStateCanaryRestoreChecksSnapshotGeneration(t *testing.T) {
	// The source's record moves on after the snapshot is taken (as if it had
	// rotated); the restore still checks the generation the snapshot holds.
	f := newFakeCluster()
	r, c := canaryRunner(t, f, false)
	mustRun(t, r, "create")
	mustRun(t, r, "stop_start")
	src := machineLabelled(t, r, "m00001")
	atSnapshot := r.canaryOf(src)
	var captured *machineCanary
	f.mu.Lock()
	f.onSnapshot = func() {
		r.setCanary(src, func(c *machineCanary) {
			for i := range c.disk {
				c.disk[i].marker = marker{gen: 99, sha: shaHex("g99-moved")}
			}
		})
	}
	f.onTransition = func(action string, g *fakeGuest) {
		if action == "restore" {
			r.fleet.mu.Lock()
			if cc := r.fleet.snapCanary["s0002"]; cc != nil {
				x := cc.clone()
				captured = &x
			}
			r.fleet.mu.Unlock()
		}
	}
	f.mu.Unlock()
	mustRun(t, r, "snapshot_restore")
	if captured == nil || captured.ram != "" || captured.ramFile != (marker{}) || fmt.Sprint(captured.disk) != fmt.Sprint(atSnapshot.disk) || captured.gen != atSnapshot.gen {
		t.Fatalf("snapshot record %+v, machine had %+v", captured, atSnapshot)
	}
	steps := canarySteps(t, c.OutputDirectory)
	tail := strings.Join(steps[len(steps)-3:], " ")
	if tail != "canary_verify/snapshot_restore/success canary_rotate/snapshot_restore/success canary_plant/snapshot_restore/success" {
		t.Fatalf("restore canary events %v", steps)
	}
	v := opsOf(f, "disk-verify", 5)
	if last := v[len(v)-1]; fmt.Sprint(last) != fmt.Sprint([]string{atSnapshot.disk[1].path, "3", atSnapshot.disk[1].sha, "-"}) {
		t.Fatalf("restore verified %q", last)
	}
	// The restored machine continues above the snapshot's generations; the
	// source keeps its own record.
	rc := r.canaryOf(machineLabelled(t, r, "m00002"))
	if rc.gen != atSnapshot.gen+2 || rc.disk[0].gen != atSnapshot.gen+1 || rc.ramFile.gen != atSnapshot.gen+2 || rc.ram == "" {
		t.Fatalf("restored record %+v", rc)
	}
	if sc := r.canaryOf(src); sc.disk[0].gen != 99 {
		t.Fatalf("source record %+v", sc)
	}
	r.fleet.mu.Lock()
	n := len(r.fleet.snapCanary)
	r.fleet.mu.Unlock()
	if n != 0 {
		t.Fatalf("snapshot records left after the snapshot was deleted: %d", n)
	}
}

func TestSnapshotRecordsNothingWithoutCanaries(t *testing.T) {
	f := newFakeCluster()
	r, _ := drainRunner(t, f, false, nil, nil)
	r.Rand = func(int) int { return 0 }
	r.Cfg.Mix.SnapshotRestore = 1
	mustRun(t, r, "create")
	seen := -1
	f.mu.Lock()
	f.onTransition = func(action string, g *fakeGuest) {
		if action == "restore" {
			r.fleet.mu.Lock()
			seen = len(r.fleet.snapCanary)
			r.fleet.mu.Unlock()
		}
	}
	f.mu.Unlock()
	mustRun(t, r, "snapshot_restore")
	if seen != 0 || r.fleet.snapCanary != nil || len(f.canaryLog) != 0 {
		t.Fatalf("snapshot canary records without canaries: %d %v %v", seen, r.fleet.snapCanary, f.canaryLog)
	}
}

func TestStateCanaryFailedRotation(t *testing.T) {
	t.Run("not landed", func(t *testing.T) {
		f := newFakeCluster()
		r, c := canaryRunner(t, f, false)
		mustRun(t, r, "create")
		m := machineLabelled(t, r, "m00001")
		c0 := r.canaryOf(m)
		f.failRotate = true
		mustRun(t, r, "stop_start")
		c1 := r.canaryOf(m)
		disk, _ := guestState(f, m.id)
		for i, d := range c1.disk {
			if d.gen != 1 || d.sha != c0.disk[i].sha || d.pend == nil || d.pend.gen != 3 || d.pend.sha == d.sha {
				t.Fatalf("after a failed rotation: %+v", d)
			}
			wantContent(t, d.path, disk[d.path], 1, d.sha)
		}
		// The restart still plants RAM: a failed rotation is not a loss.
		if c1.ram == "" || c1.ramFile.gen != 4 {
			t.Fatalf("RAM after a failed rotation: %+v", c1)
		}
		f.mu.Lock()
		f.failRotate = false
		f.mu.Unlock()
		mustRun(t, r, "stop_start")
		v := opsOf(f, "disk-verify", 5)
		if last := v[len(v)-1]; fmt.Sprint(last) != fmt.Sprint([]string{c1.disk[1].path, "1", c1.disk[1].sha, c1.disk[1].pend.sha}) {
			t.Fatalf("check after a failed rotation %q", last)
		}
		// The next rotation writes the pending content again.
		c2 := r.canaryOf(m)
		disk, _ = guestState(f, m.id)
		for i, d := range c2.disk {
			if d.gen != 3 || d.sha != c1.disk[i].pend.sha || d.pend != nil || disk[d.path] != c1.disk[i].pend.content {
				t.Fatalf("after the retried rotation: %+v", d)
			}
		}
		if c2.gen != 5 || c2.ramFile.gen != 5 {
			t.Fatalf("generations after the retry: %+v", c2)
		}
		if got := strings.Join(canarySteps(t, c.OutputDirectory)[2:], " "); got != strings.Join([]string{
			"canary_verify/stop_start/success", "canary_rotate/stop_start/failure/exec_nonzero", "canary_plant/stop_start/success",
			"canary_verify/stop_start/success", "canary_rotate/stop_start/success", "canary_plant/stop_start/success",
		}, " ") {
			t.Fatalf("events %s", got)
		}
	})
	t.Run("landed, repeatedly", func(t *testing.T) {
		f := newFakeCluster()
		r, c := canaryRunner(t, f, false)
		mustRun(t, r, "create")
		m := machineLabelled(t, r, "m00001")
		f.failRotate, f.rotateLands = true, true
		mustRun(t, r, "checkpoint_cycle")
		c1 := r.canaryOf(m)
		if c1.ramFile.pend == nil || c1.disk[0].pend == nil || c1.ramFile.pend.gen != 3 || c1.disk[0].pend.gen != 3 {
			t.Fatalf("after a failed rotation: %+v", c1)
		}
		// Further failed rotations rewrite the same pending content, so the
		// guest never holds anything but the committed or pending content.
		for i := 0; i < 3; i++ {
			mustRun(t, r, "checkpoint_cycle")
			c := r.canaryOf(m)
			if c.disk[0].pend != c1.disk[0].pend || c.ramFile.pend != c1.ramFile.pend || c.disk[0].gen != 1 || c.ramFile.gen != 2 || c.gen != 3 {
				t.Fatalf("round %d: %+v", i, c)
			}
		}
		disk, ram := guestState(f, m.id)
		wantContent(t, "disk", disk[c1.disk[0].path], 3, c1.disk[0].pend.sha)
		wantContent(t, "RAM", ram[DefaultCanaryRAMDirectory], 3, c1.ramFile.pend.sha)
		f.mu.Lock()
		f.failRotate = false
		f.mu.Unlock()
		mustRun(t, r, "checkpoint_cycle")
		c2 := r.canaryOf(m)
		if c2.disk[0].gen != 3 || c2.disk[0].pend != nil || c2.ramFile.gen != 3 || c2.ramFile.pend != nil || c2.ramFile.sha != c1.ramFile.pend.sha {
			t.Fatalf("after the rotation succeeded: %+v", c2)
		}
		s := stateLossOf(eventsOf(t, c.OutputDirectory))
		if s.Verified != 5 || s.Rotated != 1 || s.RotateFailures != 4 || len(s.Losses) != 0 {
			t.Fatalf("summary %+v", s)
		}
	})
	t.Run("rollback below the committed generation is still caught", func(t *testing.T) {
		for _, tc := range []struct {
			name, action, on string
			revert           func(g *fakeGuest, disk, ram map[string]string)
			kind             StateLossKind
		}{
			{"disk", "stop_start", "start", revertDisk, StateDiskRolledBack},
			{"RAM", "checkpoint_cycle", "resume", revertRAM, StateRAMRolledBack},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newFakeCluster()
				r, c := canaryRunner(t, f, false)
				mustRun(t, r, "create")
				m := machineLabelled(t, r, "m00001")
				disk, ram := guestState(f, m.id)
				mustRun(t, r, tc.action)
				f.mu.Lock()
				f.failRotate, f.rotateLands = true, true
				f.mu.Unlock()
				mustRun(t, r, tc.action)
				if c := r.canaryOf(m); c.disk[0].pend == nil {
					t.Fatalf("no pending rotation: %+v", c)
				}
				f.mu.Lock()
				f.failRotate = false
				f.onTransition = func(action string, g *fakeGuest) {
					if action == tc.on {
						tc.revert(g, maps.Clone(disk), maps.Clone(ram))
					}
				}
				f.mu.Unlock()
				mustRun(t, r, tc.action)
				steps := canarySteps(t, c.OutputDirectory)
				if got := steps[len(steps)-1]; got != "canary_verify/"+tc.action+"/failure/state_"+string(tc.kind) {
					t.Fatalf("last canary event %s", got)
				}
			})
		}
	})
	t.Run("kept machine", func(t *testing.T) {
		f := newFakeCluster()
		r, c := canaryRunner(t, f, true)
		mustRun(t, r, "create")
		m := machineLabelled(t, r, "m00001")
		f.failRotate = true
		mustRun(t, r, "stop_start")
		if !r.fleet.isKept(m) {
			t.Fatal("a failed rotation did not keep the machine")
		}
		steps := canarySteps(t, c.OutputDirectory)
		if got := steps[len(steps)-1]; got != "canary_rotate/stop_start/failure/exec_nonzero" {
			t.Fatalf("events after the kept failure: %v", steps)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if last := f.canaryLog[len(f.canaryLog)-1]; last != "disk-write:m0001" {
			t.Fatalf("guest commands after the kept failure: %v", f.canaryLog)
		}
	})
}

func TestCanaryTokensStayOutOfRecords(t *testing.T) {
	f := newFakeCluster()
	var dir string
	rep := runFake(t, f, func(c *Config) {
		canaryConfig(Mix{Create: 3, StopStart: 2, CheckpointCycle: 2, SnapshotRestore: 2, Delete: 1})(c)
		dir = c.OutputDirectory
	})
	if !rep.Pass || rep.StateLoss.Rotated == 0 {
		t.Fatalf("clean run failed or rotated nothing:\n%s", Markdown(rep))
	}
	f.mu.Lock()
	var secrets []string
	for _, a := range f.canaryArgs {
		if len(a) >= 32 && !strings.HasPrefix(a, "/") {
			secrets = append(secrets, a)
		}
	}
	f.mu.Unlock()
	if len(secrets) == 0 {
		t.Fatal("no canary arguments recorded")
	}
	files := 0
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files++
		for _, s := range secrets {
			if strings.Contains(string(b), s) {
				t.Errorf("%s contains canary content or a hash", p)
				return nil
			}
		}
		return nil
	})
	if err != nil || files < 3 {
		t.Fatalf("walk: %v (%d files)", err, files)
	}
	if md := Markdown(rep); strings.Contains(md, secrets[0]) {
		t.Fatal("markdown contains canary content")
	}
}

func TestSnapshotCaptureHoldsDiskOnly(t *testing.T) {
	// A snapshot holds the disk; a live RAM record never travels with it.
	f := newFakeCluster()
	r, _ := canaryRunner(t, f, false)
	m := &fleetMachine{id: "m1", label: "m00001"}
	pend := newRotation(9)
	m.canary = machineCanary{gen: 9, disk: []diskMarker{{path: "/a/b", marker: marker{gen: 7, sha: "s7", pend: pend}}}, ram: "tok", ramFile: marker{gen: 8, sha: "s8"}}
	c := r.captureSnapshot(m)
	if c == nil || c.ram != "" || c.ramFile != (marker{}) || c.gen != 9 || len(c.disk) != 1 || c.disk[0].marker != (marker{gen: 7, sha: "s7", pend: pend}) {
		t.Fatalf("captured %+v", c)
	}
	// The capture is a copy: later changes to the machine do not reach it.
	m.canary.disk[0].gen = 11
	if c.disk[0].gen != 7 || m.canary.ram != "tok" {
		t.Fatalf("capture shares the machine's record: %+v", c)
	}
	r.Cfg.StateCanary = nil
	if r.captureSnapshot(m) != nil {
		t.Fatal("captured without canaries")
	}
}

func TestDrainDropsSnapshotCanaryRecords(t *testing.T) {
	f := newFakeCluster()
	f.machines["m1"] = &MachineState{ID: "m1", Observed: "stopped"}
	f.snapshots["s1"] = "ready"
	r, _ := drainRunner(t, f, false, map[string]string{"m1": "stopped"}, map[string]string{"s1": "m1"})
	r.fleet.snapCanary = map[string]*machineCanary{"s1": {gen: 3}}
	if left := r.drain(context.Background()); left != 0 {
		t.Fatalf("drain left %d", left)
	}
	if len(r.fleet.snapCanary) != 0 || len(r.fleet.snapshots) != 0 || f.snapshots["s1"] != "deleted" {
		t.Fatalf("records after the drain: %v %v %v", r.fleet.snapCanary, r.fleet.snapshots, f.snapshots)
	}
}
