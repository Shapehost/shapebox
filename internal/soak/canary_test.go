package soak

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// canaryConfig turns canaries on with the given mix.
func canaryConfig(mix Mix) func(*Config) {
	return func(c *Config) {
		c.StateCanary = &StateCanary{}
		if err := c.StateCanary.validate(); err != nil {
			panic(err)
		}
		c.Mix = mix
		c.MaxMachines = 6
		c.Duration = Duration{400 * time.Millisecond}
	}
}

func eventsOf(t *testing.T, dir string) []Event {
	t.Helper()
	ev, err := ReadEvents(dir)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func runCanary(t *testing.T, f *fakeCluster, mutate func(*Config)) (Report, []Event) {
	t.Helper()
	var dir string
	rep := runFake(t, f, func(c *Config) {
		mutate(c)
		dir = c.OutputDirectory
	})
	return rep, eventsOf(t, dir)
}

func TestStateCanaryCleanRunVerifiesEveryStep(t *testing.T) {
	f := newFakeCluster()
	rep, events := runCanary(t, f, canaryConfig(Mix{Create: 3, StopStart: 2, CheckpointCycle: 2, SnapshotRestore: 2, Delete: 1}))
	if !rep.Pass {
		t.Fatalf("clean canary run failed:\n%s", Markdown(rep))
	}
	c := check(rep, "state_loss")
	if c == nil || c.Status != "pass" || c.Final != 0 {
		t.Fatalf("state_loss: %+v", c)
	}
	sl := rep.StateLoss
	if sl == nil || sl.Verified == 0 || len(sl.Losses) != 0 || sl.Unverified != 0 || sl.PlantFailures != 0 || sl.Planted == 0 {
		t.Fatalf("summary %+v", sl)
	}
	steps := map[string]int{}
	plants := map[string]int{}
	for _, e := range events {
		switch e.Action {
		case ActionCanaryVerify:
			steps[e.Step]++
			if e.Machine == "" || e.Outcome != "success" {
				t.Fatalf("verify event %+v", e)
			}
		case ActionCanaryPlant:
			plants[e.Step]++
		default:
			if e.Step != "" {
				t.Fatalf("non-canary event with step: %+v", e)
			}
		}
	}
	for _, s := range []string{"stop_start", "checkpoint_cycle", "snapshot_restore"} {
		if steps[s] == 0 {
			t.Fatalf("no verification after %s: %v", s, steps)
		}
	}
	for _, s := range []string{"create", "stop_start", "snapshot_restore"} {
		if plants[s] == 0 {
			t.Fatalf("no plant after %s: %v", s, plants)
		}
	}
	if plants["checkpoint_cycle"] != 0 || steps["create"] != 0 {
		t.Fatalf("checkpoint_cycle must not re-plant and create must not verify: %v %v", plants, steps)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.restores == 0 || len(f.machines) != 0 {
		t.Fatalf("restores %d, machines left %d", f.restores, len(f.machines))
	}
	for id, st := range f.snapshots {
		if st != "deleted" {
			t.Fatalf("snapshot %s left %s", id, st)
		}
	}
	md := Markdown(rep)
	if !strings.Contains(md, "## State-loss canaries") || !strings.Contains(md, "| state_loss |  | PASS |") {
		t.Fatalf("markdown lacks the canary section:\n%s", md)
	}
}

func TestStateCanaryLossIsTyped(t *testing.T) {
	cases := []struct {
		name  string
		mix   Mix
		on    string
		fault func(g *fakeGuest)
		kind  StateLossKind
		step  string
	}{
		{"disk missing after stop_start", Mix{Create: 1, StopStart: 3}, "start", func(g *fakeGuest) { g.disk = map[string]string{} }, StateDiskMissing, "stop_start"},
		{"disk changed after checkpoint", Mix{Create: 1, CheckpointCycle: 3}, "resume", func(g *fakeGuest) {
			for p := range g.disk {
				g.disk[p] += "x"
			}
		}, StateDiskChanged, "checkpoint_cycle"},
		{"ram missing after checkpoint", Mix{Create: 1, CheckpointCycle: 3}, "resume", func(g *fakeGuest) { g.ram = map[string]string{} }, StateRAMMissing, "checkpoint_cycle"},
		{"ram changed after checkpoint", Mix{Create: 1, CheckpointCycle: 3}, "resume", func(g *fakeGuest) {
			for d := range g.ram {
				g.ram[d] = "other"
			}
		}, StateRAMChanged, "checkpoint_cycle"},
		{"ram process lost after checkpoint", Mix{Create: 1, CheckpointCycle: 3}, "resume", func(g *fakeGuest) { g.proc = map[string]bool{} }, StateRAMProcessLost, "checkpoint_cycle"},
		{"disk missing after restore", Mix{Create: 1, SnapshotRestore: 3, Delete: 1}, "restore", func(g *fakeGuest) { g.disk = map[string]string{} }, StateDiskMissing, "snapshot_restore"},
		{"disk changed after restore", Mix{Create: 1, SnapshotRestore: 3, Delete: 1}, "restore", func(g *fakeGuest) {
			for p := range g.disk {
				g.disk[p] = "y"
			}
		}, StateDiskChanged, "snapshot_restore"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCluster()
			f.onTransition = func(action string, g *fakeGuest) {
				if action == tc.on {
					tc.fault(g)
				}
			}
			rep, events := runCanary(t, f, canaryConfig(tc.mix))
			c := check(rep, "state_loss")
			if rep.Pass || c == nil || c.Status != "fail" || c.Final == 0 {
				t.Fatalf("state loss passed: %+v\n%s", c, Markdown(rep))
			}
			sl := rep.StateLoss
			if sl.ByKind[tc.kind] == 0 || sl.ByKind[tc.kind] != len(sl.Losses) || sl.ByStep[tc.step] != len(sl.Losses) || c.Final != float64(len(sl.Losses)) {
				t.Fatalf("typed result wrong: %+v", sl)
			}
			if !strings.Contains(c.Detail, string(tc.kind)+"=") {
				t.Fatalf("detail lacks the kind: %s", c.Detail)
			}
			for _, l := range sl.Losses {
				if l.Kind != tc.kind || l.Step != tc.step || l.Machine == "" || l.Time.IsZero() {
					t.Fatalf("loss record %+v", l)
				}
			}
			lost := 0
			for _, e := range events {
				if e.Action == ActionCanaryVerify && e.Outcome == "failure" {
					if e.Error != "state_"+string(tc.kind) {
						t.Fatalf("event category %q", e.Error)
					}
					lost++
				}
			}
			if lost != len(sl.Losses) {
				t.Fatalf("events %d, losses %d", lost, len(sl.Losses))
			}
			if md := Markdown(rep); !strings.Contains(md, "| "+tc.step+" | "+string(tc.kind)+" |") {
				t.Fatalf("markdown lacks the loss row:\n%s", md)
			}
		})
	}
}

func TestStateCanaryOffByDefault(t *testing.T) {
	f := newFakeCluster()
	var dir string
	rep := runFake(t, f, func(c *Config) { dir = c.OutputDirectory })
	if c := check(rep, "state_loss"); c == nil || c.Status != "skipped" || rep.StateLoss != nil {
		t.Fatalf("state_loss without canaries: %+v %+v", c, rep.StateLoss)
	}
	if len(f.canaryLog) != 0 || f.restores != 0 {
		t.Fatalf("canary commands or restores ran without configuration: %v %d", f.canaryLog, f.restores)
	}
	b, _ := os.ReadFile(filepath.Join(dir, RunFile))
	if strings.Contains(string(b), "state_canary") || strings.Contains(string(b), "snapshot_restore") {
		t.Fatalf("run.json of an unchanged configuration changed:\n%s", b)
	}
}

func TestStateCanaryNoVerificationFails(t *testing.T) {
	// Canaries on but nothing verified (only creates): no evidence, fail.
	f := newFakeCluster()
	rep, _ := runCanary(t, f, canaryConfig(Mix{Create: 1}))
	c := check(rep, "state_loss")
	if c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "no verification completed") || rep.StateLoss.Planted == 0 {
		t.Fatalf("state_loss with no verification: %+v %+v", c, rep.StateLoss)
	}
}

func TestStateCanaryRAMUnsupported(t *testing.T) {
	f := newFakeCluster()
	f.notTmpfs = true
	rep, events := runCanary(t, f, canaryConfig(Mix{Create: 1, CheckpointCycle: 3}))
	sl := rep.StateLoss
	if sl.PlantFailures == 0 || sl.Verified == 0 || len(sl.Losses) != 0 {
		t.Fatalf("summary %+v", sl)
	}
	for _, e := range events {
		if e.Action == ActionCanaryPlant && e.Outcome == "failure" && e.Error != "canary_unsupported" {
			t.Fatalf("plant failure category %q", e.Error)
		}
	}
	for _, op := range f.canaryLog {
		if strings.HasPrefix(op, "ram-verify:") {
			t.Fatalf("RAM verified although no RAM canary was planted: %v", f.canaryLog)
		}
	}
	if c := check(rep, "state_loss"); c.Status != "pass" {
		t.Fatalf("disk-only verification must pass state_loss: %+v", c)
	}
}

func TestStateCanaryDisableRAM(t *testing.T) {
	f := newFakeCluster()
	rep, _ := runCanary(t, f, func(c *Config) {
		canaryConfig(Mix{Create: 1, CheckpointCycle: 2, StopStart: 2})(c)
		c.StateCanary.DisableRAM = true
	})
	for _, op := range f.canaryLog {
		if strings.HasPrefix(op, "ram-") {
			t.Fatalf("RAM canary used with disable_ram: %v", f.canaryLog)
		}
	}
	if !rep.Pass || rep.StateLoss.Verified == 0 {
		t.Fatalf("disk-only run:\n%s", Markdown(rep))
	}
}

func TestStateCanaryRestoreOfCleanSourceKeepsMarkers(t *testing.T) {
	// The restored machine inherits the source's markers: a later
	// stop_start on it verifies them too, and its own RAM canary is new.
	f := newFakeCluster()
	ctx := context.Background()
	r, _ := drainRunner(t, f, false, nil, nil)
	r.Cfg.StateCanary = &StateCanary{}
	r.Cfg.StateCanary.validate()
	r.Rand = func(int) int { return 0 }
	if !r.runAction(ctx, 1, "create") {
		t.Fatal("create")
	}
	if !r.runAction(ctx, 1, "snapshot_restore") {
		t.Fatal("restore")
	}
	var source, restored *fleetMachine
	for _, m := range r.fleet.all() {
		if m.label == "m00001" {
			source = m
		} else {
			restored = m
		}
	}
	if source == nil || restored == nil || source.state != "stopped" || restored.state != "running" {
		t.Fatalf("fleet after restore: %+v %+v", source, restored)
	}
	sc, rc := r.canaryOf(source), r.canaryOf(restored)
	if len(rc.disk) != 2 || fmt.Sprint(rc.disk) != fmt.Sprint(sc.disk) || rc.ram == "" || rc.ram == sc.ram {
		t.Fatalf("restored canary %+v source %+v", rc, sc)
	}
	f.mu.Lock()
	g := f.guests[restored.id]
	f.mu.Unlock()
	for _, d := range rc.disk {
		sum := sha256.Sum256([]byte(g.disk[d.path]))
		if hex.EncodeToString(sum[:]) != d.sha {
			t.Fatalf("restored disk %s does not hold the source marker", d.path)
		}
	}
	if g.ram[DefaultCanaryRAMDirectory] != rc.ram || !g.proc[rc.ram] {
		t.Fatalf("restored machine lacks its RAM canary: %+v", g)
	}
	if f.snapshots["s0002"] != "deleted" {
		t.Fatalf("restore snapshot not deleted: %v", f.snapshots)
	}
	// The source is stopped and keeps its markers; the restored machine is
	// at max: a second restore has no room with max_machines 2.
	r.Cfg.MaxMachines = 2
	if r.runAction(ctx, 1, "snapshot_restore") {
		t.Fatal("restore ran beyond max_machines")
	}
	if r.fleet.pending != 0 {
		t.Fatalf("pending creates leaked: %d", r.fleet.pending)
	}
}

func TestSnapshotRestoreFailuresReleaseReservation(t *testing.T) {
	ctx := context.Background()
	f := newFakeCluster()
	f.failRestore = true
	r, _ := drainRunner(t, f, false, nil, nil)
	r.Rand = func(int) int { return 0 }
	r.runAction(ctx, 1, "create")
	if !r.runAction(ctx, 1, "snapshot_restore") {
		t.Fatal("restore precondition")
	}
	if r.fleet.pending != 0 || len(r.fleet.all()) != 1 {
		t.Fatalf("failed restore left pending %d machines %d", r.fleet.pending, len(r.fleet.all()))
	}
	f.mu.Lock()
	st := f.snapshots["s0002"]
	f.mu.Unlock()
	if st != "deleted" {
		t.Fatalf("snapshot of a failed restore not deleted: %q", st)
	}
	// No machine at all: the precondition fails and nothing is reserved.
	r2, _ := drainRunner(t, newFakeCluster(), false, nil, nil)
	if r2.runAction(ctx, 1, "snapshot_restore") || r2.fleet.pending != 0 {
		t.Fatalf("restore without machines: pending %d", r2.fleet.pending)
	}
	// A stuck snapshot: no restore, the reservation is released.
	f3 := newFakeCluster()
	f3.snapshotStuck = true
	r3, _ := drainRunner(t, f3, false, nil, nil)
	r3.Rand = func(int) int { return 0 }
	r3.runAction(ctx, 1, "create")
	c3, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	r3.runAction(c3, 1, "snapshot_restore")
	if r3.fleet.pending != 0 || f3.restores != 0 {
		t.Fatalf("stuck snapshot: pending %d restores %d", r3.fleet.pending, f3.restores)
	}
}

func TestStateCanaryLossPreservesMachine(t *testing.T) {
	f := newFakeCluster()
	f.onTransition = func(action string, g *fakeGuest) {
		if action == "resume" {
			g.proc = map[string]bool{}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, c := runPreserve(t, ctx, f, true, func(c *Config) {
		c.StateCanary = &StateCanary{}
		c.StateCanary.validate()
	})
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil || p.Failure.Action != ActionCanaryVerify || p.Failure.Error != "state_ram_process_lost" || p.Failure.Step != "checkpoint_cycle" || len(p.Kept) != 1 || p.Kept[0].State != "running" {
		t.Fatalf("record %+v: %v", p, err)
	}
	if rep.Pass || check(rep, "state_loss").Status != "fail" {
		t.Fatalf("kept state loss passed:\n%s", Markdown(rep))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.machines[p.Kept[0].MachineID] == nil {
		t.Fatal("kept machine was drained")
	}
}

func TestNoVerificationAfterAFailedLifecycleStep(t *testing.T) {
	// A start or resume that failed leaves nothing to verify: no canary
	// command runs on a machine that is not running.
	for _, action := range []string{"stop_start", "checkpoint_cycle"} {
		f := newFakeCluster()
		ctx := context.Background()
		r, c := drainRunner(t, f, false, nil, nil)
		r.Cfg.StateCanary = &StateCanary{}
		r.Cfg.StateCanary.validate()
		r.Rand = func(int) int { return 0 }
		r.runAction(ctx, 1, "create")
		f.failAct = func(_ *fakeCluster, a, _ string) bool { return a == "start" || a == "resume" }
		r.runAction(ctx, 1, action)
		for _, e := range eventsOf(t, c.OutputDirectory) {
			if e.Action == ActionCanaryVerify || (e.Action == ActionCanaryPlant && e.Step != "create") {
				t.Fatalf("%s: canary event after a failed step: %+v", action, e)
			}
		}
	}
}

func TestCanaryKeptMachineGetsNoFurtherCommand(t *testing.T) {
	// A failed disk plant under preserve_on_failure keeps the machine: the
	// RAM plant that would follow must not run, and the record's last
	// success stays the create.
	f := newFakeCluster()
	f.failDiskPlant = true
	ctx := context.Background()
	r, c := drainRunner(t, f, true, nil, nil)
	r.Cfg.StateCanary = &StateCanary{}
	r.Cfg.StateCanary.validate()
	r.runAction(ctx, 1, "create")
	if strings.Join(f.canaryLog, ",") != "disk-plant:m0001" {
		t.Fatalf("guest commands after the kept failure: %v", f.canaryLog)
	}
	var plants []Event
	for _, e := range eventsOf(t, c.OutputDirectory) {
		if e.Action == ActionCanaryPlant {
			plants = append(plants, e)
		}
	}
	if len(plants) != 1 || plants[0].Outcome != "failure" || plants[0].Error != "exec_nonzero" {
		t.Fatalf("plant events %+v", plants)
	}
	if err := r.finishPreserved(); err != nil {
		t.Fatal(err)
	}
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil || p.Failure.Action != ActionCanaryPlant || p.Failure.Step != "create" || len(p.Kept) != 1 || p.Kept[0].LastSuccess == nil || p.Kept[0].LastSuccess.Action != "create" {
		t.Fatalf("record %+v: %v", p, err)
	}
	// Every later canary step is refused on the kept machine, unrecorded.
	m := r.fleet.all()[0]
	r.setCanary(m, func(c *machineCanary) { c.disk = []diskMarker{{path: "/a/b", sha: "x"}} })
	if err := r.verify(ctx, 1, "stop_start", m); err != errCanaryKept {
		t.Fatalf("verify on a kept machine: %v", err)
	}
	if len(f.canaryLog) != 1 || len(eventsOf(t, c.OutputDirectory)) != 2 {
		t.Fatalf("a refused canary command ran or was recorded: %v", f.canaryLog)
	}
}

func TestCanaryExitCodesAndCategories(t *testing.T) {
	for code, want := range map[int]string{
		0: "", 80: "state_disk_missing", 81: "state_disk_changed", 82: "state_ram_missing", 83: "state_ram_changed",
		84: "state_ram_process_lost", 85: "canary_unsupported", 1: "exec_nonzero", 2: "exec_nonzero", 79: "exec_nonzero", 86: "exec_nonzero", 127: "exec_nonzero",
	} {
		if got := errorCategory(canaryExitError(code)); got != want {
			t.Fatalf("exit %d: %q, want %q", code, got, want)
		}
	}
	var lost *StateLossError
	if !errors.As(canaryExitError(84), &lost) || lost.Kind != StateRAMProcessLost || lost.Error() != "state loss: ram_process_lost" {
		t.Fatalf("typed error %+v", lost)
	}
	argv := canaryArgv("disk-verify", "/a/b", "h")
	if len(argv) != 7 || argv[0] != "/bin/sh" || argv[1] != "-c" || argv[2] != canaryScript || argv[3] != "agents-cloud-soak" || argv[6] != "h" {
		t.Fatalf("argv %q", argv)
	}
}

func TestStateLossSummaryCounts(t *testing.T) {
	now := time.Now().UTC()
	ev := []Event{
		{Action: ActionCanaryPlant, Outcome: "success"},
		{Action: ActionCanaryPlant, Outcome: "failure", Error: "canary_unsupported"},
		{Action: ActionCanaryVerify, Outcome: "success", Step: "stop_start"},
		{Action: ActionCanaryVerify, Outcome: "failure", Error: "timeout", Step: "stop_start"},
		{Action: ActionCanaryVerify, Outcome: "failure", Error: "state_disk_changed", Step: "checkpoint_cycle", Machine: "m00002", Time: now},
		{Action: ActionCanaryVerify, Outcome: "failure", Error: "state_bogus", Step: "checkpoint_cycle"},
		{Action: "create", Outcome: "failure", Error: "state_disk_missing"},
	}
	s := stateLossOf(ev)
	if s.Planted != 1 || s.PlantFailures != 1 || s.Verified != 1 || s.Unverified != 2 || len(s.Losses) != 1 || s.ByKind[StateDiskChanged] != 1 || s.ByStep["checkpoint_cycle"] != 1 || len(s.ByKind) != 1 {
		t.Fatalf("%+v", s)
	}
	if l := s.Losses[0]; l.Machine != "m00002" || !l.Time.Equal(now) || l.Kind != StateDiskChanged {
		t.Fatalf("%+v", l)
	}
	info := RunInfo{StateCanary: true}
	var rep Report
	c := stateLossCheck(info, ev, &rep)
	if c.Status != "fail" || c.Final != 1 || !strings.Contains(c.Detail, "verified=1 lost=1 unverified=2 planted=1 plant_failures=1; disk_changed=1") || rep.StateLoss == nil {
		t.Fatalf("%+v", c)
	}
	c = stateLossCheck(info, ev[:3], &rep)
	if c.Status != "pass" || c.Final != 0 || strings.Contains(c.Detail, "no verification") {
		t.Fatalf("%+v", c)
	}
}

func TestStateCanaryConfig(t *testing.T) {
	base := func() Config {
		return Config{Origin: "https://cp.example.test", StateDirectory: "/tmp/s", Email: "a@b", PasswordFile: "/tmp/pw", Project: "p", Template: "t", OutputDirectory: "/tmp/o", Duration: Duration{time.Hour}, Workers: 1, MaxMachines: 1, Mix: Mix{Create: 1}, Targets: []Target{{Name: "cp", URL: "http://127.0.0.1:9464/metrics"}}}
	}
	c := base()
	c.StateCanary = &StateCanary{}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(c.StateCanary.DiskPaths) != fmt.Sprint(DefaultCanaryDiskPaths) || c.StateCanary.RAMDirectory != DefaultCanaryRAMDirectory || c.StateCanary.DisableRAM {
		t.Fatalf("defaults %+v", c.StateCanary)
	}
	c = base()
	c.StateCanary = &StateCanary{DiskPaths: []string{"/srv/m"}, RAMDirectory: "/dev/shm/soak"}
	if err := c.Validate(); err != nil || len(c.StateCanary.DiskPaths) != 1 {
		t.Fatalf("custom paths: %v", err)
	}
	nine := make([]string, 9)
	for i := range nine {
		nine[i] = fmt.Sprintf("/m/%d", i)
	}
	for _, bad := range []StateCanary{
		{DiskPaths: []string{"relative/m"}},
		{DiskPaths: []string{"/m"}},
		{DiskPaths: []string{"/"}},
		{DiskPaths: []string{"/a/../b"}},
		{DiskPaths: []string{"/a/./b"}},
		{DiskPaths: []string{"/a//b"}},
		{DiskPaths: []string{"/a/b/"}},
		{DiskPaths: []string{"/a b/c"}},
		{DiskPaths: []string{"/a/$(x)"}},
		{DiskPaths: []string{"/a/b", "/a/b"}},
		{DiskPaths: nine},
		{RAMDirectory: "/run"},
		{RAMDirectory: "run/x"},
		{DiskPaths: []string{"/a/b"}, RAMDirectory: "/a/b"},
		{DiskPaths: []string{"/" + strings.Repeat(strings.Repeat("a", 16)+"/", 15) + "b"}},
		{DiskPaths: []string{"/" + strings.Repeat("a/", 16) + "b"}},
	} {
		c := base()
		b := bad
		c.StateCanary = &b
		if err := c.Validate(); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	c = base()
	c.Mix.SnapshotRestore = -1
	if err := c.Validate(); err == nil {
		t.Fatal("accepted a negative snapshot_restore weight")
	}
	// Earlier configurations load unchanged; the new fields load strictly.
	dir := t.TempDir()
	good := `{"origin":"https://cp.example.test","state_directory":"/tmp/s","email":"a@b","password_file":"/tmp/pw","project":"p","template":"t","output_directory":"/tmp/o","duration":"1h","workers":2,"max_machines":4,"mix":{"create":1},"targets":[{"name":"cp","url":"http://127.0.0.1:9464/metrics"}]}`
	write := func(body string) string {
		p := filepath.Join(dir, fmt.Sprintf("c%d.json", time.Now().UnixNano()))
		os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	old, err := LoadConfig(write(good))
	if err != nil || old.StateCanary != nil || old.Mix.SnapshotRestore != 0 {
		t.Fatalf("old config: %+v %v", old, err)
	}
	on, err := LoadConfig(write(strings.Replace(good, `"mix":{"create":1}`, `"mix":{"create":1,"snapshot_restore":2},"state_canary":{"disable_ram":true}`, 1)))
	if err != nil || on.StateCanary == nil || !on.StateCanary.DisableRAM || len(on.StateCanary.DiskPaths) != 2 || on.Mix.SnapshotRestore != 2 {
		t.Fatalf("new config: %+v %v", on, err)
	}
	if _, err := LoadConfig(write(strings.Replace(good, `"mix":{"create":1}`, `"mix":{"create":1},"state_canary":{"ram":true}`, 1))); err == nil {
		t.Fatal("unknown state_canary field accepted")
	}
}

func TestRestoreResponseDecoded(t *testing.T) {
	id, op, err := decodeRestore([]byte(`{"machine":{"id":"m1","current_operation_id":"o1"},"fork_disclosure":null}`))
	if err != nil || id != "m1" || op != "o1" {
		t.Fatalf("%q %q %v", id, op, err)
	}
	for _, bad := range []string{`{}`, `{"machine":null}`, `{"machine":{"id":""}}`, `not json`} {
		if _, _, err := decodeRestore([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// shellCanary runs the real canary script the way the guest agent runs exec:
// in its own process group, which is killed once the leader exits.
func shellCanary(t *testing.T, ops ...string) int {
	t.Helper()
	argv := canaryArgv(ops...)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	err := cmd.Run()
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0
}

func needShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the canary script targets Linux guests")
	}
	for _, tool := range []string{"/bin/sh", "setsid", "sha256sum", "stat", "tr", "grep", "sync"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
}

func fsType(t *testing.T, dir string) string {
	t.Helper()
	out, err := exec.Command("stat", "-f", "-c", "%T", dir).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestCanaryScriptDiskMarkers(t *testing.T) {
	needShell(t)
	p := filepath.Join(t.TempDir(), "nested", "dir", "marker")
	if code := shellCanary(t, "disk-plant", p, "first"); code != 0 {
		t.Fatalf("plant: %d", code)
	}
	if code := shellCanary(t, "disk-plant", p, "content-1"); code != 0 {
		t.Fatalf("re-plant: %d", code)
	}
	if b, _ := os.ReadFile(p); string(b) != "content-1" {
		t.Fatalf("marker holds %q", b)
	}
	if _, err := os.Stat(p + ".tmp"); err == nil {
		t.Fatal("temporary file left")
	}
	for _, tc := range []struct {
		name  string
		setup func()
		hash  string
		want  int
	}{
		{"intact", func() {}, shaHex("content-1"), 0},
		{"wrong hash", func() {}, shaHex("content-2"), exitDiskChanged},
		{"changed", func() { os.WriteFile(p, []byte("content-2"), 0o600) }, shaHex("content-1"), exitDiskChanged},
		{"truncated", func() { os.WriteFile(p, nil, 0o600) }, shaHex("content-1"), exitDiskChanged},
		{"missing", func() { os.Remove(p) }, shaHex("content-1"), exitDiskMissing},
		{"directory", func() { os.Mkdir(p, 0o700) }, shaHex("content-1"), exitDiskMissing},
	} {
		tc.setup()
		if code := shellCanary(t, "disk-verify", p, tc.hash); code != tc.want {
			t.Fatalf("%s: exit %d, want %d", tc.name, code, tc.want)
		}
	}
	// Operations run in order and stop at the first failure.
	q := filepath.Join(t.TempDir(), "m")
	if code := shellCanary(t, "disk-verify", q, shaHex("x"), "disk-plant", q, "x"); code != exitDiskMissing {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(q); err == nil {
		t.Fatal("an operation after a failure ran")
	}
	if code := shellCanary(t, "disk-plant", q, "x", "disk-verify", q, shaHex("x")); code != 0 {
		t.Fatalf("plant then verify: %d", code)
	}
	if code := shellCanary(t, "bogus", q, "x"); code != 2 {
		t.Fatalf("unknown op: %d", code)
	}
	if code := shellCanary(t, "disk-verify", q); code != 2 {
		t.Fatalf("incomplete triple: %d", code)
	}
}

func TestCanaryScriptRAM(t *testing.T) {
	needShell(t)
	base := t.TempDir()
	if fsType(t, base) != "tmpfs" {
		base = "/dev/shm"
		if _, err := os.Stat(base); err != nil || fsType(t, base) != "tmpfs" {
			t.Skip("no tmpfs directory available")
		}
	}
	dir := filepath.Join(base, fmt.Sprintf("soak-canary-%d", time.Now().UnixNano()))
	var planted []int
	t.Cleanup(func() {
		for _, p := range planted {
			if p > 1 {
				syscall.Kill(-p, syscall.SIGKILL)
			}
		}
		os.RemoveAll(dir)
	})
	pidOf := func() int {
		b, err := os.ReadFile(filepath.Join(dir, "pid"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if code := shellCanary(t, "ram-plant", dir, "tok1"); code != 0 {
		t.Fatalf("plant: %d", code)
	}
	p := pidOf()
	planted = append(planted, p)
	// The canary process left the exec's process group, which shellCanary
	// killed, and survives it.
	if code := shellCanary(t, "ram-verify", dir, "tok1"); code != 0 {
		t.Fatalf("verify after the exec group was killed: %d", code)
	}
	if pg, _ := syscall.Getpgid(p); pg != p {
		t.Fatalf("canary process group %d, pid %d", pg, p)
	}
	if code := shellCanary(t, "ram-verify", dir, "tok2"); code != exitRAMChanged {
		t.Fatalf("other token: %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "pid.new")); err == nil {
		t.Fatal("pid.new left")
	}
	syscall.Kill(-p, syscall.SIGKILL)
	deadline := time.Now().Add(10 * time.Second)
	code := 0
	for time.Now().Before(deadline) {
		if code = shellCanary(t, "ram-verify", dir, "tok1"); code == exitRAMProcessLost {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code != exitRAMProcessLost {
		t.Fatalf("killed process: %d", code)
	}
	if code := shellCanary(t, "ram-plant", dir, "tok3"); code != 0 {
		t.Fatalf("re-plant: %d", code)
	}
	p3 := pidOf()
	planted = append(planted, p3)
	if p3 == p || shellCanary(t, "ram-verify", dir, "tok3") != 0 {
		t.Fatalf("re-planted canary not verified (pid %d after %d)", p3, p)
	}
	// A pid file naming another process (this test) is not the canary.
	os.WriteFile(filepath.Join(dir, "pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
	if code := shellCanary(t, "ram-verify", dir, "tok3"); code != exitRAMProcessLost {
		t.Fatalf("foreign pid: %d", code)
	}
	// A path that resolves to the canary's /proc entry is still refused:
	// the pid file must hold a plain number.
	for _, bad := range []string{"", "abc\n", "1 2\n", "-1\n", "1/../" + strconv.Itoa(p3) + "\n", "self\n"} {
		os.WriteFile(filepath.Join(dir, "pid"), []byte(bad), 0o600)
		if code := shellCanary(t, "ram-verify", dir, "tok3"); code != exitRAMProcessLost {
			t.Fatalf("pid file %q: %d", bad, code)
		}
	}
	os.Remove(filepath.Join(dir, "pid"))
	if code := shellCanary(t, "ram-verify", dir, "tok3"); code != exitRAMProcessLost {
		t.Fatalf("missing pid file: %d", code)
	}
	os.Remove(filepath.Join(dir, "canary"))
	if code := shellCanary(t, "ram-verify", dir, "tok3"); code != exitRAMMissing {
		t.Fatalf("missing canary: %d", code)
	}
	// A directory that is not tmpfs is refused before anything starts.
	wd, _ := os.Getwd()
	disk, err := os.MkdirTemp(wd, "soak-not-tmpfs-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(disk)
	if fsType(t, disk) != "tmpfs" {
		if code := shellCanary(t, "ram-plant", disk, "tok4"); code != exitNotTmpfs {
			t.Fatalf("non-tmpfs: %d", code)
		}
		if _, err := os.Stat(filepath.Join(disk, "canary")); err == nil {
			t.Fatal("canary written on non-tmpfs")
		}
	}
}
