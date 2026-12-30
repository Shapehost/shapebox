package androidacceptance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidorientation"
	"github.com/shapehost/shapebox/internal/androidruntime"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

// world is one fake control plane, node observer and Android device set. By
// default every assertion passes; faults break exactly one behavior.
type world struct {
	now      time.Time
	faults   map[string]int // fault -> 1-based occurrence to break (-1 = always)
	hits     map[string]int
	machines map[string]*fakeMachine
	cps      map[string]*machines.CheckpointOperation
	snaps    map[string]*machines.Snapshot
	seq      int
	evidence map[string][]byte
	// lastRuntime is the newest runtime (current) operation the fake CP
	// assigned; node resources are keyed by it, as on a real node.
	lastRuntime string
	// apks maps an M6-04 app APK hash to its fake package behaviour.
	apks map[string]fakeAPK
	// viewerLimit, when positive, refuses a viewer beyond that many open
	// at once with a typed 429, as the per-user desktop stream pool does.
	viewerLimit, openViewers int
	// uploads holds each machine's guest file names; the guest never
	// overwrites a file, so a repeated name is refused.
	uploads map[string]bool
}

type fakeAPK struct {
	pkg     string
	refused bool
}

type fakeMachine struct {
	m         machines.Machine
	boot      int
	container string
	epoch     string
	ready     int // readiness polls this boot
	phase     string
	app       *appState
	display   string
	installed bool
	resumes   int
	identity  Identity
	snapshot  string // newest checkpoint
	// M6-04: installed app packages, their durable generations (kept across
	// stop/start and copied on fork) and the foreground package.
	packages   map[string]bool
	data       map[string]int
	foreground string
}

type appState struct {
	launched bool
	taps     int
	swipe    string
}

func TestQualificationPlacement(t *testing.T) {
	// Shared Python comparison vector for a*32 and b*64.
	const target = "bbd1a9b3041a705fa0baf3ceda086a6877db387ce728c5de5791205513608e65"
	w := newWorld()
	w.faults["bound_target"] = -1
	d := driver(w, 2)
	d.Config.ExpectedTargetSHA256 = target
	if r := d.Run(t.Context()); !r.Passed || r.Identity["qualification_target_sha256"] != target {
		t.Fatalf("matching placement: %v", r.Failures)
	}
	for _, tc := range []struct{ fault, phase, assertion string }{
		{"wrong_node", "cold", "M6-01.cold_readiness"},
		{"fork_delete_drift", "restart", "M6-03.placement"},
		{"transient_stop_drift", "restart", "M6-01.stop"},
		{"wrong_generation_fork", "fork", "M6-03.fork_readiness"},
		{"wrong_generation_restart", "restart", "M6-01.cold_restart_readiness"},
		{"wrong_generation_resume", "resume", "M0-10.resume"},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			w := newWorld()
			w.faults["bound_target"], w.faults[tc.fault] = -1, -1
			if tc.fault == "transient_stop_drift" || tc.fault == "fork_delete_drift" {
				w.faults[tc.fault] = 1
			}
			d := driver(w, 2)
			d.Config.ExpectedTargetSHA256 = target
			r := d.Run(t.Context())
			if r.Passed || !failedIDs(r)[tc.assertion] || w.hits["observed:"+tc.phase] != 0 {
				t.Fatalf("placement drift: %v %v", r.Failures, w.hits)
			}
			if !failedIDs(r)["teardown.leaks"] || r.Teardown["passed"] != false {
				t.Fatal("certified cleanup after placement drift")
			}
			if tc.phase == "cold" && w.machines[r.Identity["machine_id"]].m.ObservedState != "deleted" {
				t.Fatal("misplaced source left behind")
			}
			if (tc.phase == "fork" || tc.fault == "fork_delete_drift") && r.Identity["cold_restart_operation_id"] != "" {
				t.Fatal("restarted source after misplaced fork")
			}
		})
	}
	w = newWorld()
	d = driver(w, 2)
	d.Config.ExpectedTargetSHA256 = "invalid"
	if r := d.Run(t.Context()); r.Passed || w.hits["create"] != 0 {
		t.Fatal("invalid target admitted")
	}
}

func newWorld() *world {
	return &world{now: time.Unix(1_800_000_000, 0), faults: map[string]int{}, hits: map[string]int{}, machines: map[string]*fakeMachine{}, cps: map[string]*machines.CheckpointOperation{}, snaps: map[string]*machines.Snapshot{}, evidence: map[string][]byte{}, apks: map[string]fakeAPK{}, uploads: map[string]bool{}}
}

// hit counts one occurrence of point and reports whether it is faulted.
func (w *world) hit(point string) bool {
	w.hits[point]++
	n, ok := w.faults[point]
	return ok && (n == -1 || n == w.hits[point])
}

func (w *world) on(point string) bool { n, ok := w.faults[point]; return ok && n == -1 }

func (w *world) id() string { w.seq++; return fmt.Sprintf("%032x", w.seq) }

func hexN(n, size int) string { return fmt.Sprintf("%0*x", size, n) }

var errFake = errors.New("fake failure")

func (w *world) newBoot(f *fakeMachine) {
	w.seq++
	f.boot = w.seq
	f.epoch = hexN(w.seq, 64)
	f.ready = 0
	f.display = hexN(w.seq, 32)
	f.app = &appState{swipe: SwipeNone}
	f.identity.OSMachineID, f.identity.Hostname, f.identity.SSHHostKeys = hexN(w.seq, 64), hexN(w.seq+1, 64), hexN(w.seq+2, 64)
}

func (f *fakeMachine) binding() androidops.Binding {
	return androidops.Binding{Version: 2, GuestBootID: fmt.Sprintf("%08x-0000-0000-0000-%012x", f.boot, f.boot), AgentEpoch: hexN(f.boot, 32), ProfileSHA256: hexN(7, 64), ContainerID: f.container, ContainerEpoch: f.epoch}
}

// --- API ---

// Every fake call returns the context error once its context ends, as the
// real client, observer, viewer and pause do.
type fakeAPI struct{ w *world }

func (a fakeAPI) Templates(ctx context.Context) ([]machines.Template, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if a.w.hit("templates") {
		return nil, errFake
	}
	shape := hostruntime.AndroidRuntimeShape()
	t := machines.Template{ID: "tmpl", AndroidActions: true, Spec: machines.TemplateSpec{
		ArtifactPolicyID: "policy", RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(),
		VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB},
		Android: &machines.AndroidTemplate{Limitations: androidruntime.TemplateLimitations(), SnapshotDisks: androidruntime.SnapshotDisks(), WritableMounts: androidruntime.WritableMounts(), ForkDisclosure: androidruntime.AndroidForkDisclosure()}}
	if !a.w.on("legacy_disclosure") {
		top := androidruntime.AndroidForkDisclosure()
		if a.w.on("template_linux_disclosure") {
			top = machines.LinuxForkDisclosure()
		}
		if a.w.on("template_wrong_reset") {
			top.Reset = append(top.Reset, "android_device_identifiers")
		}
		t.ForkDisclosure = &top
	}
	if a.w.on("template_duplicate") {
		return []machines.Template{t, t}, nil
	}
	if a.w.on("template_missing") {
		t.ID = "other"
	}
	if a.w.on("template_data_mount_missing") {
		t.Android.WritableMounts = t.Android.WritableMounts[:2]
	}
	if a.w.on("template_snapshot_data_missing") {
		t.Android.SnapshotDisks = t.Android.SnapshotDisks[:1]
	}
	if a.w.on("template_missing_policy") {
		t.Spec.ArtifactPolicyID = ""
	}
	if a.w.on("template_disk_budget") {
		t.Spec.DiskMiB--
	}
	if a.w.on("template_shape") {
		t.Spec.RuntimeProfile = nil
	}
	if a.w.on("raw_adb_offered") {
		t.Android.Limitations.RawADB = true
	}
	if a.w.on("template_disclosure") {
		t.Android.ForkDisclosure.Copied = nil
	}
	return []machines.Template{t}, nil
}

func (a fakeAPI) add(container string) *fakeMachine {
	id := a.w.id()
	f := &fakeMachine{m: machines.Machine{ID: id, ProjectID: fixtureProject, TemplateID: "tmpl", Generation: 1, AssignmentID: a.w.id(), AssignmentEpoch: 1, NodeGenerationSHA256: hexN(1, 64), OperationID: a.w.id(), NodeID: "node-a", DesiredState: "running", ObservedState: "running", RuntimeCurrent: true}, container: container, packages: map[string]bool{}, data: map[string]int{}}
	if a.w.on("bound_target") {
		f.m.NodeID, f.m.NodeGenerationSHA256 = strings.Repeat("a", 32), strings.Repeat("b", 64)
	}
	f.m.CurrentOperationID = f.m.OperationID
	a.w.newBoot(f)
	f.identity.AndroidID, f.identity.ADBKeys = hexN(99, 64), hexN(98, 64)
	a.w.machines[id] = f
	return f
}

func (a fakeAPI) CreateMachine(ctx context.Context, _, template string) (machines.Machine, error) {
	if e := ctx.Err(); e != nil {
		return machines.Machine{}, e
	}
	if a.w.hit("create") {
		return machines.Machine{}, errFake
	}
	f := a.add(hexN(4242, 64))
	f.phase = "cold"
	if a.w.on("wrong_node") {
		f.m.NodeID = strings.Repeat("f", 32)
	}
	if a.w.on("changed_create_operation") {
		admission := f.m
		admission.OperationID = a.w.id()
		admission.CurrentOperationID = admission.OperationID
		return admission, nil
	}
	return f.m, nil
}

func (a fakeAPI) Machine(ctx context.Context, id string) (machines.Machine, error) {
	if e := ctx.Err(); e != nil {
		return machines.Machine{}, e
	}
	if a.w.on("machine_reads") {
		return machines.Machine{}, errFake
	}
	f, ok := a.w.machines[id]
	if !ok {
		return machines.Machine{}, errors.New("absent")
	}
	if f.phase == "fork" && f.m.ObservedState == "deleted" && a.w.hit("fork_delete_drift") {
		pending := f.m
		pending.ObservedState = "deleting"
		pending.NodeGenerationSHA256 = hexN(3, 64)
		return pending, nil
	}
	if f.m.ObservedState == "stopped" {
		row := f.m
		switch {
		case a.w.hit("stop_desired_running"):
			row.DesiredState = "running"
		case a.w.hit("stop_not_current"):
			row.RuntimeCurrent = false
		case a.w.hit("stop_no_operation"):
			row.LifecycleOperationID = ""
		case a.w.hit("stop_held"):
			row.CheckpointHeld = true
		case a.w.hit("transient_stop_drift"):
			row.ObservedState = "stopping"
			row.NodeGenerationSHA256 = hexN(3, 64)
		}
		return row, nil
	}
	if f.phase == "restart" && a.w.hit("pending_restart_operation") {
		pending := f.m
		pending.ObservedState, pending.RuntimeCurrent = "pending", false
		pending.CurrentOperationID = hexN(0xffff, 32)
		return pending, nil
	}
	return f.m, nil
}

func failName(w *world, name string) bool {
	for k := range w.faults {
		if label, ok := strings.CutPrefix(k, "name:"); ok && name == "ac-android-acce-"+label {
			return true
		}
	}
	return false
}

func (a fakeAPI) StartMachine(ctx context.Context, name, id string) (machines.Machine, error) {
	if e := ctx.Err(); e != nil {
		return machines.Machine{}, e
	}
	if failName(a.w, name) {
		return machines.Machine{}, errFake
	}
	f := a.w.machines[id]
	f.m.DesiredState, f.m.ObservedState, f.m.RuntimeCurrent = "running", "running", true
	f.m.Generation++
	f.m.AssignmentID = a.w.id()
	f.m.CurrentOperationID = a.w.id()
	if a.w.on("start_reuses_creation") {
		f.m.CurrentOperationID = f.m.OperationID
	}
	a.w.lastRuntime = f.m.CurrentOperationID
	keep, boot := f.app, f.boot
	a.w.newBoot(f)
	if a.w.on("start_same_boot") {
		f.boot = boot
	}
	f.phase = "restart"
	if a.w.on("wrong_generation_restart") {
		f.m.NodeGenerationSHA256 = hexN(2, 64)
	}
	if a.w.on("cold_data_lost") {
		f.data = map[string]int{}
	}
	if a.w.on("cold_keeps_ram") || a.w.on("cold_keeps_taps") {
		f.app = keep
		f.app.launched = true
		if a.w.on("cold_keeps_taps") {
			f.app.swipe = SwipeNone
		}
	}
	admission := f.m
	admission.ObservedState, admission.RuntimeCurrent = "pending", false
	// The first inventory poll can name a different runtime after start.
	switch {
	case a.w.on("later_restart"):
		f.m.CurrentOperationID = a.w.id()
		a.w.lastRuntime = f.m.CurrentOperationID
	case a.w.on("restart_assignment"):
		f.m.AssignmentID = a.w.id()
	case a.w.on("restart_epoch"):
		f.m.AssignmentEpoch++
	case a.w.on("restart_generation"):
		f.m.Generation++
	case a.w.on("restart_node_generation"):
		f.m.NodeGenerationSHA256 = hexN(2, 64)
	}
	return admission, nil
}

func (a fakeAPI) StopMachine(ctx context.Context, name, id string) (machines.StopRequest, error) {
	if e := ctx.Err(); e != nil {
		return machines.StopRequest{}, e
	}
	if failName(a.w, name) {
		return machines.StopRequest{}, errFake
	}
	f := a.w.machines[id]
	f.m.LifecycleOperationID = a.w.id()
	f.m.DesiredState, f.m.ObservedState, f.m.RuntimeCurrent = "stopped", "stopped", true
	// The snapshot API will echo the changed assignment. Its internal
	// consistency cannot establish continuity with create.
	switch {
	case a.w.hit("stop_assignment"):
		f.m.AssignmentID = a.w.id()
	case a.w.hit("stop_epoch"):
		f.m.AssignmentEpoch++
	case a.w.hit("stop_generation"):
		f.m.Generation++
	}
	if a.w.on("stop_hangs") {
		f.m.ObservedState = "running"
	}
	f.app.launched = false
	f.foreground = ""
	stop := machines.StopRequest{MachineID: id, OperationID: f.m.LifecycleOperationID, NodeID: f.m.NodeID,
		CreateOperationID: f.m.CurrentOperationID, CommandSHA256: hexN(8, 64), RequestedAt: a.w.now}
	switch {
	case a.w.hit("stop_other_operation"):
		stop.OperationID = a.w.id()
	case a.w.hit("stop_reused_start"):
		stop.OperationID = stop.CreateOperationID
		f.m.LifecycleOperationID = stop.OperationID
	case a.w.hit("stop_wrong_start"):
		stop.CreateOperationID = a.w.id()
	case a.w.hit("stop_other_machine"):
		stop.MachineID = a.w.id()
	case a.w.hit("stop_other_node"):
		stop.NodeID = a.w.id()
	case a.w.hit("stop_missing_command"):
		stop.CommandSHA256 = ""
	}
	return stop, nil
}

func (a fakeAPI) DeleteMachine(ctx context.Context, name, id string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if failName(a.w, name) {
		return errFake
	}
	f := a.w.machines[id]
	f.m.DesiredState, f.m.ObservedState, f.m.RuntimeCurrent = "deleted", "deleted", true
	if f.phase == "fork" && a.w.hit("held_fork_deletion") {
		f.m.CheckpointHeld = true
	}
	if f.phase == "fork" && a.w.hit("stale_fork_deletion") {
		f.m.RuntimeCurrent = false
	}
	if a.w.on("delete_hangs") {
		f.m.ObservedState = "stopped"
	}
	return nil
}

func (a fakeAPI) CheckpointAction(ctx context.Context, name, action, id string) (machines.CheckpointOperation, error) {
	if e := ctx.Err(); e != nil {
		return machines.CheckpointOperation{}, e
	}
	if failName(a.w, name) {
		return machines.CheckpointOperation{}, errFake
	}
	f := a.w.machines[id]
	switch action {
	case "suspend":
		c := a.suspend(f)
		if a.w.hit("suspend_aborts") {
			c.State = "aborted"
		}
		a.w.cps[c.ID] = c
		f.m.DesiredState, f.m.ObservedState, f.m.RuntimeCurrent = "suspended", "suspended", false
		f.snapshot = c.ID
		return *c, nil
	case "resume":
		c := a.w.cps[f.snapshot]
		c.State = "running"
		f.m.CurrentOperationID = a.w.id()
		a.w.lastRuntime = f.m.CurrentOperationID
		a.resume(f, c)
		if a.w.hit("cold_fallback") {
			c.ResumeCommand.Version = 4
		}
		f.m.DesiredState, f.m.ObservedState, f.m.RuntimeCurrent = "running", "running", true
		f.resumes++
		f.phase = "resume"
		if a.w.on("wrong_generation_resume") {
			f.m.NodeGenerationSHA256 = hexN(2, 64)
		}
		if a.w.hit("resume_new_boot") {
			a.w.newBoot(f)
		}
		if a.w.hit("resume_reset_app") {
			f.app.taps, f.app.swipe = 0, SwipeNone
		}
		for pkg := range f.data {
			if a.w.hit("resume_data_lost:" + pkg) {
				delete(f.data, pkg)
			} else if a.w.hit("resume_data_changed:" + pkg) {
				f.data[pkg]++
			}
		}
		if a.w.hit("resume_foreign_checkpoint") {
			other := *c
			other.ID = a.w.id()
			a.w.cps[other.ID] = &other
			return other, nil
		}
		return *c, nil
	case "checkpoint-delete":
		c := a.w.cps[f.snapshot]
		c.State = "retired"
		if a.w.hit("cleanup_manifest_changed") {
			c.SuspendReceipt.Manifest.Artifacts.Memory.SHA256 = hexN(888, 64)
		}
		a.cleanup(c)
		f.m.LifecycleOperationID = c.CleanupCommand.OperationID
		f.m.DesiredState, f.m.ObservedState, f.m.RuntimeCurrent = "deleted", "deleted", true
		return *c, nil
	}
	return machines.CheckpointOperation{}, errors.New("action")
}

func (a fakeAPI) Checkpoint(ctx context.Context, id string) (machines.CheckpointOperation, error) {
	if e := ctx.Err(); e != nil {
		return machines.CheckpointOperation{}, e
	}
	a.w.now = a.w.now.Add(time.Second)
	return *a.w.cps[id], nil
}

func (a fakeAPI) Collect(ctx context.Context, name, id string) (machines.CheckpointOperation, error) {
	if e := ctx.Err(); e != nil {
		return machines.CheckpointOperation{}, e
	}
	c := a.w.cps[id]
	c.State = "retired"
	a.collect(c)
	return *c, nil
}

func (a fakeAPI) CreateSnapshot(ctx context.Context, name, machine string) (machines.Snapshot, error) {
	if e := ctx.Err(); e != nil {
		return machines.Snapshot{}, e
	}
	if a.w.hit("snapshot_create") {
		return machines.Snapshot{}, errFake
	}
	m := a.w.machines[machine].m
	hash := hexN(8, 64)
	shape := hostruntime.AndroidRuntimeShape()
	cmd := hostruntime.SnapshotCommand{Version: 1, Action: "create", OperationID: a.w.id(), SnapshotID: a.w.id(), ProjectID: m.ProjectID,
		SourceMachineID: m.ID, SourceGeneration: m.Generation, SourceAssignmentID: m.AssignmentID, SourceAssignmentEpoch: m.AssignmentEpoch,
		SourceStartOperationID: m.CurrentOperationID, SourceStartCommandSHA256: hash, DiskOwnerOperationID: m.CurrentOperationID,
		SourceNodeID: m.NodeID, SourceNodeGenerationSHA256: m.NodeGenerationSHA256, StopOperationID: m.LifecycleOperationID,
		ShutdownEvidenceSHA256: hash, QualifiedProfileSHA256: hash, ArtifactPolicyID: "policy", InitrdSHA256: hexN(9, 64), KernelSHA256: hostruntime.AndroidKernelSHA256, RootFSSHA256: hash, DataDiskSHA256: hash,
		RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), IssuedAt: a.w.now}
	// Each substituted command is internally valid and its manifest is rehashed.
	switch {
	case a.w.on("snapshot_changed_command"):
		cmd.SourceStartCommandSHA256 = hexN(7, 64)
	case a.w.on("snapshot_no_initrd"):
		cmd.InitrdSHA256 = ""
	case a.w.on("snapshot_no_profile"):
		cmd.RuntimeProfile, cmd.RuntimeProfileSHA256 = nil, ""
	case a.w.on("snapshot_other_profile"):
		shape.VCPUs++
		cmd.RuntimeProfileSHA256 = shape.SHA256()
	case a.w.on("snapshot_other_policy"):
		cmd.ArtifactPolicyID = "another-policy"
	case a.w.on("snapshot_other_kernel"):
		cmd.KernelSHA256 = hash
	}
	if a.w.on("snapshot_owner") {
		cmd.DiskOwnerOperationID = a.w.id()
	}
	if a.w.on("snapshot_epoch") {
		cmd.SourceAssignmentEpoch++
	}
	manifest := hostruntime.SnapshotManifest{Version: 1, Command: cmd, Consistency: "offline", Durability: "local_ready", CreatedAt: a.w.now,
		Root: hostruntime.SnapshotDisk{Bytes: 4 << 30, SHA256: hash}, Data: hostruntime.SnapshotDisk{Bytes: 8 << 30, SHA256: hash}}
	if a.w.on("snapshot_no_profile") {
		manifest.Root.Bytes, manifest.Data.Bytes = 4096, 4096 // Fits the generic Linux profile.
	}
	if a.w.on("snapshot_swapped_disks") {
		manifest.Root, manifest.Data = manifest.Data, manifest.Root
	}
	if a.w.on("snapshot_short_data") {
		manifest.Data.Bytes -= 4096
	}
	s := &machines.Snapshot{ID: cmd.SnapshotID, ProjectID: m.ProjectID, NodeID: m.NodeID, TemplateID: m.TemplateID, CreateOperationID: cmd.OperationID, Command: cmd, SourceMachineID: machine, State: "ready", Manifest: &manifest, ManifestSHA256: manifest.SHA256()}
	if a.w.on("snapshot_fails") {
		s.State = "deleting"
	}
	a.w.snaps[s.ID] = s
	if a.w.on("snapshot_reply_lost") {
		return machines.Snapshot{}, errFake
	}
	return *s, nil
}

func (a fakeAPI) Snapshot(ctx context.Context, id string) (machines.Snapshot, error) {
	if e := ctx.Err(); e != nil {
		return machines.Snapshot{}, e
	}
	s := *a.w.snaps[id]
	manifest := *s.Manifest
	s.Manifest = &manifest
	if s.State == "ready" {
		switch {
		case a.w.on("snapshot_no_data"):
			manifest.Data.Bytes = 0
			s.ManifestSHA256 = manifest.SHA256()
		case a.w.on("snapshot_other_command"):
			manifest.Command.OperationID = a.w.id()
			s.ManifestSHA256 = manifest.SHA256()
		case a.w.on("snapshot_hash"):
			s.ManifestSHA256 = hexN(2, 64)
		case a.w.on("snapshot_project"):
			s.ProjectID = "other"
		}
	} else if s.State == "deleted" && a.w.on("deleted_other_manifest") {
		manifest.Data.SHA256 = hexN(9, 64)
		s.ManifestSHA256 = manifest.SHA256()
	} else if s.State == "deleted" && a.w.on("deleted_other_snapshot") {
		s.ID = a.w.id()
	}
	return s, nil
}

func (a fakeAPI) RestoreSnapshot(ctx context.Context, name, snap string) (ForkResult, error) {
	if e := ctx.Err(); e != nil {
		return ForkResult{}, e
	}
	if a.w.hit("restore") {
		return ForkResult{}, errFake
	}
	src := a.w.machines[a.w.snaps[snap].SourceMachineID]
	container := src.container
	if a.w.on("fork_new_container") {
		container = hexN(1, 64)
	}
	f := a.add(container)
	f.phase = "fork"
	if a.w.on("wrong_generation_fork") {
		f.m.NodeGenerationSHA256 = hexN(2, 64)
	}
	f.installed = src.installed && !a.w.on("fork_app_lost")
	if !a.w.on("fork_app_lost") {
		maps.Copy(f.packages, src.packages)
	}
	if a.w.on("fork_data_shared") {
		f.data = src.data
	} else if !a.w.on("fork_data_lost") {
		maps.Copy(f.data, src.data)
	}
	f.identity.AndroidID, f.identity.ADBKeys = src.identity.AndroidID, src.identity.ADBKeys
	if a.w.on("fork_android_id_reset") {
		f.identity.AndroidID = hexN(5, 64)
	}
	if a.w.on("fork_platform_kept") {
		f.identity.OSMachineID = src.identity.OSMachineID
	}
	host := sha256.Sum256([]byte("ac-" + f.m.ID))
	f.identity.Hostname = hex.EncodeToString(host[:])
	if a.w.on("fork_hostname_foreign") {
		other := sha256.Sum256([]byte("ac-" + src.m.ID))
		f.identity.Hostname = hex.EncodeToString(other[:])
	}
	if a.w.on("fork_hostname_kept") {
		f.identity.Hostname = src.identity.Hostname
	}
	if a.w.on("fork_ssh_keys_kept") {
		f.identity.SSHHostKeys = src.identity.SSHHostKeys
	}
	if a.w.on("fork_adb_keys_changed") {
		f.identity.ADBKeys = hexN(97, 64)
	}
	if a.w.on("fork_same_boot") {
		f.boot = src.boot
	}
	d := androidruntime.AndroidForkDisclosure()
	result := ForkResult{Machine: f.m, Disclosure: &d}
	result.Operation = RestoreOperation{ID: f.m.OperationID, ProjectID: f.m.ProjectID, Action: "machine.restore"}
	result.Operation.DesiredState.Target = snap
	switch {
	case a.w.on("fork_no_disclosure"):
		result.Disclosure = nil
	case a.w.on("restore_other_target"):
		result.Operation.DesiredState.Target = a.w.id()
	case a.w.on("restore_other_action"):
		result.Operation.Action = "machine.create"
	case a.w.on("restore_other_template"):
		result.Machine.TemplateID = "other"
	case a.w.on("restore_inventory_mismatch"):
		result.Machine.ID = a.add(container).m.ID
	case a.w.on("restore_reply_lost"):
		return ForkResult{}, errFake
	}
	return result, nil
}

func (a fakeAPI) DeleteSnapshot(ctx context.Context, name, id string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if failName(a.w, name) {
		return errFake
	}
	a.w.snaps[id].State = "deleted"
	return nil
}

func done(r androidops.Result) (AndroidOutcome, error) {
	return AndroidOutcome{OperationID: hexN(1, 32), Status: "completed", Result: &r}, nil
}

func refused() (AndroidOutcome, error) {
	return AndroidOutcome{OperationID: hexN(2, 32), Status: "completed", Refused: true, Detail: "exit=1"}, nil
}

func (a fakeAPI) Android(ctx context.Context, id string, q AndroidRequest) (AndroidOutcome, error) {
	if e := ctx.Err(); e != nil {
		return AndroidOutcome{}, e
	}
	f := a.w.machines[id]
	if a.w.hit("android_" + q.Action) {
		return refused()
	}
	b := f.binding()
	if q.Action != "describe" && (q.Binding == nil || *q.Binding != b) {
		return refused()
	}
	switch q.Action {
	case "describe":
		if a.w.hit("binding_mismatch") {
			b.ContainerID = hexN(3, 64)
		}
		if f.phase == "resume" && a.w.hit("resume_agent_changed") {
			b.AgentEpoch = hexN(65535, 32)
		}
		if f.phase == "resume" && a.w.hit("resume_profile_changed") {
			b.ProfileSHA256 = hexN(65535, 64)
		}
		epoch := f.display
		if a.w.hit("describe_empty_epoch") {
			epoch = ""
		}
		return done(androidops.Result{Action: "describe", Binding: b, Display: &androidorientation.Snapshot{Epoch: epoch, Orientation: "portrait", Width: 720, Height: 1280, Ready: true}})
	case "install":
		if app, ok := a.w.apks[q.Upload.Descriptor.ContentSHA256]; ok {
			return a.installApp(f, b, app, q.Upload.Descriptor.ContentSHA256)
		}
		sum := q.Upload.Descriptor.ContentSHA256
		if a.w.on("install_hash") {
			sum = hexN(9, 64)
		}
		f.installed = true
		return done(androidops.Result{Action: "install", Binding: b, Package: ProbePackage, InstalledSHA256: sum})
	case "uninstall":
		if f.phase != "fork" || !f.installed || q.Package != ProbePackage {
			return refused()
		}
		if a.w.on("uninstall_unknown") {
			return AndroidOutcome{Status: "unknown"}, nil
		}
		f.installed = a.w.on("uninstall_retained")
		if a.w.on("uninstall_shared") {
			for _, m := range a.w.machines {
				m.installed = false
			}
		}
		if a.w.on("uninstall_wrong_package") {
			q.Package = "com.example.other"
		}
		if a.w.on("uninstall_wrong_binding") {
			b.AgentEpoch = hexN(65535, 32)
		}
		return done(androidops.Result{Action: "uninstall", Binding: b, Package: q.Package})
	case "list":
		if f.phase == "fork" && !f.installed && a.w.on("uninstall_list_error") {
			return AndroidOutcome{}, errFake
		}
		var p []string
		if f.installed && !a.w.hit("list_missing") {
			p = []string{ProbePackage}
		}
		for _, pkg := range slices.Sorted(maps.Keys(f.packages)) {
			if !a.w.on("list_missing:" + pkg) {
				p = append(p, pkg)
			}
		}
		return done(androidops.Result{Action: "list", Binding: b, Packages: p})
	case "launch":
		if q.Package != ProbePackage {
			if !f.packages[q.Package] || a.w.on("launch:"+q.Package) || a.w.on("launch_at:"+q.Package+":"+f.phase) {
				return refused()
			}
			f.foreground = q.Package
			return done(androidops.Result{Action: "launch", Binding: b, Package: q.Package, Activity: q.Package + "/.MainActivity"})
		}
		f.foreground = ProbePackage
		if !f.app.launched {
			f.app = &appState{launched: true, swipe: SwipeNone}
		}
		return done(androidops.Result{Action: "launch", Binding: b, Package: ProbePackage, Activity: ProbePackage + "/.MainActivity"})
	case "logcat":
		log := "I/ActivityManager: ok"
		if a.w.on("logcat_oversize") {
			log = strings.Repeat("x", 2048)
		}
		return done(androidops.Result{Action: "logcat", Binding: b, Log: log})
	case "text":
		if a.w.on("text_delivered") {
			return done(androidops.Result{Action: "text", Binding: b})
		}
		if a.w.on("text_transport") {
			return AndroidOutcome{}, errors.New("API transport failed; mutation outcome may be unknown")
		}
		return refused()
	case "orientation":
		if q.DisplayEpoch != f.display && a.w.on("stale_unknown") {
			return AndroidOutcome{OperationID: hexN(2, 32), Status: "unknown"}, nil
		}
		if q.DisplayEpoch != f.display && !a.w.on("stale_accepted") {
			return refused()
		}
		w, h := androidorientation.Dimensions(q.Orientation)
		if a.w.hit("orientation_size") {
			w, h = h, w
		}
		a.w.seq++
		f.display = hexN(a.w.seq, 32)
		if a.w.hit("orientation_reuses_boot_epoch") {
			f.display = hexN(f.boot, 32)
		}
		f.app.taps, f.app.swipe = 0, SwipeNone // activity recreated
		if a.w.on("rotate_kills_app") {
			f.app.launched = false
		}
		display := &androidorientation.Snapshot{Epoch: f.display, Orientation: q.Orientation, Width: w, Height: h, Ready: true}
		if a.w.hit("orientation_empty_epoch") {
			display.Epoch = ""
		}
		return done(androidops.Result{Action: "orientation", Binding: b, Display: display})
	}
	return refused()
}

// installApp installs an M6-04 app, or refuses one without x86_64 code
// with the typed pre-install code.
func (a fakeAPI) installApp(f *fakeMachine, b androidops.Binding, app fakeAPK, sum string) (AndroidOutcome, error) {
	if app.refused && !a.w.on("abi_installed") {
		if a.w.on("abi_untyped") {
			return refused()
		}
		if a.w.on("abi_stderr") {
			return AndroidOutcome{OperationID: hexN(2, 32), Status: "completed", Refused: true, Detail: `exit=1 stderr="` + ABIRefusalCode + `"`}, nil
		}
		pkg := app.pkg
		if a.w.on("abi_foreign") {
			pkg = "com.example.other"
		}
		return done(androidops.Result{Action: "install", Binding: b, Package: pkg, Refusal: androidops.RefusalNativeABI, APKNativeABIs: []string{"arm64-v8a"}})
	}
	if a.w.on("install_hash:" + app.pkg) {
		sum = hexN(9, 64)
	}
	pkg := app.pkg
	if a.w.on("install_pkg:" + app.pkg) {
		pkg = "com.example.other"
	}
	f.packages[app.pkg] = true
	return done(androidops.Result{Action: "install", Binding: b, Package: pkg, InstalledSHA256: sum})
}

func (a fakeAPI) UploadAPK(ctx context.Context, name, machine, file string, apk []byte, sum string) (Upload, error) {
	if e := ctx.Err(); e != nil {
		return Upload{}, e
	}
	if a.w.hit("upload") || a.w.on("upload:"+file) || a.w.uploads[machine+"/"+file] {
		return Upload{}, errFake
	}
	a.w.uploads[machine+"/"+file] = true
	f := a.w.machines[machine]
	id := hexN(len(a.w.uploads)+10, 32)
	now := a.w.now.UTC()
	c := fs.Command{Version: fs.Version, Runtime: fs.Runtime{
		GuestBootID: f.binding().GuestBootID, AgentEpoch: f.binding().AgentEpoch, ProjectID: fixtureProject, MachineID: machine,
		AssignmentID: f.m.AssignmentID, StartOperationID: f.m.CurrentOperationID, StartCommandSHA256: hexN(1, 64),
		NodeID: f.m.NodeID, NodeGenerationSHA256: f.m.NodeGenerationSHA256, MachineGeneration: f.m.Generation, AssignmentEpoch: f.m.AssignmentEpoch,
	}, TransferID: id, Action: fs.ActionPut, Name: file, Size: int64(len(apk)), ContentSHA256: sum, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	ch, err := c.SHA256()
	if err != nil {
		return Upload{}, err
	}
	desc := fs.Descriptor{Version: fs.Version, TransferID: id, CommandSHA256: ch, Size: c.Size, ContentSHA256: sum}
	dh, err := desc.SHA256()
	if err != nil {
		return Upload{}, err
	}
	u := Upload{TransferID: id, Upload: androidops.Upload{Command: c, Descriptor: desc, Receipt: fs.Receipt{
		Version: fs.Version, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "committed", CompletedAt: now,
	}}}
	if a.w.on("changed_transfer:" + file) {
		u.TransferID = hexN(999, 32)
	}
	return u, nil
}

func (a fakeAPI) OpenViewer(ctx context.Context, id, orientation string) (Viewer, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	f := a.w.machines[id]
	if a.w.hit("viewer_open") || a.w.hit("viewer_at:"+f.foreground+":"+f.phase) {
		return nil, errFake
	}
	if a.w.viewerLimit > 0 && a.w.openViewers >= a.w.viewerLimit && !a.w.on("viewer_limit_absent") {
		switch {
		case a.w.on("limit_untyped"):
			return nil, errFake
		case a.w.on("limit_rate"):
			return nil, &userclient.APIError{Status: 429, Code: "rate_limited"}
		case a.w.on("limit_wrong_status"):
			return nil, &userclient.APIError{Status: 403, Code: "desktop_denied"}
		}
		scope := "user"
		for _, other := range []string{"", "global", "project"} {
			if a.w.on("limit_scope_" + other) {
				scope = other
			}
		}
		return nil, &userclient.APIError{Status: 429, Code: "desktop_capacity", DesktopCapacityScope: scope}
	}
	w, h := 720, 1280
	if orientation == "landscape" {
		w, h = 1280, 720
	}
	if a.w.hit("viewer_geometry") {
		w, h = 640, 480
	}
	v := &fakeViewer{w: a.w, f: f, width: w, height: h}
	if a.w.hit("blank_viewer_at:"+f.foreground+":"+f.phase) || (a.w.openViewers > 0 && a.w.on("concurrent_blank")) {
		v.blank = true
	}
	if a.w.openViewers > 0 && a.w.on("concurrent_frozen") {
		frozen := *f.app
		v.frozen = &frozen
	}
	// A stale viewer shows a launched probe in a state other than the
	// current one.
	if a.w.hit("stale_viewer_at:"+f.foreground+":"+f.phase) || (a.w.openViewers > 0 && a.w.on("concurrent_stale")) {
		v.frozen = &appState{launched: true, taps: f.app.taps + 1, swipe: SwipeNone}
	}
	a.w.openViewers++
	return v, nil
}

func (a fakeAPI) RawAccess(ctx context.Context, machine, kind string) (*userclient.APIError, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if a.w.on("raw_" + kind + "_accepted") {
		return nil, errors.New("probe request was accepted")
	}
	return &userclient.APIError{Status: 403, Code: "raw_android_access_not_offered"}, nil
}

// --- viewer ---

type fakeViewer struct {
	w             *world
	f             *fakeMachine
	width, height int
	// blank and frozen model a broken concurrent viewer: no picture, or the
	// app state seen when it opened.
	blank  bool
	frozen *appState
	closed bool
}

const swipeTop, swipeBottom = 700, 1240

const frameRead = 40 * time.Millisecond
const pacedSwipe = 6 * 110 * time.Millisecond

// Keep concurrent full-resolution screenshot encodes bounded even on hosts
// with many CPUs. Each subtest owns its world, clock and evidence sink.
var simulationSlots = make(chan struct{}, 6)

func parallelSimulation(t *testing.T) {
	t.Helper()
	t.Parallel()
	simulationSlots <- struct{}{}
	t.Cleanup(func() { <-simulationSlots })
}

// Only immutable rendered pixels are shared. Each read still samples the
// world's current state and clock and returns a fresh Frame.
var frameCache sync.Map // string -> []byte

func (v *fakeViewer) Frame(ctx context.Context) (*Frame, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if v.w.hit("frame") {
		return nil, errFake
	}
	// A complete frame read takes time, as a full-framebuffer RFB round trip does.
	v.w.now = v.w.now.Add(frameRead)
	if _, durable := DurableFixtures[v.f.foreground]; durable && v.width == 720 && !v.blank {
		state, generation := DurableOK, v.f.data[v.f.foreground]
		if generation == 0 {
			state = DurableNone
		}
		if v.w.on("durable_bad:" + v.f.foreground) {
			state = DurableBad
		}
		if generation == 2 && v.w.hit("single_bad:"+v.f.foreground) {
			state, generation = DurableBad, 0
		}
		if generation == 2 && v.w.on("bad_then_ok:"+v.f.foreground) {
			v.w.hits["bad_frames"]++
			if v.w.hits["bad_frames"] <= 2 {
				state, generation = DurableBad, 0
			}
		}
		check := 0
		if state == DurableOK {
			check = DurableCheck(v.f.foreground, generation)
		}
		bits := generation<<8 | check
		key := fmt.Sprintf("durable:%s:%s:%d", v.f.foreground, state, bits)
		pix, ok := frameCache.Load(key)
		if !ok {
			pix = renderDurable(720, 1280, statusBar, navBar, v.f.foreground, state, bits)
			frameCache.Store(key, pix)
		}
		return &Frame{Width: 720, Height: 1280, Pix: pix.([]byte), ReceivedAt: v.w.now}, nil
	}
	received := v.w.now
	if v.f.phase == "resume" {
		if v.w.hit("stale_resume_frame") {
			received = received.Add(-frameRead - time.Nanosecond)
		}
		if v.w.hit("future_resume_frame") {
			received = received.Add(time.Nanosecond)
		}
	}
	app := v.f.app
	if v.frozen != nil {
		app = v.frozen
	}
	// Change only the visible left frame. The right frame returns to the
	// original tapped state, so checking it alone misses this fault.
	if app.swipe == SwipeLeft && v.w.on("left_button_at:"+v.f.phase) {
		changed := *app
		changed.taps++
		app = &changed
	}
	launched := app.launched && !v.blank && !v.w.hit("blank_probe_frame")
	key := fmt.Sprintf("probe:%d:%d:%t:%d:%s", v.width, v.height, launched, app.taps, app.swipe)
	if pix, ok := frameCache.Load(key); ok {
		return &Frame{Width: v.width, Height: v.height, Pix: pix.([]byte), ReceivedAt: received}, nil
	}
	f := &Frame{Width: v.width, Height: v.height, Pix: make([]byte, v.width*v.height*4), ReceivedAt: received}
	defer func() { frameCache.Store(key, f.Pix) }()
	fill := func(y0, y1 int, c [3]int) {
		for y := y0; y < y1 && y < v.height; y++ {
			for x := 0; x < v.width; x++ {
				i := (y*v.width + x) * 4
				f.Pix[i], f.Pix[i+1], f.Pix[i+2], f.Pix[i+3] = byte(c[0]), byte(c[1]), byte(c[2]), 255
			}
		}
	}
	fill(0, v.height, [3]int{245, 248, 252})
	if v.width == 720 && launched {
		fill(swipeTop-buttonBand, swipeTop, [3]int{200 - 10*app.taps, 200, 200})
		fill(swipeTop, swipeBottom+1, swipeColors[app.swipe])
	}
	return f, nil
}

func (v *fakeViewer) Tap(ctx context.Context, x, y int) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if v.w.on("tap_ignored") {
		return nil
	}
	if _, durable := DurableFixtures[v.f.foreground]; durable {
		band := (1280 - statusBar - navBar) / 4
		if v.f.phase == "fork" && v.w.on("fork_write_lost:"+v.f.foreground) {
			return nil
		}
		if y >= statusBar && y < statusBar+band && !v.w.on("durable_write_lost") && !v.w.on("durable_write_lost:"+v.f.foreground) {
			v.f.data[v.f.foreground]++
		}
		return nil
	}
	if y >= swipeTop-buttonBand && y < swipeTop {
		v.f.app.taps++
		if v.f.phase == "restart" && v.w.on("cold_double_tap") {
			v.f.app.taps++
		}
	}
	return nil
}

func (v *fakeViewer) Swipe(ctx context.Context, x1, y1, x2, y2 int) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if v.w.on("paced_swipe") {
		v.w.now = v.w.now.Add(pacedSwipe)
	}
	if v.w.hit("swipe_ignored") || v.w.hit("swipe_at:"+v.f.phase) {
		return nil
	}
	if y1 >= swipeTop && y1 <= swipeBottom && abs(x2-x1) >= 48 {
		v.f.app.swipe = SwipeRight
		if x2 < x1 {
			v.f.app.swipe = SwipeLeft
		}
		if v.w.hit("swipe_taps_at:"+v.f.phase) || (v.f.phase == "resume" && v.w.hit("resume_swipe_taps")) {
			v.f.app.taps++
		}
	}
	return nil
}

func (v *fakeViewer) Close() error {
	if !v.closed {
		v.closed = true
		v.w.openViewers--
	}
	return nil
}

// --- observer, foreign, ports ---

type fakeObserver struct{ w *world }

func (o fakeObserver) Readiness(ctx context.Context, m MachineRef) (Readiness, error) {
	if e := ctx.Err(); e != nil {
		return Readiness{}, e
	}
	f := o.w.machines[m.ID]
	progression := []string{"agent", "container", "android", "binder", "ready"}
	stage := progression[min(f.ready, len(progression)-1)]
	o.w.hit("observed:" + f.phase)
	f.ready++
	if o.w.on("stuck:" + f.phase) {
		stage = "display"
	}
	b := f.binding()
	// Keep the observer internally consistent for the independent API
	// comparison in cold_restart_describe.
	if f.phase == "restart" {
		if o.w.on("foreign_restart_boot") {
			b.GuestBootID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
		}
		if o.w.on("foreign_restart_container") {
			b.ContainerID = hexN(999, 64)
		}
	}
	if f.phase == "resume" && o.w.hit("foreign_ready_container") {
		b.ContainerID = hexN(999, 64)
	}
	return Readiness{RuntimeOperations: RuntimeOperations{m.OperationID, m.CurrentOperationID}, Version: 1, Verb: "readiness", MachineID: m.ID, Stage: stage, GuestBootID: b.GuestBootID, ContainerID: b.ContainerID}, nil
}

func goodExposure(id string) Exposure {
	ports := map[string][]androidruntime.PortBinding{androidruntime.ADBContainerPort: {{HostIP: androidruntime.ADBHostIP, HostPort: androidruntime.ADBHostPort}}}
	dev, srv := fmt.Sprint(androidruntime.ADBDevicePort), fmt.Sprint(androidruntime.ADBServerPort)
	input := "-A INPUT ! -i lo -p tcp -m tcp --dport " + dev + " -j DROP\n-A INPUT ! -i lo -p tcp -m tcp --dport " + srv + " -j DROP\n"
	return Exposure{Version: 1, Verb: "exposure", MachineID: id,
		GuestListeners: "LISTEN 0 4096 127.0.0.1:" + dev + " 0.0.0.0:*\nLISTEN 0 4096 127.0.0.1:" + srv + " 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*",
		ContainerPorts: ports, PortBindings: ports, NetworkMode: "bridge", FirewallInputV4: input, FirewallInputV6: input,
		FirewallDockerUser: "-A DOCKER-USER ! -i lo -p tcp -m tcp --dport " + dev + " -j DROP", GuestInterfaces: []string{"lo", "docker0", "veth1"}, RuntimeNetworkMode: "isolated_no_nic",
		HostListeners: "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*"}
}

func (o fakeObserver) Exposure(ctx context.Context, m MachineRef) (Exposure, error) {
	if e := ctx.Err(); e != nil {
		return Exposure{}, e
	}
	x := goodExposure(m.ID)
	x.RuntimeOperations = RuntimeOperations{m.OperationID, m.CurrentOperationID}
	if o.w.hit("exposure_wildcard") {
		x.GuestListeners = strings.Replace(x.GuestListeners, "127.0.0.1:"+fmt.Sprint(androidruntime.ADBDevicePort), "0.0.0.0:"+fmt.Sprint(androidruntime.ADBDevicePort), 1)
	}
	return x, nil
}

func (o fakeObserver) Clock(ctx context.Context, m MachineRef) (ClockSample, error) {
	if e := ctx.Err(); e != nil {
		return ClockSample{}, e
	}
	if o.w.hit("clock_unavailable") {
		return ClockSample{}, errFake
	}
	g := o.w.now.Unix()
	if o.w.hit("clock_skew") {
		g += 60
	}
	ms := o.w.now.UnixMilli()
	if o.w.hit("clock_missing") {
		return ClockSample{RuntimeOperations: RuntimeOperations{m.OperationID, m.CurrentOperationID}, Version: 1, Verb: "clock", MachineID: m.ID}, nil
	}
	if o.w.hit("clock_wrap") {
		// 1000 * 2^61 is zero modulo 2^64.
		g += 1 << 61
	}
	if o.w.hit("clock_reversed") {
		return ClockSample{RuntimeOperations: RuntimeOperations{m.OperationID, m.CurrentOperationID}, Version: 1, Verb: "clock", MachineID: m.ID, HostBeforeUnixM: ms + 100, GuestUnixS: g, HostAfterUnixM: ms - 100}, nil
	}
	return ClockSample{RuntimeOperations: RuntimeOperations{m.OperationID, m.CurrentOperationID}, Version: 1, Verb: "clock", MachineID: m.ID, HostBeforeUnixM: ms - 100, GuestUnixS: g, HostAfterUnixM: ms + 100}, nil
}

func (o fakeObserver) Identity(ctx context.Context, m MachineRef) (Identity, error) {
	if e := ctx.Err(); e != nil {
		return Identity{}, e
	}
	if o.w.hit("identity") {
		return Identity{}, errFake
	}
	f := o.w.machines[m.ID]
	if f.phase == "fork" && o.w.on("fork_reassigned") {
		f.m.AssignmentEpoch++
	}
	id := f.identity
	id.RuntimeOperations = RuntimeOperations{m.OperationID, m.CurrentOperationID}
	id.AndroidDataInode = 1234
	if o.w.hit("identity_missing_inode") {
		id.AndroidDataInode = 0
	}
	if o.w.hit("identity_changed_inode") {
		id.AndroidDataInode++
	}
	if o.w.hit("identity_other_runtime") {
		id.CurrentOperation = hexN(1212, 32)
	}
	id.Version, id.Verb, id.MachineID, id.ContainerID = 1, "identity", m.ID, f.container
	if o.w.hit("identity_other_container") {
		id.ContainerID = hexN(1212, 64)
	}
	if o.w.hit("identity_empty_hostname") {
		id.Hostname = ""
	}
	if o.w.hit("identity_no_ssh_keys") {
		id.SSHHostKeys = ""
	}
	if o.w.hit("identity_bad_ssh_keys") {
		id.SSHHostKeys = "invalid"
	}
	if o.w.hit("identity_no_adb_keys") {
		id.ADBKeys = ""
	}
	return id, nil
}

func goodPrivilege(m MachineRef, container string) Privilege {
	thread := PrivilegeThread{UID: []string{"70000", "70000", "70000", "70000"}, GID: []string{"80000", "80000", "80000", "80000"}, Seccomp: "2", NoNewPrivs: "1", CapEff: "0000000000000000", CapPrm: "0000000000000000"}
	return Privilege{Version: 1, Verb: "privilege", MachineID: m.ID, OwnerOperation: m.OperationID, CurrentOperation: m.CurrentOperationID,
		RuntimeUID: 70000, RuntimeGID: 80000, RuntimeNetworkMode: "isolated_no_nic", OwnershipVerified: true, VMMPID: 4242, VMMExe: "firecracker",
		VMMCgroup: helperCgroup + m.CurrentOperationID, VMMThreads: []PrivilegeThread{thread, thread}, HelperCgroupMembers: []CgroupMember{{4242, "firecracker"}},
		HostContainerRuntimes: []string{}, HostAndroidProcesses: []string{}, GuestContainerID: container, GuestContainerPrivileged: true}
}

func (o fakeObserver) Privilege(ctx context.Context, m MachineRef) (Privilege, error) {
	if e := ctx.Err(); e != nil {
		return Privilege{}, e
	}
	x := goodPrivilege(m, o.w.machines[m.ID].container)
	b := o.w.machines[m.ID].binding()
	if o.w.hit("startup_wrong_epoch") {
		b.ContainerEpoch = strings.Repeat("e", 64)
	}
	x.Startup = startupCounts{BeforeBytes: 65536, AfterBytes: 8192}
	x.Startup.BindingSHA256 = x.Startup.binding(m, b)
	if o.w.hit("startup_replaced_runtime") {
		x.CurrentOperation = strings.Repeat("f", 32)
	}
	if o.w.hit("startup_missing") {
		x.Startup = startupCounts{}
	}
	if o.w.hit("startup_changed_count") {
		x.Startup.AfterBytes++
	}
	if o.w.hit("privilege_other_container") {
		x.GuestContainerID = strings.Repeat("f", 64)
	}
	if o.w.hit("privilege_host_docker") {
		x.HostContainerRuntimes = []string{"812 /usr/bin/dockerd -H fd://"}
	}
	if o.w.hit("privilege_observer") {
		return Privilege{}, errFake
	}
	return x, nil
}

func (o fakeObserver) CPU(ctx context.Context, m MachineRef) (CPUSample, error) {
	if e := ctx.Err(); e != nil {
		return CPUSample{}, e
	}
	if o.w.hit("cpu") {
		return CPUSample{}, errFake
	}
	cgroup := "/system.slice/shapebox-helper.service/persistent/" + m.CurrentOperationID
	if o.w.hit("cpu_cgroup") {
		cgroup += "-other"
	}
	// A quarter of a core while the fake clock runs.
	s := CPUSample{Version: 1, Verb: "cpu", MachineID: m.ID, Cgroup: cgroup, UsageUSec: o.w.now.UnixMicro() / 4, HostMonotonicNS: o.w.now.UnixNano()}
	if o.w.hit("cpu_envelope") {
		// ExternalObserver.CPU returns the decoded sample with its envelope error.
		return s, errors.New("observer cpu envelope differs")
	}
	return s, nil
}

func (o fakeObserver) Leaks(ctx context.Context, ops []string) (Leaks, error) {
	if e := ctx.Err(); e != nil {
		return Leaks{}, e
	}
	l := Leaks{Version: 1, Verb: "leaks", Operations: ops, LiveProcesses: []string{}, WorkPaths: []string{}, Cgroups: []string{}, Namespaces: []string{}, HostADBListens: []string{}}
	if o.w.on("leak") {
		l.LiveProcesses = []string{"firecracker 123"}
	}
	// A work path left by the newest resumed runtime is found only when the
	// driver asks about that runtime operation.
	if o.w.on("leak_runtime") && slices.Contains(ops, o.w.lastRuntime) {
		l.WorkPaths = []string{"/workspace/fleet/owner/persistent-disks/" + o.w.lastRuntime}
	}
	return l, nil
}

type fakeForeign struct{ w *world }

func (f fakeForeign) Probe(ctx context.Context, _, _ string) (*userclient.APIError, *userclient.APIError, error) {
	if e := ctx.Err(); e != nil {
		return nil, nil, e
	}
	if f.w.on("foreign_allowed") {
		return &userclient.APIError{Status: 403, Code: "unauthorized"}, &userclient.APIError{Status: 409, Code: "conflict"}, nil
	}
	return &userclient.APIError{Status: 403, Code: "unauthorized"}, &userclient.APIError{Status: 403, Code: "unauthorized"}, nil
}

type fakePorts struct{ w *world }

func (p fakePorts) Dial(ctx context.Context, _ string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if p.w.on("public_adb") {
		return nil
	}
	if p.w.on("adb_timeout") {
		return context.DeadlineExceeded
	}
	if p.w.on("adb_route") {
		return syscall.ENETUNREACH
	}
	return fmt.Errorf("dial: %w", syscall.ECONNREFUSED)
}

var probeAPK = []byte("probe apk bytes")

func driver(w *world, cycles int) *Driver {
	sum := sha256.Sum256(probeAPK)
	d := &Driver{API: fakeAPI{w}, Foreign: fakeForeign{w}, Observer: fakeObserver{w}, Ports: fakePorts{w}, RunID: "android-accept-test0001",
		Config: Config{Project: fixtureProject, TemplateID: "tmpl", APK: probeAPK, APKSHA256: hex.EncodeToString(sum[:]), Cycles: cycles, ExternalADBTargets: []string{"192.0.2.10:5555", "192.0.2.10:5037", "[2001:db8::10]:5555", "[2001:db8::10]:5037"}},
		Now:    func() time.Time { return w.now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			if e := ctx.Err(); e != nil {
				return e
			}
			w.now = w.now.Add(d)
			return nil
		},
		Evidence: func(name string, data []byte) error {
			if w.hit("evidence") || w.on("evidence:"+name) {
				return errFake
			}
			w.evidence[name] = data
			return nil
		},
	}
	return d
}

func run(t *testing.T, faults map[string]int, cycles int) *Report {
	t.Helper()
	w := newWorld()
	for k, v := range faults {
		w.faults[k] = v
	}
	return driver(w, cycles).Run(context.Background())
}

func failedIDs(r *Report) map[string]bool {
	out := map[string]bool{}
	for _, a := range r.Assertions {
		if !a.Passed {
			out[a.ID] = true
		}
	}
	return out
}

func TestStartupInspectionReportContainsOnlyTheBoundPair(t *testing.T) {
	for _, fault := range []string{"", "startup_wrong_epoch", "startup_changed_count", "privilege_observer"} {
		t.Run("case_"+fault, func(t *testing.T) {
			faults := map[string]int{}
			want := "before_bytes=65536 after_bytes=8192"
			if fault != "" {
				faults[fault], want = -1, "unconfirmed"
			}
			r := run(t, faults, 2)
			seen := 0
			for _, a := range r.Assertions {
				if a.ID == "M6-05.startup_inspection_bytes" {
					seen++
					if a.Cycle != 0 || a.Observed != want || a.Passed != (fault == "") {
						t.Fatal("incorrect or overbroad startup assertion")
					}
				}
			}
			if seen != 1 || r.Passed != (fault == "") || r.Teardown["passed"] != true {
				t.Fatal("incorrect startup verdict or cleanup")
			}
		})
	}
}

func TestPassingRunRecordsEveryAssertionAndMetrics(t *testing.T) {
	r := run(t, nil, 3)
	if !r.Passed || len(r.Failures) != 0 {
		t.Fatalf("expected pass, failures: %v skipped: %v", r.Failures, r.Skipped)
	}
	if len(r.Cycles) != 3 || !r.Cycles[2].Passed || r.Cycles[0].CollectSeconds != 0 || r.Cycles[1].CollectSeconds <= 0 || r.Cycles[2].SuspendSeconds <= 0 || r.Cycles[2].ResumeSeconds <= 0 {
		t.Fatalf("cycles: %+v", r.Cycles)
	}
	for _, metric := range []string{"android_boot_completed", "android_ready", "android_api_describe", "android_first_frame", "android_cold_restart_ready", "checkpoint_suspend", "checkpoint_resume", "checkpoint_resume_to_frame", "checkpoint_collect", "fork_restore_running"} {
		found := false
		for _, m := range r.Measurements {
			found = found || (m.Metric == metric && m.Samples > 0)
		}
		if !found {
			t.Errorf("metric %s missing", metric)
		}
	}
	if r.Teardown["passed"] != true || len(r.Screenshots) == 0 {
		t.Fatalf("teardown %v screenshots %v", r.Teardown, r.Screenshots)
	}
	md := r.Markdown()
	for _, want := range []string{"## Runtime and correctness results", "## Measurements", "Repeated Android cycles: requested 3, attempted 3, passed 3, failed 0", "android_boot_completed", "**PASSED**"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	if slices.Contains(r.TrackerTasks, "M0-10") {
		t.Fatal("M0-10 claimed below 100 cycles")
	}
	// Staged readiness records boot_completed (android stage completion) before ready.
	var cold []StageTiming
	for _, s := range r.Stages {
		if s.Phase == "cold" {
			cold = append(cold, s)
		}
	}
	if len(cold) != 9 || cold[4].Stage != "android" || cold[4].CompletedAt == nil || cold[8].CompletedAt == nil || *cold[4].CompletedAt > *cold[8].CompletedAt {
		t.Fatalf("stages %+v", cold)
	}
}

// failureCases maps each assertion to a fault that must fail exactly it.
var failureCases = []struct {
	id     string
	faults map[string]int
}{
	{"M6-01.template", map[string]int{"template_missing": -1}},
	{"M6-01.template_shape", map[string]int{"template_shape": -1}},
	{"M6-01.template_shape", map[string]int{"template_disk_budget": -1}},
	{"M6-01.template_shape", map[string]int{"template_missing_policy": -1}},
	{"M6-05.limitations", map[string]int{"raw_adb_offered": -1}},
	{"M6-03.template_disclosure", map[string]int{"template_disclosure": -1}},
	{"M6-03.template_disclosure", map[string]int{"template_data_mount_missing": -1}},
	{"M6-03.template_disclosure", map[string]int{"template_snapshot_data_missing": -1}},
	{"M6-01.create", map[string]int{"create": 1}},
	{"M6-01.cold_readiness", map[string]int{"stuck:cold": -1}},
	{"M6-01.cold_readiness", map[string]int{"changed_create_operation": -1}},
	{"M6-01.describe", map[string]int{"android_describe": 1}},
	{"M6-01.describe", map[string]int{"describe_empty_epoch": 1}},
	{"M6-01.binding_matches_node", map[string]int{"binding_mismatch": 1}},
	{"M6-02.first_frame", map[string]int{"viewer_geometry": 1}},
	{"M6-02.first_frame_png", map[string]int{"evidence": 1}},
	{"M6-02.apk_upload", map[string]int{"upload": 1}},
	{"M6-02.apk_install", map[string]int{"install_hash": -1}},
	{"M6-02.apk_list", map[string]int{"list_missing": 1}},
	{"M6-02.apk_launch", map[string]int{"android_launch": 1}},
	{"M6-02.logcat", map[string]int{"logcat_oversize": -1}},
	{"M6-02.text_no_focus_refused", map[string]int{"text_delivered": -1}},
	{"M6-02.text_no_focus_refused", map[string]int{"text_transport": -1}},
	{"M6-02.orientation_landscape", map[string]int{"orientation_size": 1}},
	{"M6-02.orientation_landscape", map[string]int{"orientation_empty_epoch": 1}},
	{"M6-02.orientation_landscape_frame", map[string]int{"viewer_geometry": 2}},
	{"M6-02.orientation_stale_epoch_refused", map[string]int{"stale_accepted": -1}},
	{"M6-02.orientation_stale_epoch_refused", map[string]int{"stale_unknown": -1}},
	{"M6-02.orientation_portrait", map[string]int{"orientation_size": 2}},
	{"M6-02.orientation_portrait", map[string]int{"orientation_empty_epoch": 2}},
	{"M6-02.orientation_portrait", map[string]int{"orientation_reuses_boot_epoch": 2}},
	{"M6-02.orientation_portrait_frame", map[string]int{"viewer_geometry": 3}},
	{"M6-02.viewer", map[string]int{"viewer_open": 4}},
	{"M6-02.input.probe_visible", map[string]int{"rotate_kills_app": -1}},
	{"M6-02.input.screenshot", map[string]int{"evidence": 2}},
	{"M6-02.input.tap", map[string]int{"tap_ignored": -1}},
	{"M6-02.input.swipe_left", map[string]int{"swipe_ignored": 1}},
	{"M6-02.input.swipe_right", map[string]int{"swipe_ignored": 2}},
	{"M6-02.input.button_retained", map[string]int{"swipe_taps_at:cold": 2}},
	{"M6-05.raw_exec_refused", map[string]int{"raw_exec_accepted": -1}},
	{"M6-05.raw_files_refused", map[string]int{"raw_files_accepted": -1}},
	{"M6-05.raw_terminals_refused", map[string]int{"raw_terminals_accepted": -1}},
	{"M6-05.raw_previews_refused", map[string]int{"raw_previews_accepted": -1}},
	{"M6-05.other_project_denied", map[string]int{"foreign_allowed": -1}},
	{"M6-05.adb_loopback_only", map[string]int{"exposure_wildcard": 1}},
	{"M6-05.startup_inspection_bytes", map[string]int{"startup_missing": -1}},
	{"M6-05.startup_inspection_bytes", map[string]int{"startup_wrong_epoch": -1}},
	{"M6-05.startup_inspection_bytes", map[string]int{"startup_replaced_runtime": -1}},
	{"M6-05.startup_inspection_bytes", map[string]int{"startup_changed_count": -1}},
	{"M6-05.privilege_inside_microvm", map[string]int{"privilege_host_docker": -1}},
	{"M6-05.privilege_inside_microvm", map[string]int{"privilege_other_container": -1}},
	{"M6-05.privilege_inside_microvm", map[string]int{"privilege_observer": -1}},
	{"M6-05.no_public_adb", map[string]int{"public_adb": -1}},
	{"M6-05.no_public_adb", map[string]int{"adb_timeout": -1}},
	{"M6-05.no_public_adb", map[string]int{"adb_route": -1}},
	{"M6-03.source_identity", map[string]int{"identity": 1}},
	{"M6-03.source_identity", map[string]int{"identity_other_runtime": 1}},
	{"M6-03.fork_identity", map[string]int{"identity_other_runtime": 2}},
	{"M6-03.source_mounts", map[string]int{"identity_missing_inode": 1}},
	{"M6-03.fork_mounts", map[string]int{"identity_missing_inode": 2}},
	{"M6-03.fork_mounts", map[string]int{"identity_changed_inode": 2}},
	{"M6-01.stop", map[string]int{"stop_hangs": -1}},
	{"M6-03.snapshot", map[string]int{"snapshot_fails": -1}},
	{"M6-03.snapshot", map[string]int{"snapshot_epoch": -1}},
	{"M6-03.snapshot", map[string]int{"snapshot_owner": -1}},
	{"M6-03.snapshot_delete", map[string]int{"deleted_other_manifest": -1}},
	{"M6-03.snapshot", map[string]int{"snapshot_no_data": -1}},
	{"M6-03.snapshot", map[string]int{"snapshot_other_command": -1}},
	{"M6-03.snapshot", map[string]int{"snapshot_hash": -1}},
	{"M6-03.snapshot", map[string]int{"snapshot_project": -1}},
	{"M6-03.snapshot_delete", map[string]int{"deleted_other_snapshot": -1}},
	{"M6-03.restore", map[string]int{"restore": 1}},
	{"M6-03.fork_disclosure", map[string]int{"fork_no_disclosure": -1}},
	{"M6-03.fork_readiness", map[string]int{"stuck:fork": -1}},
	{"M6-03.fork_describe", map[string]int{"android_describe": 2}},
	{"M6-03.fork_app_copied", map[string]int{"fork_app_lost": -1}},
	{"M6-02.apk_uninstall", map[string]int{"android_uninstall": -1}},
	{"M6-02.apk_uninstall", map[string]int{"uninstall_unknown": -1}},
	{"M6-02.apk_uninstall", map[string]int{"uninstall_wrong_package": -1}},
	{"M6-02.apk_uninstall", map[string]int{"uninstall_wrong_binding": -1}},
	{"M6-02.apk_removed", map[string]int{"uninstall_retained": -1}},
	{"M6-02.apk_removed", map[string]int{"uninstall_list_error": -1}},
	{"M0-10.cold_package_retained", map[string]int{"uninstall_shared": -1}},
	{"M6-03.fork_new_boot", map[string]int{"fork_same_boot": -1}},
	{"M6-03.fork_container_identity_copied", map[string]int{"fork_new_container": -1}},
	{"M6-03.fork_identity", map[string]int{"identity": 2}},
	{"M6-03.source_identity", map[string]int{"identity_other_container": 1}},
	{"M6-03.fork_identity", map[string]int{"identity_other_container": 2}},
	{"M6-03.platform_identity_reset", map[string]int{"identity_empty_hostname": 2}},
	{"M6-03.platform_identity_reset", map[string]int{"fork_platform_kept": -1}},
	{"M6-03.platform_identity_reset", map[string]int{"fork_hostname_kept": -1}},
	{"M6-03.platform_identity_reset", map[string]int{"fork_hostname_foreign": -1}},
	{"M6-03.platform_identity_reset", map[string]int{"fork_ssh_keys_kept": -1}},
	{"M6-03.platform_identity_reset", map[string]int{"identity_bad_ssh_keys": 1}},
	{"M6-03.platform_identity_reset", map[string]int{"identity_bad_ssh_keys": 2}},
	{"M6-03.platform_identity_reset", map[string]int{"identity_no_ssh_keys": -1}},
	{"M6-03.platform_identity_reset", map[string]int{"identity_no_ssh_keys": 2}},
	{"M6-03.android_identifiers_copied", map[string]int{"fork_android_id_reset": -1}},
	{"M6-03.android_identifiers_copied", map[string]int{"fork_adb_keys_changed": -1}},
	{"M6-03.android_identifiers_copied", map[string]int{"identity_no_adb_keys": 1}},
	{"M6-03.android_identifiers_copied", map[string]int{"identity_no_adb_keys": 2}},
	{"M6-03.fork_delete", map[string]int{"name:fork-delete": -1}},
	{"M6-03.snapshot_delete", map[string]int{"name:snapshot-delete": -1}},
	{"M6-01.start", map[string]int{"name:start-1": -1}},
	{"M6-01.cold_restart_readiness", map[string]int{"stuck:restart": -1}},
	{"M6-01.start", map[string]int{"start_reuses_creation": -1}},
	{"M6-01.cold_restart_describe", map[string]int{"android_describe": 3}},
	{"M0-10.cold_new_boot", map[string]int{"start_same_boot": -1}},
	{"M0-10.cold_package_retained", map[string]int{"list_missing": 3}},
	{"M0-10.cold_relaunch", map[string]int{"android_launch": 2}},
	{"M0-10.cold_viewer", map[string]int{"viewer_open": 5}},
	{"M0-10.cold.probe_visible", map[string]int{"cold_keeps_ram": -1}},
	{"M0-10.suspend", map[string]int{"suspend_aborts": 1}},
	{"M0-10.resume", map[string]int{"cold_fallback": 1}},
	{"M0-10.resume", map[string]int{"resume_foreign_checkpoint": 1}},
	{"M0-10.binder_display_ready", map[string]int{"stuck:resume": -1}},
	{"M0-10.binder_display_ready", map[string]int{"foreign_ready_container": 1}},
	{"M0-10.binder_display_ready", map[string]int{"resume_new_boot": 1}},
	{"M0-10.same_incarnation", map[string]int{"resume_agent_changed": 1}},
	{"M0-10.adb_loopback_only", map[string]int{"exposure_wildcard": 2}},
	{"M0-10.clock", map[string]int{"clock_skew": 1}},
	{"M0-10.display", map[string]int{"viewer_geometry": 6}},
	{"M0-10.app_state", map[string]int{"resume_reset_app": 1}},
	{"M0-10.input_after_resume", map[string]int{"swipe_ignored": 5}},
	{"M0-10.collect", map[string]int{"collect_backing_kept": 1}},
	{"teardown.read", map[string]int{"machine_reads": -1}},
	{"teardown.stop", map[string]int{"name:teardown-stop": -1}},
	{"teardown.checkpoint_delete", map[string]int{"cleanup_no_proof": -1}},
	{"teardown.delete_admitted", map[string]int{"stuck:restart": -1, "name:teardown-delete": -1}},
	{"teardown.deleted", map[string]int{"delete_hangs": -1, "upload": 1}},
	{"teardown.leaks", map[string]int{"leak": -1}},
	{"teardown.leaks", map[string]int{"leak_runtime": -1}},
}

// Confine each change to one dimension. The unchanged swipe colour or
// container identity must not conceal a failed lifecycle transition.
func TestProbeLifecycleContinuity(t *testing.T) {
	for _, tc := range []struct {
		fault, assertion string
		cycles           int
	}{
		{"foreign_restart_boot", "M6-01.cold_restart_describe", 0},
		{"foreign_restart_container", "M6-01.cold_restart_describe", 0},
		{"cold_keeps_taps", "M0-10.cold.probe_visible", 0},
		{"cold_double_tap", "M0-10.cold.tap", 0},
		{"left_button_at:cold", "M6-02.input.swipe_left", 0},
		{"left_button_at:restart", "M0-10.cold.swipe_left", 0},
		{"resume_agent_changed", "M0-10.same_incarnation", 2},
		{"resume_profile_changed", "M0-10.same_incarnation", 2},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			at := -1
			if tc.cycles > 0 {
				at = tc.cycles
			}
			r := run(t, map[string]int{tc.fault: at}, 2)
			if r.Passed || !failedIDs(r)[tc.assertion] || len(r.Cycles) != tc.cycles || r.Teardown["passed"] != true {
				t.Fatalf("passed=%t cycles=%d failures=%v teardown=%v", r.Passed, len(r.Cycles), r.Failures, r.Teardown["passed"])
			}
		})
	}
}

func TestTemplateForkDisclosureSelection(t *testing.T) {
	for _, fault := range []string{"template_linux_disclosure", "template_wrong_reset", "template_duplicate", "legacy_disclosure"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			w.faults[fault] = -1
			r := driver(w, 2).Run(context.Background())
			if fault == "legacy_disclosure" {
				if !r.Passed {
					t.Fatalf("nested-only disclosure rejected: %v", r.Failures)
				}
				return
			}
			id := "M6-03.template_disclosure"
			if fault == "template_duplicate" {
				id = "M6-01.template"
			}
			if r.Passed || !failedIDs(r)[id] || w.hits["create"] != 0 {
				t.Fatalf("expected %s before create, got failures %v, creates %d", id, r.Failures, w.hits["create"])
			}
		})
	}
}

func TestEveryAssertionFailsClosed(t *testing.T) {
	for _, c := range failureCases {
		t.Run(c.id, func(t *testing.T) {
			parallelSimulation(t)
			r := run(t, c.faults, 2)
			if r.Passed {
				t.Fatalf("run passed despite fault %v", c.faults)
			}
			if !failedIDs(r)[c.id] {
				t.Fatalf("assertion %s not failed; failures: %v", c.id, r.Failures)
			}
			if len(r.Failures) == 0 || !strings.Contains(strings.Join(r.Failures, "\n"), c.id) {
				t.Fatalf("failure for %s not recorded in report failures", c.id)
			}
			if c.id != "M6-01.template" && !strings.HasPrefix(c.id, "M6-01.template") && c.id != "M6-05.limitations" && c.id != "M6-03.template_disclosure" && c.id != "M6-01.create" && r.Teardown["attempted"] != true {
				t.Fatalf("teardown not attempted after %s", c.id)
			}
		})
	}
}

// Every assertion recorded by a passing run has a fail-path case; the
// shared establishState path is exercised under both prefixes.
func TestEveryAssertionHasAFailureCase(t *testing.T) {
	r := run(t, nil, 2)
	covered := map[string]bool{}
	for _, c := range failureCases {
		covered[c.id] = true
	}
	var missing []string
	for _, a := range r.Assertions {
		id := a.ID
		if !covered[id] && !covered[strings.Replace(id, "M0-10.cold.", "M6-02.input.", 1)] {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	if len(slices.Compact(missing)) > 0 {
		t.Fatalf("assertions without a fail-path case: %v", slices.Compact(missing))
	}
}

func TestAndroidForkGeneratesHostKeyForFreshSource(t *testing.T) {
	r := run(t, map[string]int{"identity_no_ssh_keys": 1, "identity_no_adb_keys": -1}, 2)
	if !r.Passed {
		t.Fatal(r.Failures)
	}
	for id, observation := range map[string]string{
		"M6-03.platform_identity_reset":    "ssh_keys_present=true",
		"M6-03.android_identifiers_copied": "adb_keys_present=false",
	} {
		if !slices.ContainsFunc(r.Assertions, func(a Assertion) bool {
			return a.ID == id && a.Passed && strings.Contains(a.Observed, observation)
		}) {
			t.Errorf("%s did not record %s", id, observation)
		}
	}
}

func TestAndroidForkRequiresSnapshotInitrd(t *testing.T) {
	w := newWorld()
	w.faults["snapshot_no_initrd"] = -1
	r := driver(w, 2).Run(t.Context())
	s := w.snaps[r.Identity["snapshot_id"]]
	if s == nil || !s.Manifest.Valid() || s.Command.InitrdSHA256 != "" {
		t.Fatal("expected a valid capture without an initrd")
	}
	if r.Passed || !failedIDs(r)["M6-03.restore"] || w.hits["restore"] != 0 || r.Identity["fork_machine_id"] != "" {
		t.Fatalf("expected refusal before fork admission: %v", r.Failures)
	}
	if s.State != "deleted" || r.Teardown["passed"] != true {
		t.Fatalf("verified capture was not cleaned up: %v", r.Teardown)
	}
}

func TestAndroidStopContinuity(t *testing.T) {
	for _, fault := range []string{
		"stop_assignment", "stop_epoch", "stop_generation", "stop_desired_running",
		"stop_not_current", "stop_no_operation", "stop_held", "stop_other_operation",
		"stop_reused_start", "stop_wrong_start", "stop_other_machine", "stop_other_node", "stop_missing_command",
	} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			w.faults[fault] = 1
			r := driver(w, 2).Run(t.Context())
			if r.Passed || !failedIDs(r)["M6-01.stop"] || w.hits["snapshot_create"] != 0 ||
				w.hits["restore"] != 0 || len(r.Cycles) != 0 || r.Identity["snapshot_id"] != "" {
				t.Fatalf("mismatched stop entered capture: failures=%v snapshots=%d restores=%d", r.Failures, w.hits["snapshot_create"], w.hits["restore"])
			}
			if m := w.machines[r.Identity["machine_id"]]; m == nil || m.m.ObservedState != "deleted" {
				t.Fatal("source cleanup was skipped")
			}
		})
	}
}

func TestAndroidSnapshotMatchesStoppedCommand(t *testing.T) {
	w := newWorld()
	w.faults["snapshot_changed_command"] = -1
	r := driver(w, 2).Run(t.Context())
	if r.Passed || !failedIDs(r)["M6-03.snapshot"] || w.hits["snapshot_create"] != 1 || w.hits["restore"] != 0 || r.Identity["snapshot_id"] != "" || len(r.Cycles) != 0 {
		t.Fatalf("changed startup command accepted: %v", r.Failures)
	}
}

func TestAndroidSnapshotDiskGeometryBeforeRestore(t *testing.T) {
	for _, fault := range []string{"snapshot_swapped_disks", "snapshot_short_data"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			w.faults[fault] = -1
			r := driver(w, 2).Run(t.Context())
			s := w.snaps[r.Identity["snapshot_id"]]
			if s == nil || !s.Manifest.Valid() || s.Manifest.SHA256() != s.ManifestSHA256 {
				t.Fatal("fixture must pass generic manifest checks")
			}
			if r.Passed || !failedIDs(r)["M6-03.snapshot"] || w.hits["restore"] != 0 || s.State != "deleted" {
				t.Fatalf("expected refusal before restore and cleanup of the admitted capture: %v", r.Failures)
			}
		})
	}
}

func TestUnverifiedCaptureIsNotRestoredOrDeleted(t *testing.T) {
	for _, fault := range []string{"snapshot_epoch", "snapshot_owner", "snapshot_reply_lost", "snapshot_no_profile", "snapshot_other_profile", "snapshot_other_kernel", "snapshot_other_policy"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			w.faults[fault] = -1
			r := driver(w, 2).Run(t.Context())
			if r.Passed || !failedIDs(r)["M6-03.snapshot"] || w.hits["restore"] != 0 || len(r.Cycles) != 0 ||
				r.Teardown["passed"] != false || !failedIDs(r)["teardown.snapshot_delete"] || len(w.snaps) != 1 || len(w.machines) != 1 {
				t.Fatalf("unverified capture was not held for reconciliation: %v", r.Failures)
			}
			for _, s := range w.snaps {
				if s.State != "ready" {
					t.Fatalf("unverified snapshot changed to %s", s.State)
				}
			}
		})
	}
}

func TestUnverifiedRestoreNeverBecomesADeletionTarget(t *testing.T) {
	for _, fault := range []string{"restore_other_target", "restore_other_action", "restore_other_template", "restore_inventory_mismatch", "restore_reply_lost"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			w.faults[fault] = -1
			r := driver(w, 2).Run(t.Context())
			if r.Passed || r.Teardown["passed"] != false || !failedIDs(r)["M6-03.restore"] || !failedIDs(r)["teardown.fork_delete"] || len(w.machines) < 2 {
				t.Fatalf("unverified restore was not held for reconciliation: %v", r.Failures)
			}
			for id, f := range w.machines {
				if id != r.Identity["machine_id"] && f.m.DesiredState != "running" {
					t.Fatalf("unverified machine changed to %s", f.m.DesiredState)
				}
			}
			if s := w.snaps[r.Identity["snapshot_id"]]; s == nil || s.State != "ready" {
				t.Fatal("snapshot not retained for reconciliation")
			}
		})
	}
}

func TestStaleForkDeletionFailsWithoutAnotherDelete(t *testing.T) {
	for _, fault := range []string{"stale_fork_deletion", "held_fork_deletion"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			w.faults[fault] = 1
			r := driver(w, 2).Run(t.Context())
			if r.Passed || r.Teardown["passed"] != false || w.hits[fault] != 1 ||
				!failedIDs(r)["M6-03.fork_delete"] || !failedIDs(r)["teardown.fork_delete"] {
				t.Fatalf("unexpected handling of stale fork deletion: %v", r.Failures)
			}
		})
	}
}

func TestForkReassignmentBlocksDeletionAndTeardownRetry(t *testing.T) {
	w := newWorld()
	w.faults["fork_reassigned"] = -1
	r := driver(w, 2).Run(t.Context())
	f := w.machines[r.Identity["fork_machine_id"]]
	if f == nil || f.m.DesiredState != "running" || r.Passed || r.Teardown["passed"] != false ||
		!failedIDs(r)["M6-03.fork_delete"] || !failedIDs(r)["teardown.fork_delete"] {
		t.Fatalf("reassigned fork was not held for reconciliation: %v", r.Failures)
	}
}

func TestTeardownRetiresForkAndSnapshotLeftByFailedForkStep(t *testing.T) {
	w := newWorld()
	w.faults["name:fork-delete"] = -1
	w.faults["name:snapshot-delete"] = -1
	r := driver(w, 2).Run(context.Background())
	failed := failedIDs(r)
	if r.Passed || !failed["M6-03.fork_delete"] || !failed["M6-03.snapshot_delete"] {
		t.Fatalf("fork cleanup failures not recorded: %v", r.Failures)
	}
	passed := map[string]bool{}
	for _, a := range r.Assertions {
		if a.Passed {
			passed[a.ID] = true
		}
	}
	if !passed["teardown.fork_delete"] || !passed["teardown.snapshot_delete"] || failed["teardown.fork_delete"] {
		t.Fatalf("teardown did not retire leftovers: %+v", r.Assertions[len(r.Assertions)-6:])
	}
	for _, f := range w.machines {
		if f.m.ObservedState != "deleted" {
			t.Fatalf("machine %s left %s", f.m.ID, f.m.ObservedState)
		}
	}
}

// Recorded failures that leave known device state do not skip independent
// steps; the run still fails.
func TestIndependentFailuresDoNotSkipCycles(t *testing.T) {
	for _, fault := range []string{"logcat_oversize", "text_delivered", "fork_android_id_reset", "foreign_allowed"} {
		r := run(t, map[string]int{fault: -1}, 2)
		if r.Passed || len(r.Cycles) != 2 || !r.Cycles[1].Passed || len(r.Skipped) != 0 {
			t.Fatalf("%s: passed=%t cycles=%d skipped=%v", fault, r.Passed, len(r.Cycles), r.Skipped)
		}
	}
	// A fork left behind blocks the cycles that need its capacity.
	r := run(t, map[string]int{"name:fork-delete": -1}, 2)
	if len(r.Cycles) != 0 || len(r.Skipped) != 1 || !strings.HasPrefix(r.Skipped[0], "checkpoint_cycles") {
		t.Fatalf("cycles ran with a leftover fork: %v", r.Skipped)
	}
}

func TestColdBootMismatchStopsBeforeRelaunch(t *testing.T) {
	w := newWorld()
	w.faults["start_same_boot"] = -1
	r := driver(w, 2).Run(t.Context())
	if r.Passed || !failedIDs(r)["M0-10.cold_new_boot"] || w.hits["android_launch"] != 1 ||
		len(r.Cycles) != 0 || r.Teardown["passed"] != true {
		t.Fatalf("unexpected cold restart outcome: %v hits=%v teardown=%v", r.Failures, w.hits, r.Teardown)
	}
}

func TestResumeMismatchStopsBeforeInteractionAndCollection(t *testing.T) {
	for _, tc := range []struct {
		fault, check string
		at           int
	}{
		{"foreign_ready_container", "binder_display_ready", 2},
		{"exposure_wildcard", "adb_loopback_only", 3}, // initial launch, then two resumes
		{"clock_unavailable", "clock", 2},
		{"clock_missing", "clock", 2},
		{"clock_skew", "clock", 2},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			w := newWorld()
			w.faults[tc.fault] = tc.at
			r := driver(w, 2).Run(t.Context())
			if r.Passed || len(r.Cycles) != 2 || !r.Cycles[0].Passed || r.Cycles[1].Passed ||
				len(r.Failures) != 1 || !failedIDs(r)["M0-10."+tc.check] || r.Teardown["passed"] != true {
				t.Fatalf("unexpected failure or teardown: %v %v", r.Failures, r.Teardown)
			}
			var last Assertion
			for _, a := range r.Assertions {
				if a.Cycle == 2 {
					last = a
				}
			}
			if last.ID != "M0-10."+tc.check || last.Passed || w.hits["swipe_at:resume"] != 1 || w.hits["collect_backing_kept"] != 0 {
				t.Fatalf("continued after failure: last=%+v hits=%v", last, w.hits)
			}
		})
	}
}

func TestFailedCycleStopsAndIsCountedOnce(t *testing.T) {
	r := run(t, map[string]int{"clock_skew": 2}, 5)
	if len(r.Cycles) != 2 || !r.Cycles[0].Passed || r.Cycles[1].Passed || len(r.Cycles[1].Failures) != 1 {
		t.Fatalf("cycles %+v", r.Cycles)
	}
	if !strings.Contains(r.Markdown(), "requested 5, attempted 2, passed 1, failed 1") {
		t.Fatal(r.Markdown())
	}
	if r.Teardown["passed"] != true {
		t.Fatalf("teardown after failed cycle: %v", r.Teardown)
	}
}

func TestKeepOnFailureRetainsState(t *testing.T) {
	w := newWorld()
	w.faults["stuck:resume"] = -1
	d := driver(w, 2)
	d.Config.KeepOnFailure = true
	r := d.Run(context.Background())
	if r.Passed || r.Teardown["retained"] != true || r.Teardown["attempted"] == true {
		t.Fatalf("teardown %v", r.Teardown)
	}
}

func TestConfigRejectsUnpinnedAPK(t *testing.T) {
	w := newWorld()
	d := driver(w, 2)
	d.Config.APK = []byte("other")
	r := d.Run(context.Background())
	if r.Passed || !failedIDs(r)["config"] || len(w.machines) != 0 {
		t.Fatalf("config not refused before any mutation: %v", r.Failures)
	}
}

func TestHundredCyclesClaimsM010AndReportsP95(t *testing.T) {
	r := run(t, nil, 100)
	if !r.Passed || len(r.Cycles) != 100 || !slices.Contains(r.TrackerTasks, "M0-10") {
		t.Fatalf("passed=%t cycles=%d tasks=%v failures=%v", r.Passed, len(r.Cycles), r.TrackerTasks, r.Failures)
	}
	requireNoM604Evidence(t, r)
	for _, m := range r.Measurements {
		if m.Metric == "checkpoint_resume" && (m.P95 == nil || m.Samples != 100 || m.Values != nil) {
			t.Fatalf("resume measurement %+v", m)
		}
		if m.Metric == "android_boot_completed" && m.P95 != nil {
			t.Fatal("p95 reported for a single sample")
		}
	}
}

// TST-004: a failed orientation action returns no result; the check detail
// must not dereference it, and teardown must still run.
func TestFailedOrientationActionDoesNotPanic(t *testing.T) {
	// Occurrence 1 is the landscape rotation, 3 the portrait rotation (2 is
	// the stale-epoch request, which is refused either way).
	for _, c := range []struct {
		hit int
		id  string
	}{{1, "M6-02.orientation_landscape"}, {3, "M6-02.orientation_portrait"}} {
		w := newWorld()
		w.faults["android_orientation"] = c.hit
		var r *Report
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("%s: driver panicked: %v", c.id, p)
				}
			}()
			r = driver(w, 1).Run(context.Background())
		}()
		if r.Passed || !failedIDs(r)[c.id] {
			t.Fatalf("%s not failed: %v", c.id, r.Failures)
		}
		for _, f := range w.machines {
			if f.m.ObservedState != "deleted" {
				t.Fatalf("%s: machine %s left %s (teardown skipped)", c.id, f.m.ID, f.m.ObservedState)
			}
		}
	}
}

// TST-002: a cancelled run did not complete its checks and must not pass,
// whether the context ends between steps or inside one.
func TestCancelledRunFails(t *testing.T) {
	t.Run("between_steps", func(t *testing.T) {
		w := newWorld()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d := driver(w, 1)
		evidence := d.Evidence
		d.Evidence = func(name string, data []byte) error {
			cancel() // ends the context inside describe_and_first_frame
			return evidence(name, data)
		}
		r := d.Run(ctx)
		if r.Passed || !failedIDs(r)["run_complete"] || len(r.Skipped) == 0 {
			t.Fatalf("cancelled run passed=%t failures=%v skipped=%v", r.Passed, r.Failures, r.Skipped)
		}
		if r.Teardown["passed"] != true {
			t.Fatalf("teardown did not run cleanly: %v", r.Teardown)
		}
	})
	t.Run("inside_last_step", func(t *testing.T) {
		w := newWorld()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d := driver(w, 2)
		d.Config.SuspendDwell = 7 * time.Second
		d.Sleep = func(ctx context.Context, dur time.Duration) error {
			if dur == 7*time.Second && d.cycle == 2 {
				cancel() // ends the context during the checkpoint dwell
			}
			w.now = w.now.Add(dur)
			return ctx.Err()
		}
		r := d.Run(ctx)
		if r.Passed || !failedIDs(r)["M0-10.dwell"] || len(r.Cycles) != 2 || !r.Cycles[0].Passed ||
			r.Cycles[1].Passed || len(r.Cycles[1].Failures) != 1 || len(r.Failures) != 1 ||
			r.Cycles[1].Failures[0] != r.Failures[0] || !strings.Contains(r.Failures[0], "M0-10.dwell (cycle 2)") ||
			!strings.Contains(r.Failures[0], context.Canceled.Error()) || r.Cycles[1].ResumeOperationID != "" ||
			w.machines[r.Identity["machine_id"]].resumes != 1 || r.Teardown["passed"] != true {
			t.Fatalf("run cancelled in its last step passed=%t failures=%v", r.Passed, r.Failures)
		}
	})
}

// The fake world refuses calls under an ended context, as the real client,
// observer, viewer and pause do; otherwise a driver that passed its run context
// to teardown would look correct in tests.
func TestFakeWorldHonoursCancellation(t *testing.T) {
	w := newWorld()
	api, obs := fakeAPI{w}, fakeObserver{w}
	f := api.add(hexN(4242, 64))
	ref := MachineRef{ID: f.m.ID}
	view := &fakeViewer{w: w, f: f, width: 720, height: 1280}
	w.cps["c"] = &machines.CheckpointOperation{ID: "c", MachineID: f.m.ID, State: "suspended"}
	w.snaps["s"] = &machines.Snapshot{ID: "s", SourceMachineID: f.m.ID, State: "ready"}
	f.snapshot = "c"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := map[string]func() error{
		"Templates":        func() error { _, e := api.Templates(ctx); return e },
		"CreateMachine":    func() error { _, e := api.CreateMachine(ctx, "n", "tmpl"); return e },
		"Machine":          func() error { _, e := api.Machine(ctx, f.m.ID); return e },
		"StartMachine":     func() error { _, e := api.StartMachine(ctx, "n", f.m.ID); return e },
		"StopMachine":      func() error { _, e := api.StopMachine(ctx, "n", f.m.ID); return e },
		"DeleteMachine":    func() error { return api.DeleteMachine(ctx, "n", f.m.ID) },
		"CheckpointAction": func() error { _, e := api.CheckpointAction(ctx, "n", "suspend", f.m.ID); return e },
		"Checkpoint":       func() error { _, e := api.Checkpoint(ctx, "c"); return e },
		"Collect":          func() error { _, e := api.Collect(ctx, "n", "c"); return e },
		"CreateSnapshot":   func() error { _, e := api.CreateSnapshot(ctx, "n", f.m.ID); return e },
		"Snapshot":         func() error { _, e := api.Snapshot(ctx, "s"); return e },
		"RestoreSnapshot":  func() error { _, e := api.RestoreSnapshot(ctx, "n", "s"); return e },
		"DeleteSnapshot":   func() error { return api.DeleteSnapshot(ctx, "n", "s") },
		"Android":          func() error { _, e := api.Android(ctx, f.m.ID, AndroidRequest{Action: "describe"}); return e },
		"UploadAPK":        func() error { _, e := api.UploadAPK(ctx, "n", f.m.ID, "f.apk", probeAPK, ""); return e },
		"OpenViewer":       func() error { _, e := api.OpenViewer(ctx, f.m.ID, "portrait"); return e },
		"RawAccess":        func() error { _, e := api.RawAccess(ctx, f.m.ID, "adb"); return e },
		"Frame":            func() error { _, e := view.Frame(ctx); return e },
		"Tap":              func() error { return view.Tap(ctx, 1, swipeTop-1) },
		"Swipe":            func() error { return view.Swipe(ctx, 1, 1, 2, 2) },
		"Readiness":        func() error { _, e := obs.Readiness(ctx, ref); return e },
		"Exposure":         func() error { _, e := obs.Exposure(ctx, ref); return e },
		"Clock":            func() error { _, e := obs.Clock(ctx, ref); return e },
		"Identity":         func() error { _, e := obs.Identity(ctx, ref); return e },
		"Privilege":        func() error { _, e := obs.Privilege(ctx, ref); return e },
		"Leaks":            func() error { _, e := obs.Leaks(ctx, nil); return e },
		"CPU":              func() error { _, e := obs.CPU(ctx, ref); return e },
		"Probe":            func() error { _, _, e := fakeForeign{w}.Probe(ctx, "proj", f.m.ID); return e },
		"Dial":             func() error { return fakePorts{w}.Dial(ctx, "192.0.2.1:1") },
		"Sleep":            func() error { return driver(w, 1).Sleep(ctx, time.Second) },
	}
	for name, call := range calls {
		if e := call(); !errors.Is(e, context.Canceled) {
			t.Errorf("%s under a cancelled context returned %v, want context.Canceled", name, e)
		}
	}
	if f.m.ObservedState != "running" || len(w.machines) != 1 || len(w.snaps) != 1 || w.snaps["s"].State != "ready" || len(w.cps) != 1 || w.cps["c"].State != "suspended" || f.app.taps != 0 {
		t.Fatalf("a refused call mutated the world: state=%s machines=%d snaps=%d cps=%d checkpoint=%s taps=%d", f.m.ObservedState, len(w.machines), len(w.snaps), len(w.cps), w.cps["c"].State, f.app.taps)
	}
}

// cancelOnUpload ends the run context once the APK upload is admitted, so the
// rest of the APK step runs under a cancelled context.
type cancelOnUpload struct {
	fakeAPI
	cancel context.CancelFunc
}

func (a cancelOnUpload) UploadAPK(ctx context.Context, name, machine, file string, apk []byte, sum string) (Upload, error) {
	u, e := a.fakeAPI.UploadAPK(ctx, name, machine, file, apk, sum)
	a.cancel()
	return u, e
}

// A run cancelled inside a step stops that step on its next call, and
// teardown still deletes the machine because it runs without the cancelled
// run context (the #589 review's surviving mutant G12).
func TestTeardownOutlivesCancelledStep(t *testing.T) {
	w := newWorld()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := driver(w, 1)
	d.API = cancelOnUpload{fakeAPI{w}, cancel}
	r := d.Run(ctx)
	failed := failedIDs(r)
	if r.Passed || !failed["M6-02.apk_install"] {
		t.Fatalf("cancelled APK step not failed: passed=%t failures=%v", r.Passed, r.Failures)
	}
	for _, a := range r.Assertions {
		if a.ID == "M6-02.apk_install" && !strings.Contains(a.Observed, context.Canceled.Error()) {
			t.Fatalf("APK install observed %q, want the cancellation", a.Observed)
		}
	}
	if r.Teardown["passed"] != true {
		t.Fatalf("teardown did not run cleanly after cancellation: %v failures=%v", r.Teardown, r.Failures)
	}
	if len(w.machines) == 0 {
		t.Fatal("no machine was created")
	}
	for _, f := range w.machines {
		if f.m.ObservedState != "deleted" {
			t.Fatalf("machine %s left %s after a cancelled run", f.m.ID, f.m.ObservedState)
		}
	}
}

func TestInvalidResumeClockEvidence(t *testing.T) {
	for _, fault := range []string{"clock_missing", "clock_wrap", "clock_reversed"} {
		t.Run(fault, func(t *testing.T) {
			r := run(t, map[string]int{fault: 1}, 2)
			if r.Passed || !failedIDs(r)["M0-10.clock"] || len(r.Cycles) != 1 || r.Cycles[0].ClockSkewMS != nil || r.Teardown["passed"] != true {
				t.Fatalf("passed=%t failures=%v cycles=%d cleanup=%v", r.Passed, r.Failures, len(r.Cycles), r.Teardown["passed"])
			}
		})
	}
}

func TestProbeNeedsTwoConsecutiveReadableFrames(t *testing.T) {
	w := newWorld()
	w.faults["blank_probe_frame"] = 2
	d := driver(w, 2)
	d.Config.UITimeout = 10 * time.Second
	v := &fakeViewer{w: w, f: &fakeMachine{app: &appState{launched: true, swipe: SwipeRight}}, width: 720, height: 1280}
	_, _, err := d.waitScreen(context.Background(), v, func(s ProbeScreen) bool { return s.Swipe == SwipeRight })
	if err != nil || w.hits["frame"] != 4 {
		t.Fatalf("want two readable frames after the blank second frame, got %d total frames: %v", w.hits["frame"], err)
	}
}

func TestSourceRestartRequiresForkAndSnapshotCleanup(t *testing.T) {
	for _, fault := range []string{"name:fork-delete", "name:snapshot-delete"} {
		t.Run(fault, func(t *testing.T) {
			r := run(t, map[string]int{fault: -1}, 2)
			if r.Passed || r.Teardown["passed"] != true || len(r.Cycles) != 0 {
				t.Fatalf("unexpected outcome after %s: %v, teardown %v", fault, r.Failures, r.Teardown)
			}
			for _, a := range r.Assertions {
				if a.ID == "M6-01.start" || a.ID == "M6-01.cold_restart_readiness" {
					t.Fatalf("source restart attempted before cleanup after %s", fault)
				}
			}
		})
	}
}

// The observer is a separate process for each poll. Simulate a change
// between polls while keeping the machine and both operation IDs fixed.
type readinessPolls struct {
	Observer
	fault string
}

func (o readinessPolls) Readiness(ctx context.Context, m MachineRef) (Readiness, error) {
	r, err := o.Observer.Readiness(ctx, m)
	if err != nil {
		return r, err
	}
	switch r.Stage {
	case "agent":
		r.ContainerID = ""
		if o.fault == "early boot" {
			r.GuestBootID = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
		} else {
			r.GuestBootID = ""
		}
	case "container":
		switch o.fault {
		case "boot":
			r.GuestBootID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
		case "container":
			r.ContainerID = hexN(999, 64)
		case "missing":
			r.ContainerID = ""
		case "malformed":
			r.GuestBootID = "invalid"
		}
	case "android":
		// A temporary loss of visibility must not reset earlier identities.
		r.Stage, r.GuestBootID, r.ContainerID = "agent", "", ""
	case "binder":
		r.Stage = "display"
		if o.fault == "display" {
			r.ContainerID = hexN(998, 64)
		}
	}
	return r, nil
}

func TestReadinessPollsKeepIncarnation(t *testing.T) {
	for _, fault := range []string{"stable", "early boot", "boot", "container", "missing", "malformed", "display"} {
		t.Run(fault, func(t *testing.T) {
			d := driver(newWorld(), 2)
			d.Observer = readinessPolls{d.Observer, fault}
			r := d.Run(t.Context())
			if fault == "stable" {
				if !r.Passed || len(r.Cycles) != 2 || r.Teardown["passed"] != true {
					t.Fatalf("stable startup refused: %v", r.Failures)
				}
				return
			}
			if r.Passed || !failedIDs(r)["M6-01.cold_readiness"] || len(r.Cycles) != 0 || r.Teardown["passed"] != true {
				t.Fatalf("passed=%t failures=%v cycles=%d teardown=%v", r.Passed, r.Failures, len(r.Cycles), r.Teardown)
			}
		})
	}
}

func TestRestartReadinessRequiresAdmittedRuntime(t *testing.T) {
	for _, fault := range []string{"later_restart", "restart_assignment", "restart_epoch", "restart_generation", "restart_node_generation"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			w.faults[fault] = -1
			r := driver(w, 2).Run(t.Context())
			if r.Passed || !failedIDs(r)["M6-01.cold_restart_readiness"] || len(r.Cycles) != 0 || r.Teardown["passed"] != true {
				t.Fatal(r.Failures, r.Teardown)
			}
			admitted := r.Identity["cold_restart_operation_id"]
			want := []string{r.Identity["source_create_operation_id"], r.Identity["fork_restore_operation_id"], admitted}
			if fault == "later_restart" {
				want = append(want, w.lastRuntime)
			}
			if admitted == "" || !slices.Equal(r.scannedOperations, want) {
				t.Fatalf("scan %v, want %v", r.scannedOperations, want)
			}
		})
	}
}

func TestForkProbeUninstall(t *testing.T) {
	for _, fault := range []string{"", "fork_app_lost", "fork_same_boot", "fork_new_container", "uninstall_unknown"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			if fault != "" {
				w.faults[fault] = -1
			}
			r := driver(w, 1).Run(t.Context())
			want := 0
			if fault == "" || fault == "uninstall_unknown" {
				want = 1
			}
			if w.hits["android_uninstall"] != want || r.Teardown["passed"] != true || r.Passed != (fault == "") {
				t.Fatalf("uninstall attempts %d, teardown %v, failures %v", w.hits["android_uninstall"], r.Teardown, r.Failures)
			}
			if fault == "" {
				for _, id := range []string{"M6-02.apk_uninstall", "M6-02.apk_removed", "M0-10.cold_package_retained"} {
					if !slices.ContainsFunc(r.Assertions, func(a Assertion) bool { return a.ID == id && a.Passed }) {
						t.Errorf("missing %s", id)
					}
				}
			}
		})
	}
}

func TestExternalADBCoverage(t *testing.T) {
	good := []string{"192.0.2.10:5555", "192.0.2.10:5037", "[2001:db8::10]:5555", "[2001:db8::10]:5037"}
	if !ValidADBTargets(good) {
		t.Fatal("valid paired targets refused")
	}
	for _, bad := range [][]string{nil, good[:2], good[2:], good[:3], append(slices.Clone(good), good[0]), append(slices.Clone(good), "192.0.2.11:5555")} {
		if ValidADBTargets(bad) {
			t.Fatal("incomplete or duplicate targets")
		}
	}
	for _, host := range []string{"127.0.0.1", "[::1]", "[::ffff:192.0.2.11]", "0.0.0.0", "[fe80::1%lo]", "[2001:db8::11%lo]", "[ff02::1]"} {
		if ValidADBTargets(append(slices.Clone(good), host+":5555", host+":5037")) {
			t.Fatal("invalid address pair accepted", host)
		}
	}
	for _, bad := range []string{"localhost:5555", "127.0.0.1:5555", "[::1]:5555", "192.0.2.10:1", "[::ffff:192.0.2.10]:5555", "0.0.0.0:5555", "[fe80::1%lo]:5555", "192.0.2.10"} {
		if ValidADBTargets(append([]string{bad}, good[1:]...)) {
			t.Fatal("invalid address accepted", bad)
		}
	}
}

func TestPollDeadline(t *testing.T) {
	for _, tc := range []struct {
		name              string
		elapsed, interval time.Duration
		readyAt           int
		cancel            bool
		want              error
		calls             int
	}{
		{"on_time", 0, time.Second / 2, 2, false, nil, 2},
		{"late_read", 2 * time.Second, time.Second, 1, false, context.DeadlineExceeded, 1},
		{"at_deadline", time.Second, time.Second, 1, false, context.DeadlineExceeded, 1},
		{"long_interval", 0, 2 * time.Second, 2, false, context.DeadlineExceeded, 1},
		{"canceled", 0, time.Second, 1, true, context.Canceled, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld()
			d := driver(w, 2)
			d.Config.PollInterval = tc.interval
			start := w.now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			last, err := d.wait(ctx, time.Second, func(poll context.Context) (bool, string, error) {
				if _, ok := poll.Deadline(); !ok {
					t.Fatal("unbounded read")
				}
				calls++
				w.now = w.now.Add(tc.elapsed)
				if tc.cancel {
					cancel()
				}
				return calls >= tc.readyAt, "observed", nil
			})
			if !errors.Is(err, tc.want) || last != "observed" || calls != tc.calls {
				t.Fatalf("last=%q err=%v calls=%d", last, err, calls)
			}
			if tc.interval > time.Second && w.now.Sub(start) != time.Second {
				t.Fatal("sleep exceeded remaining time")
			}
		})
	}
}
