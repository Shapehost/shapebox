//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// r4SourceQuery returns one of teardown r4's (or r3's) json_build_object
// queries from its source, so that this test runs exactly what the teardown
// runs.
func r4SourceQuery(t *testing.T, file, open string) string {
	t.Helper()
	src, err := os.ReadFile("../m3teardown/" + file)
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, open)
	if i < 0 {
		t.Fatal(open, "not found in", file)
	}
	s = s[i+len(open):]
	j := strings.IndexByte(s, '`')
	if j < 0 {
		t.Fatal(open, "not terminated")
	}
	return s[:j]
}

// TestResumedCheckpointStopAndDeleteSettlesForR4 is W3b's settlement (M5
// runbook "W3 rerun after the missed fault", S.2-S.5): a checkpoint whose
// ordinary resume launched (checkpoint running with a resume receipt, the
// reservation still held), then an ordinary stop and checkpoint-delete. It
// pins what the runbook claims: the plain delete is refused while the
// checkpoint is held; the cleanup command pins exactly the consumed checkpoint
// with the resume as its start operation and the original disk owner; after
// the cleanup receipt every hold is released, the checkpoint is retired and
// the machine deleted; and teardown r3/r4's snapshot queries see nothing open:
// one checkpoint and one resume attempt, no retirement, disposal, ordinary
// disposal, transition, lifecycle, grant, preparation or cancellation row.
func TestResumedCheckpointStopAndDeleteSettlesForR4(t *testing.T) {
	s, db, ctx, cert, current, _ := execStoreFixture(t)
	original := current
	r, _, e := s.Suspend(ctx, "operator", execProject, current.MachineID, "w3b")
	if e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
	if r, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d); e != nil {
		t.Fatal(e)
	}
	sc := *r.SuspendCommand
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	suspended := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: sc.IssuedAt}, CompletedAt: sc.IssuedAt}
	if _, _, e = s.CompleteSuspend(ctx, cert, suspended); e != nil {
		t.Fatal(e)
	}
	if r, _, e = s.Resume(ctx, "operator", execProject, current.MachineID, "w3b-resume"); e != nil {
		t.Fatal(e)
	}
	current = *r.ResumeCommand
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); e != nil {
		t.Fatal(e)
	}
	rc := *current.CheckpointResume
	report := runtimeReport(current, "running", true)
	shape := rc.Manifest.Resources
	report.Status.StartedAt = rc.IssuedAt
	report.Status.ProfileSHA256 = rc.ProfileSHA256
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	report.Status.GuestBootID = rc.Manifest.Source.GuestBootID
	report.Status.Evidence.GuestBootID = report.Status.GuestBootID
	resumed := hostruntime.ResumeResult{Version: 1, Command: rc, Status: report.Status, Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: compat.HostBootID, PID: 200, StartTicks: 2, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: rc.IssuedAt}
	if _, _, e = s.CompleteResume(ctx, cert, resumed); e != nil {
		t.Fatal(e)
	}
	// S.1: the launched resume leaves the checkpoint running with its
	// receipt and the reservation held; the plain delete is refused.
	cp, e := s.GetCheckpoint(ctx, "operator", execProject, r.ID)
	if e != nil || cp.State != "running" || cp.ResumeReceipt == nil {
		t.Fatalf("after the resume: state %q receipt %v (%v)", cp.State, cp.ResumeReceipt != nil, e)
	}
	if _, _, e = s.Delete(ctx, "operator", execProject, current.MachineID, "w3b-plain-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("plain delete with the checkpoint held", e)
	}
	// checkpoint-delete is refused while the machine runs.
	if _, _, e = s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "w3b-early-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("checkpoint-delete of a running machine", e)
	}
	// S.2: the ordinary stop.
	stop, _, e := s.Stop(ctx, "operator", execProject, current.MachineID, "w3b-stop")
	if e != nil {
		t.Fatal(e)
	}
	if stop.CreateOperationID != current.OperationID {
		t.Fatal("stop names another incarnation", stop.CreateOperationID)
	}
	if _, e = s.AuthorizeStop(ctx, cert, current.OperationID, current.SHA256()); e != nil {
		t.Fatal(e)
	}
	var raw []byte
	if e = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1`, current.OperationID).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var observed RuntimeObservation
	if e = json.Unmarshal(raw, &observed); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	observed.ReportKey = strings.Repeat("9", 32)
	observed.ObservedAt = now
	observed.Status.State = "stopped"
	observed.Status.StoppedAt = &now
	observed.Status.Evidence.CleanupVerified = true
	if _, _, e = s.ObserveRuntime(ctx, cert, observed); e != nil {
		t.Fatal(e)
	}
	input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: current.SHA256(), Status: observed.Status}
	completion, replay, e := s.CompleteStop(ctx, cert, input)
	if e != nil || replay || !completion.ComputeReleased || !completion.ReservationsHeld || completion.CreateOperationID != current.OperationID {
		t.Fatal("resumed stop", completion, replay, e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT r.compute_released_at=s.completed_at AND r.disk_released_at IS NULL
 AND r.released_at IS NULL AND cr.released_at IS NULL
 FROM machine_reservations r JOIN machine_stops s ON s.machine_id=r.machine_id
 JOIN machine_checkpoint_reservations cr ON cr.checkpoint_id=$2
 WHERE s.operation_id=$1`, stop.OperationID, r.ID).Scan(&held); e != nil || !held {
		t.Fatal("resumed stop must retain both storage reservations", e)
	}
	// S.3: checkpoint-delete pins exactly the consumed checkpoint, with the
	// resume as the start operation and the original disk owner.
	deleting, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "w3b-delete")
	if e != nil {
		t.Fatal(e)
	}
	cc := deleting.CleanupCommand
	if deleting.ID != r.ID || deleting.State != "cleaning" || cc == nil || cc.Version != 1 || len(cc.Checkpoints) != 1 || cc.Checkpoints[0].CheckpointID != r.ID || cc.Checkpoints[0].ManifestSHA256 != manifest.SHA256() ||
		cc.StartOperationID != current.OperationID || cc.StartCommandSHA256 != current.SHA256() || cc.DiskOwnerOperationID != original.OperationID || len(cc.ResumeDisposals) != 0 || cc.Abort != nil || cc.Cold != nil {
		t.Fatalf("cleanup command %+v", cc)
	}
	if same, replay, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "w3b-delete"); e != nil || !replay || same.CleanupCommand.SHA256() != cc.SHA256() {
		t.Fatal("checkpoint-delete replay", e)
	}
	if _, e = s.AuthorizeCheckpointCleanup(ctx, cert, r.ID, cc.SHA256()); e != nil {
		t.Fatal(e)
	}
	done := time.Now().UTC()
	receipt := hostruntime.CheckpointCleanupResult{Version: 1, Command: *cc, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cc.StartOperationID, CommandSHA256: cc.StartCommandSHA256, DeleteOperationID: cc.OperationID, ProfileSHA256: cc.ProfileSHA256, DeletedAt: done, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: done, ArtifactsRemoved: true}
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, receipt); e != nil {
		t.Fatal(e)
	}
	// The receipt still describes the original stop even though cleanup
	// has since released the retained disk and checkpoint reservations.
	if got, replay, err := s.CompleteStop(ctx, cert, input); err != nil || !replay || got != completion {
		t.Fatal("historical resumed stop", got, replay, err)
	}
	checkpointDeletedMachine(t, ctx, db, current.MachineID, current.OperationID, cc.OperationID)
	// S.4: everything released, the checkpoint retired, the machine deleted.
	cp, e = s.GetCheckpoint(ctx, "operator", execProject, r.ID)
	if e != nil || cp.State != "retired" || cp.CleanupReceipt == nil || !cp.CleanupReceipt.ArtifactsRemoved {
		t.Fatalf("after the cleanup: state %q (%v)", cp.State, e)
	}
	var desired, observedState string
	if e = db.QueryRowContext(ctx, `SELECT desired_state,observed_state FROM machines WHERE id=$1`, current.MachineID).Scan(&desired, &observedState); e != nil || desired != "deleted" || observedState != "deleted" {
		t.Fatalf("machine %s/%s (%v)", desired, observedState, e)
	}
	read := func(q string) map[string]any {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, q).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// r3's control-plane snapshot (the fixture's other machines aside: the
	// snapshot is database-wide, so only this machine's rows are counted).
	var open struct{ machine, checkpoint int }
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL),(SELECT count(*) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND r.released_at IS NULL)`, current.MachineID).Scan(&open.machine, &open.checkpoint); e != nil || open.machine != 0 || open.checkpoint != 0 {
		t.Fatalf("holds left: machine %d checkpoint %d (%v)", open.machine, open.checkpoint, e)
	}
	cpSnap := read(r4SourceQuery(t, "sql.go", "const controlPlaneQuery = `"))
	if cpSnap["checkpoint_reservations_unreleased"].(float64) != 0 || cpSnap["checkpoints_open"].(float64) != 0 {
		t.Fatalf("r3 snapshot %v", cpSnap)
	}
	// r4's transition snapshot, ten minutes later as M reads it.
	q := r4SourceQuery(t, "m5_host.go", "const transitionQuery = `")
	later := read(strings.ReplaceAll(q, "clock_timestamp()", "(clock_timestamp()+interval '10 minutes')"))
	want := map[string]float64{"checkpoints": 1, "resume_attempts": 1}
	for k, v := range later {
		if n := v.(float64); n != want[k] {
			t.Errorf("r4 transition snapshot %s=%v, want %v", k, n, want[k])
		}
	}
	for _, k := range r4SettledKeys {
		if _, ok := later[k]; !ok {
			t.Errorf("r4 key %s absent", k)
		}
	}
}
