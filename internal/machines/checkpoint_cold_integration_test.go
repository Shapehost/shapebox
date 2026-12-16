//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// onCheckpointBoot gives node a new accepted qualification for the same
// generation whose host generation names the checkpoint's host boot and host,
// as a real qualification on that boot does. The default fixture
// qualification names no boot, and a cold recovery is admitted only on the
// checkpoint's boot (CKP-102).
func onCheckpointBoot(t *testing.T, ctx context.Context, db *sql.DB, node string, source checkpoint.Compatibility) {
	t.Helper()
	requalify(t, ctx, db, node, qualificationtest.Requalification{Receipt: `jsonb_set(jsonb_set(q.receipt,'{host_generation,boot_id}',to_jsonb($2::text)),'{host_generation,machine_id_hash}',to_jsonb($3::text))`, Args: []any{source.HostBootID, source.HostID}})
}

func TestCheckpointColdRecoveryAuthorityAndHolds(t *testing.T) { testCheckpointColdRecovery(t, false) }
func TestCheckpointColdOwnerLifecycle(t *testing.T)            { testCheckpointColdRecovery(t, true) }
func TestCheckpointColdRecoveryCommitFailure(t *testing.T) {
	testColdRecoveryTransactions(t, false, false, true)
}
func testCheckpointColdRecovery(t *testing.T, lifecycle bool, integrity ...bool) {
	t.Helper()
	testColdRecoveryTransactions(t, lifecycle, len(integrity) > 0 && integrity[0], false)
}
func testColdRecoveryTransactions(t *testing.T, lifecycle, integrity, inject bool) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, launched := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	q, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, q.Resume.Manifest.CheckpointID))
	if e != nil {
		t.Fatal(e)
	}
	compat := q.Resume.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: compat, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	if integrity {
		refused.CurrentCompatibility = q.Resume.CurrentCompatibility
		refused.Classification = hostruntime.CheckpointIntegrityRefusalClassification
		proof := checkpointIntegrityEvidence(q.Resume.Manifest)
		refused.Integrity = &proof
		bad := refused
		changed := proof
		changed.ManifestSHA256 = strings.Repeat("0", 64)
		bad.Integrity = &changed
		if _, _, err := s.ObserveCheckpointRefusal(ctx, cert, bad); err == nil {
			t.Fatal("foreign integrity manifest accepted")
		}
		raw, _ := json.Marshal(refused)
		var wire hostruntime.CheckpointResumeRefusalResult
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		refused = wire
	}
	if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, refused); e != nil {
		t.Fatal(e)
	}

	r, _, e = s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "cancel")
	if e != nil {
		t.Fatal(e)
	}
	fence := hostruntime.CheckpointAbortResult{Version: 1, Command: *r.AbortCommand, FenceSHA256: r.AbortCommand.FenceSHA256(), SourceExit: refused.SourceExit, OwnershipRevision: 1, CompletedAt: r.AbortCommand.IssuedAt}
	if _, _, e = s.CompleteCheckpointAbort(ctx, cert, fence); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ColdRecoverCheckpoint(ctx, "operator", execProject, current.MachineID, "cold", false); !errors.Is(e, ErrInvalid) {
		t.Fatal("missing acknowledgment", e)
	}
	if _, _, e = s.ColdRecoverCheckpoint(ctx, "viewer", execProject, current.MachineID, "viewer", true); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer", e)
	}
	var hostBytes []byte
	if e = db.QueryRowContext(ctx, `SELECT q.receipt->'host_generation' FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`, current.NodeID).Scan(&hostBytes); e != nil {
		t.Fatal(e)
	}
	var host hostruntime.HostGeneration
	if e = json.Unmarshal(hostBytes, &host); e != nil {
		t.Fatal(e)
	}
	host.CPUIdentitySHA256 = strings.Repeat("e", 64)
	// The cold recovery boots on the checkpoint's host boot only (CKP-102).
	host.BootID, host.MachineIDHash = q.Resume.Manifest.Compatibility.HostBootID, q.Resume.Manifest.Compatibility.HostID
	hostBytes, _ = json.Marshal(host)
	digest := sha256.Sum256(hostBytes)
	newGeneration := hex.EncodeToString(digest[:])
	requalify(t, ctx, db, current.NodeID, qualificationtest.Requalification{Generation: `$2`, Receipt: `jsonb_set(q.receipt,'{host_generation}',$3::jsonb)`, Args: []any{newGeneration, string(hostBytes)}})

	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, current.NodeID, newGeneration); e != nil {
		t.Fatal(e)
	}
	admit := func(store *Store) (CheckpointColdOperation, bool, error) {
		return store.ColdRecoverCheckpoint(ctx, "operator", execProject, current.MachineID, "cold", true)
	}
	initial := auditCount(t, ctx, db)
	if !inject && !lifecycle && !integrity {
		checkSuspendedShape(t, ctx, db, current.MachineID, func(t *testing.T) error {
			got, replay, err := admit(s)
			if replay || !reflect.ValueOf(got).IsZero() {
				t.Fatal("drift returned cold recovery evidence")
			}
			return err
		})
	}
	var operation string
	check := func(admitted, running bool) {
		t.Helper()
		var count int
		var id, state string
		var generation, debt int64
		var compute, disk, checkpointHeld bool
		err := db.QueryRowContext(ctx, `SELECT m.current_operation_id,m.observed_state,m.generation,r.compute_released_at IS NULL,r.disk_released_at IS NULL AND r.released_at IS NULL,
 (SELECT count(*) FROM machine_checkpoint_cold_recoveries WHERE machine_id=m.id),
 COALESCE((SELECT source_disk_mib FROM machine_checkpoint_cold_recoveries WHERE operation_id=m.current_operation_id AND source_disk_released_at IS NULL),0),
 EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$2 AND released_at IS NULL)
 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, current.MachineID, q.Resume.Manifest.CheckpointID).Scan(&id, &state, &generation, &compute, &disk, &count, &debt, &checkpointHeld)
		want, delta, wantDebt := "resume_refused", 0, int64(0)
		if admitted {
			want, delta, wantDebt = "pending", 1, current.ReservedDiskMiB
		}
		if running {
			want = "running"
		}
		if err != nil || state != want || count != delta || generation != current.Generation+int64(delta) || compute != admitted || !disk || !checkpointHeld || debt != wantDebt || auditCount(t, ctx, db) != initial+delta || (!admitted && id != current.OperationID) || (operation != "" && operation != id) {
			t.Fatalf("state=%s count=%d generation=%d compute=%v disk=%v checkpoint=%v source=%d err=%v", state, count, generation, compute, disk, checkpointHeld, debt, err)
		}
		if admitted {
			operation = id
		}
	}
	if inject {
		check(false, false)
		for _, commit := range []bool{false, true, true} {
			got, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
			if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
				t.Errorf("commit=%v cold admission replay=%v err=%v", commit, replay, err)
			}
			check(commit, false)
		}
	}
	cold, replayed, e := admit(s)
	if e != nil || replayed != inject || (inject && cold.OperationID != operation) {
		t.Fatal("admit", replayed, e)
	}
	if cold.Command.NodeGeneration != newGeneration || cold.Command.CheckpointColdRecovery.Abort.Command.Resume.Identity.NodeGenerationSHA256 != current.NodeGeneration {
		t.Fatal("current/source node generations conflated")
	}
	if cold.Command.Generation != current.Generation+1 || cold.Command.DiskOwnerOperationID != cold.OperationID {
		t.Fatal("new owner")
	}
	same, replayed, e := s.ColdRecoverCheckpoint(ctx, "operator", execProject, current.MachineID, "cold", true)
	if e != nil || !replayed || same.Command.SHA256() != cold.Command.SHA256() {
		t.Fatal("replay", e)
	}
	wantOperatorAdmissions(t, ctx, db, "machine.checkpoint.cold-recover", "operator", false)
	if _, _, e = s.ColdRecoverCheckpoint(ctx, "operator", execProject, current.MachineID, "different", true); !errors.Is(e, ErrConflict) {
		t.Fatal("duplicate", e)
	}
	next, e := s.NextCommand(ctx, cert)
	if e != nil || next != nil {
		t.Fatal("generic launch", e)
	}
	if inject {
		for _, commit := range []bool{false, true, true} {
			fault := unconfirmedRelease(t, ctx, s, commit)
			if view, err := fault.GetCheckpointColdRecovery(ctx, "operator", execProject, current.MachineID); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(view).IsZero() {
				t.Errorf("commit=%v unconfirmed read: %v", commit, err)
			}
			if cmd, err := fault.NextCheckpointCold(ctx, cert); !errors.Is(err, errReleaseCommit) || cmd != nil {
				t.Errorf("commit=%v unconfirmed selection: %v", commit, err)
			}
			if grant, err := fault.AuthorizeCheckpointCold(ctx, cert, cold.OperationID, cold.Command.SHA256()); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(grant).IsZero() {
				t.Errorf("commit=%v unconfirmed grant: %v", commit, err)
			}
			var n int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_command_receipts WHERE operation_id=$1 AND assignment_id=$2 AND command_sha256=$3 AND node_id=$4`, operation, cold.Command.AssignmentID, cold.Command.SHA256(), cold.NodeID).Scan(&n); err != nil || n > 1 || (n == 1) != commit {
				t.Fatal("command receipts", n, err)
			}
			check(true, false)
		}
		if selected, err := s.NextCheckpointCold(ctx, cert); err != nil || selected == nil || selected.Command.SHA256() != cold.Command.SHA256() {
			t.Fatal("selection retry", err)
		}
	}
	grant, e := s.AuthorizeCheckpointCold(ctx, cert, cold.OperationID, cold.Command.SHA256())
	if e != nil {
		t.Fatal("authorize", e)
	}
	if e = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), grant, executiongrant.CheckpointColdRecoveryScope, cold.Command.SHA256(), cold.NodeID, newGeneration, cold.OperationID, time.Now()); e != nil {
		t.Fatal(e)
	}
	var debt int64
	if e = db.QueryRowContext(ctx, `SELECT source_disk_mib FROM machine_checkpoint_cold_recoveries WHERE operation_id=$1 AND source_disk_released_at IS NULL`, cold.OperationID).Scan(&debt); e != nil || debt != current.ReservedDiskMiB {
		t.Fatal("source debt", e)
	}
	qcold := *cold.Command.CheckpointColdRecovery
	status := launched.Status
	status.OperationID = cold.OperationID
	status.CommandSHA256 = cold.Command.SHA256()
	status.GuestBootID = "01234567-89ab-cdef-0123-456789abcdee"
	status.Evidence.GuestBootID = status.GuestBootID
	status.StartedAt = qcold.IssuedAt
	status.ProfileSHA256 = strings.Repeat("9", 64)
	runtime := launched.Runtime
	runtime.OperationID = cold.OperationID
	runtime.CommandSHA256 = cold.Command.SHA256()
	done := hostruntime.CheckpointColdRecoveryResult{Version: 1, Command: qcold, Status: status, Runtime: runtime, CurrentCompatibility: qcold.Abort.Command.Resume.Manifest.Compatibility, CompletedAt: qcold.IssuedAt, ProcessStateLost: true}
	done.CurrentCompatibility.CPUFingerprintSHA256 = strings.Repeat("d", 64)
	if !done.ValidFor(qcold) {
		t.Fatal("invalid synthetic result")
	}
	bad := done
	bad.Status.GuestBootID = qcold.Abort.Command.Resume.Manifest.Source.GuestBootID
	if _, _, e = s.CompleteCheckpointCold(ctx, cert, bad); e == nil {
		t.Fatal("warm boot accepted")
	}
	if inject {
		for _, commit := range []bool{false, true, true} {
			got, replay, err := unconfirmedRelease(t, ctx, s, commit).CompleteCheckpointCold(ctx, cert, done)
			if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
				t.Errorf("commit=%v completion replay=%v err=%v", commit, replay, err)
			}
			check(true, commit)
			var obs, events, intervals int
			err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$1),
 (SELECT count(*) FROM outbox_events WHERE operation_id=$1 AND event_type='operation.transitioned'),
 (SELECT count(*) FROM machine_running_intervals WHERE machine_id=$2 AND generation=$3)`, operation, current.MachineID, cold.Command.Generation).Scan(&obs, &events, &intervals)
			if err != nil || events > 1 || obs != events || intervals != events || (events == 1) != commit {
				t.Fatal("completion effects", obs, events, intervals, err)
			}
		}
	}
	completed, replayed, e := s.CompleteCheckpointCold(ctx, cert, done)
	if e != nil || replayed != inject || !sameCheckpointJSON(completed.Receipt, done) {
		t.Fatal("complete", e)
	}
	if inject {
		if view, err := s.GetCheckpointColdRecovery(ctx, "operator", execProject, current.MachineID); err != nil || !sameCheckpointJSON(view.Receipt, done) {
			t.Fatal("completion retry", err)
		}
		if selected, err := s.NextCheckpointCold(ctx, cert); err != nil || selected != nil {
			t.Fatal("completed command redelivered", err)
		}
		check(true, true)
	}
	if _, replayed, e = s.CompleteCheckpointCold(ctx, cert, done); e != nil || !replayed {
		t.Fatal("result replay", e)
	}
	if _, _, e = s.Delete(ctx, "operator", execProject, current.MachineID, "early-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("old owner bypass", e)
	}
	stop, _, e := s.Stop(ctx, "operator", execProject, current.MachineID, "stop-cold")
	if e != nil {
		t.Fatal(e)
	}

	if _, e = s.AuthorizeStop(ctx, cert, cold.OperationID, cold.Command.SHA256()); e != nil {
		t.Fatal("stop authority", e)
	}
	stopped := status
	stopped.State = "stopped"
	now := time.Now().UTC()
	stopped.StoppedAt = &now
	stopped.Evidence.CleanupVerified = true
	if _, _, e = s.ObserveRuntime(ctx, cert, RuntimeObservation{ReportKey: strings.Repeat("8", 32), OperationID: cold.OperationID, CommandSHA256: cold.Command.SHA256(), ObservedAt: now, Status: stopped}); e != nil {
		t.Fatal("stopped observation", e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: cold.Command.SHA256(), Status: stopped}); e != nil {
		t.Fatal("stop completion", e)
	}
	if _, _, e = s.Start(ctx, "operator", execProject, current.MachineID, "start"); !errors.Is(e, ErrConflict) {
		t.Fatal("generic restart", e)
	}
	cleanup, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "collect-source")
	if e != nil {
		t.Fatal("source cleanup", e)
	}
	cc := *cleanup.CleanupCommand
	if cc.Cold == nil || cc.Abort == nil || cc.StartOperationID != start.OperationID {
		t.Fatal("cleanup ownership")
	}
	if refused.Integrity != nil {
		if cc.Abort.Command.Refusal.Integrity == nil || cc.Abort.Command.Refusal.Integrity.SHA256() != refused.Integrity.SHA256() {
			t.Fatal("cleanup lost integrity authority")
		}
		raw, _ := json.Marshal(cc)
		var wire hostruntime.CheckpointCleanupCommand
		if err := json.Unmarshal(raw, &wire); err != nil || wire.SHA256() != cc.SHA256() {
			t.Fatal("cleanup wire binding", err)
		}
		cc = wire
	}
	terminal := hostruntime.CheckpointCleanupResult{Version: 1, Command: cc, ArtifactsRemoved: true, CompletedAt: now, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cc.StartOperationID, CommandSHA256: cc.StartCommandSHA256, DeleteOperationID: cc.OperationID, ProfileSHA256: cc.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}}
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, terminal); e != nil {
		t.Fatal("source completion", e)
	}
	if _, replayed, e = s.CompleteCheckpointCleanup(ctx, cert, terminal); e != nil || !replayed {
		t.Fatal("source replay", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("current owner released by source receipt", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT source_disk_released_at IS NOT NULL FROM machine_checkpoint_cold_recoveries WHERE operation_id=$1`, cold.OperationID).Scan(&held); e != nil || !held {
		t.Fatal("source debt retained", e)
	}
	if lifecycle {
		testColdOwnerLifecycle(t, s, db, ctx, cert, cold, stopped)
		return
	}
	deletion, _, e := s.Delete(ctx, "operator", execProject, current.MachineID, "delete-current")
	if e != nil {
		t.Fatal("current deletion", e)
	}
	if _, _, e = s.CompleteDelete(ctx, cert, deleteReceipt(cold.Command, deletion, RuntimeObservation{Status: stopped})); e != nil {
		t.Fatal("current completion", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("final holds", e)
	}
}
