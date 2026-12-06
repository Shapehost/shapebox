//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// suspendingCheckpoint admits a suspend and completes its discovery: the
// checkpoint is 'suspending' with its suspend command, as when a node's
// helper call fails after the intent.
func suspendingCheckpoint(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, CheckpointOperation, checkpoint.Compatibility) {
	t.Helper()
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	r, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "checkpoint")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, r.Discovery.SHA256()); e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
	if r, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d); e != nil || r.State != "suspending" || r.SuspendCommand == nil {
		t.Fatal(r.State, e)
	}
	return s, db, ctx, cert, c, r, compat
}

func suspendReport(r CheckpointOperation, stage, class string) SuspendFailureReport {
	return SuspendFailureReport{Version: 1, CheckpointID: r.ID, OperationID: r.SuspendCommand.Source.SuspendOperationID, CommandSHA256: r.SuspendCommand.SHA256(), Cause: hostruntime.FailureCause{Version: 1, Stage: stage, Class: class, Errno: 110, ErrnoName: "ETIMEDOUT", Message: "checkpoint snapshot create"}}
}

func suspendLifecycle(t *testing.T, db *sql.DB, ctx context.Context, id string) string {
	t.Helper()
	var out string
	if e := db.QueryRowContext(ctx, `SELECT row_to_json(x)::text FROM (SELECT c.state,c.suspend_command,c.suspend_receipt,m.desired_state,m.observed_state,m.observed_revision,m.current_operation_id,o.status,o.revision,(SELECT row_to_json(r) FROM machine_checkpoint_reservations r WHERE r.checkpoint_id=c.id) AS reservation,(SELECT row_to_json(r) FROM machine_reservations r WHERE r.machine_id=c.machine_id) AS machine_reservation FROM machine_checkpoints c JOIN machines m ON m.id=c.machine_id JOIN operations o ON o.id=m.current_operation_id WHERE c.id=$1) x`, id).Scan(&out); e != nil {
		t.Fatal(e)
	}
	return out
}

// CKP-105 follow-up S1 on PostgreSQL: the node's typed suspend failure is
// recorded once on its own suspending checkpoint; an identical report is a
// replay, a different one and every foreign or mismatched report are
// refused; nothing else changes; the tenant view shows only the stage and
// class; the record is immutable for any writer; a completed suspend refuses
// later reports.
func TestCheckpointSuspendFailureRecordedOnce(t *testing.T) {
	s, db, ctx, cert, c, r, compat := suspendingCheckpoint(t)
	report := suspendReport(r, "snapshot_create", "deadline_exceeded")
	before := suspendLifecycle(t, db, ctx, r.ID)

	// Shape: a refusal before the intent is never a suspend failure report.
	for name, mutate := range map[string]func(*SuspendFailureReport){
		"pre-intent cause": func(x *SuspendFailureReport) {
			x.Cause = hostruntime.FailureCause{Version: 1, Stage: "unknown", Class: "profile_conflict"}
		},
		"resume stage":      func(x *SuspendFailureReport) { x.Cause.Stage = "snapshot_load" },
		"retained + stage":  func(x *SuspendFailureReport) { x.Cause.Class = hostruntime.SuspendIntentRetainedClass },
		"untrusted message": func(x *SuspendFailureReport) { x.Cause.Message = "open /etc/shadow" },
		"version":           func(x *SuspendFailureReport) { x.Version = 2 },
	} {
		bad := report
		mutate(&bad)
		if _, e := s.RecordCheckpointSuspendFailure(ctx, cert, bad); !errors.Is(e, ErrInvalid) {
			t.Fatal(name, e)
		}
	}
	// Binding: the stored suspend command, its operation and checkpoint.
	for name, mutate := range map[string]func(*SuspendFailureReport){
		"command":    func(x *SuspendFailureReport) { x.CommandSHA256 = strings.Repeat("0", 64) },
		"operation":  func(x *SuspendFailureReport) { x.OperationID = strings.Repeat("0", 32) },
		"checkpoint": func(x *SuspendFailureReport) { x.CheckpointID = strings.Repeat("0", 32) },
		"start op":   func(x *SuspendFailureReport) { x.OperationID = c.OperationID },
	} {
		bad := report
		mutate(&bad)
		if _, e := s.RecordCheckpointSuspendFailure(ctx, cert, bad); e == nil {
			t.Fatal(name, "binding accepted")
		}
	}
	// Another node is refused at checkpointNode, with the unknown answer.
	if _, e := s.RecordCheckpointSuspendFailure(ctx, crossNodeCert(t, db, ctx), report); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("another node recorded a suspend failure", e)
	}
	if _, found, e := s.CheckpointSuspendFailureRecord(ctx, r.ID); e != nil || found {
		t.Fatal("record before any report", found, e)
	}

	replay, e := s.RecordCheckpointSuspendFailure(ctx, cert, report)
	if e != nil || replay {
		t.Fatal("record", replay, e)
	}
	if replay, e = s.RecordCheckpointSuspendFailure(ctx, cert, report); e != nil || !replay {
		t.Fatal("identical report is not a replay", replay, e)
	}
	retained := suspendReport(r, "unknown", hostruntime.SuspendIntentRetainedClass)
	retained.Cause.Errno, retained.Cause.ErrnoName, retained.Cause.Message = 0, "", ""
	if _, e = s.RecordCheckpointSuspendFailure(ctx, cert, retained); !errors.Is(e, ErrConflict) {
		t.Fatal("a second, different report replaced the first", e)
	}
	got, found, e := s.CheckpointSuspendFailureRecord(ctx, r.ID)
	if e != nil || !found || got.Report != report || got.RecordedAt.IsZero() {
		t.Fatal("read back", got, found, e)
	}
	if after := suspendLifecycle(t, db, ctx, r.ID); after != before {
		t.Fatalf("the report changed lifecycle state:\n%s\n%s", before, after)
	}

	// Tenant view: stage and class only.
	view, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, r.ID))
	if e != nil || view.SuspendFailure == nil || view.SuspendFailure.Stage != "snapshot_create" || view.SuspendFailure.Class != "deadline_exceeded" || view.SuspendFailure.RecordedAt.IsZero() {
		t.Fatal("tenant view", view.SuspendFailure, e)
	}
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), "ETIMEDOUT") || strings.Contains(string(raw), "snapshot create\"") || strings.Contains(string(raw), "errno") {
		t.Fatal("host-only cause detail reached the tenant view", string(raw))
	}

	// Observability: one suspending checkpoint with a typed failure.
	counts, e := s.ObservabilitySnapshot(ctx)
	if e != nil || counts.CheckpointSuspendFailuresRecorded != 1 || counts.CheckpointSuspendingOldestSeconds <= 0 {
		t.Fatal("observability", counts.CheckpointSuspendFailuresRecorded, counts.CheckpointSuspendingOldestSeconds, e)
	}

	// Any writer: the record is immutable, bounded, paired and needs the
	// suspend command.
	for name, q := range map[string]string{
		"replace":         `UPDATE machine_checkpoints SET suspend_failure='{"x":1}' WHERE id=$1`,
		"clear":           `UPDATE machine_checkpoints SET suspend_failure=NULL,suspend_failure_recorded_at=NULL WHERE id=$1`,
		"retime":          `UPDATE machine_checkpoints SET suspend_failure_recorded_at=clock_timestamp() WHERE id=$1`,
		"unbounded":       `UPDATE machine_checkpoints SET suspend_failure=jsonb_build_object('x',repeat('x',70000)) WHERE id=$1`,
		"non-object":      `UPDATE machine_checkpoints SET suspend_failure='[]'::jsonb WHERE id=$1`,
		"unpaired":        `UPDATE machine_checkpoints SET suspend_failure_recorded_at=NULL WHERE id=$1`,
		"without command": `UPDATE machine_checkpoints SET suspend_command=NULL WHERE id=$1`,
	} {
		if _, e = db.ExecContext(ctx, q, r.ID); e == nil {
			t.Fatal(name, "accepted")
		}
	}
	var other string
	if e = db.QueryRowContext(ctx, `SELECT suspend_failure::text FROM machine_checkpoints WHERE id=$1`, r.ID).Scan(&other); e != nil {
		t.Fatal(e)
	}
	var stored SuspendFailureReport
	if json.Unmarshal([]byte(other), &stored) != nil || stored != report {
		t.Fatal("stored report changed", other)
	}

	// A completed suspend keeps the record as history and refuses reports.
	sc := *r.SuspendCommand
	now := sc.IssuedAt.Add(time.Microsecond)
	h := strings.Repeat("e", 64)
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: now, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	result := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: now}, CompletedAt: now}
	if _, _, e = s.CompleteSuspend(ctx, cert, result); e != nil {
		t.Fatal("completion blocked by a recorded failure", e)
	}
	if _, e = s.RecordCheckpointSuspendFailure(ctx, cert, report); !errors.Is(e, ErrConflict) {
		t.Fatal("report after the receipt", e)
	}
	if _, found, _ = s.CheckpointSuspendFailureRecord(ctx, r.ID); !found {
		t.Fatal("history lost at completion")
	}
}

// Lock order (CKP-105 S1 regression): the report takes checkpointNode's locks
// in the order every node checkpoint writer takes them. A foreign
// certificate is refused without waiting for the project quota row; the
// checkpoint's own node waits for it. A report racing the suspend completion
// on the same checkpoint serializes on the checkpoint row and never
// deadlocks: either the report lands before the receipt or it is refused.
func TestCheckpointSuspendFailureLockOrder(t *testing.T) {
	s, db, ctx, cert, c, r, compat := suspendingCheckpoint(t)
	report := suspendReport(r, "copy", "recovery_required")
	other := crossNodeCert(t, db, ctx)
	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = hold.ExecContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, r.ProjectID); e != nil {
		t.Fatal(e)
	}
	started := time.Now()
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	if _, e = s.RecordCheckpointSuspendFailure(short, other, report); !errors.Is(e, ErrUnauthorized) || time.Since(started) > 3*time.Second {
		t.Fatalf("foreign report while the quota row is locked: %v after %s", e, time.Since(started))
	}
	cancel()
	short, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
	if _, e = s.RecordCheckpointSuspendFailure(short, cert, report); e == nil || errors.Is(e, ErrUnauthorized) {
		t.Fatalf("own report did not wait for the quota row: %v", e)
	}
	cancel()
	hold.Rollback()

	sc := *r.SuspendCommand
	now := sc.IssuedAt.Add(time.Microsecond)
	h := strings.Repeat("e", 64)
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: now, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	result := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: now}, CompletedAt: now}
	race, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var reportErr, completeErr error
	wg.Add(2)
	go func() { defer wg.Done(); _, reportErr = s.RecordCheckpointSuspendFailure(race, cert, report) }()
	go func() { defer wg.Done(); _, _, completeErr = s.CompleteSuspend(race, cert, result) }()
	wg.Wait()
	if race.Err() != nil || completeErr != nil {
		t.Fatalf("report racing completion: report %v, complete %v, ctx %v", reportErr, completeErr, race.Err())
	}
	_, found, e := s.CheckpointSuspendFailureRecord(ctx, r.ID)
	if e != nil || (reportErr == nil) != found || (reportErr != nil && !errors.Is(reportErr, ErrConflict)) {
		t.Fatalf("report %v, recorded %v %v", reportErr, found, e)
	}
}
