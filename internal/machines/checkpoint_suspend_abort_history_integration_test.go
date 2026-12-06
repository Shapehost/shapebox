//go:build integration

package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/transitiontest"
)

// insertSettledSuspendAbort writes, for machine, the checkpoint row a
// completed suspend abort (CKP-105 S4) leaves: state suspend_aborted, the
// failure, probe, running-unpublished observation, abort command and receipt
// exactly as CompleteCheckpointSuspendAbort stores them, and its checkpoint
// reservation released with the abort proof (held=true keeps it unreleased).
// Foreign keys and user triggers are off (replica) because the aborted
// suspend's operations and incarnation are not this fixture's; every CHECK
// still applies, and the row scans (scanCheckpoint validates the command and
// receipt).
func insertSettledSuspendAbort(t *testing.T, db *sql.DB, ctx context.Context, machine string, held bool) string {
	t.Helper()
	var project, node, current string
	if e := db.QueryRowContext(ctx, `SELECT project_id,node_id,current_operation_id FROM machines WHERE id=$1`, machine).Scan(&project, &node, &current); e != nil {
		t.Fatal(e)
	}
	id, suspendOp, abortOp := newTestID(t), newTestID(t), newTestID(t)
	c, _ := transitiontest.Suspend()
	c.CheckpointID = id
	d := transitiontest.Discovery()
	now := time.Now().UTC()
	q := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("5", 32), Suspend: c, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
	src := c.Source
	runtime := checkpoint.RuntimeIdentity{OperationID: src.StartOperationID, CommandSHA256: src.StartCommandSHA256, HostBootID: c.Compatibility.HostBootID, PID: 4242, StartTicks: 99}
	o := hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResidueRunningUnpublished, Runtime: &runtime, VMState: "Running", Residue: []hostruntime.SuspendResidueObject{}, ObservedAt: now}
	command := hostruntime.SuspendAbortCommand{Version: 1, OperationID: abortOp, Observation: o, IssuedAt: now}
	receipt := suspendAbortReceipt(command)
	if !command.Valid() || !receipt.ValidFor(command) {
		t.Fatal("settled abort fixture")
	}
	failure := SuspendFailureReport{Version: 1, CheckpointID: id, OperationID: src.SuspendOperationID, CommandSHA256: c.SHA256(), Cause: hostruntime.FailureCause{Version: 1, Stage: "snapshot_create", Class: "deadline_exceeded"}}
	js := func(v any) string { raw, _ := json.Marshal(v); return string(raw) }
	release := "clock_timestamp()"
	proof := `'{"kind":"checkpoint_suspend_abort"}'`
	if held {
		release, proof = "NULL", "NULL"
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	for _, statement := range []struct {
		q    string
		args []any
	}{
		{`SET LOCAL session_replication_role=replica`, nil},
		{`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command,suspend_failure,suspend_failure_recorded_at,suspend_probe,suspend_observation,suspend_abort_operation_id,suspend_abort_command,suspend_abort_receipt) VALUES($1,$2,$3,$4,'operator',$5,$6,'suspend_aborted',$7,clock_timestamp(),$8,$9,$10,clock_timestamp(),$11,$12,$13,$14,$15)`,
			[]any{id, project, machine, node, current, suspendOp, js(d.Discovery), js(d), js(c), js(failure), js(q), js(o), abortOp, js(command), js(receipt)}},
		{`INSERT INTO machine_checkpoint_reservations(checkpoint_id,node_id,project_id,disk_mib,released_at,release_receipt) VALUES($1,$2,$3,1,` + release + `,` + proof + `)`, []any{id, node, project}},
	} {
		if _, e = tx.ExecContext(ctx, statement.q, statement.args...); e != nil {
			t.Fatal(statement.q, e)
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	return id
}

func newTestID(t *testing.T) string {
	t.Helper()
	v, e := id()
	if e != nil {
		t.Fatal(e)
	}
	return v
}

// rv990 finding 1: a machine whose earlier suspend was aborted (a settled
// suspend_aborted row) and that then went through a transition still
// completes its transition cleanup. Admission skips the aborted row when it
// pins checkpoints, and the delivery's lineage count must skip it too, or
// every cleanup grant refuses while the machine is already desired deleted.
func TestTransitionCleanupBesideSettledSuspendAbort(t *testing.T) {
	transitionOwnershipObservationThenCleanup(t, func(s *Store, db *sql.DB, ctx context.Context, r TransitionOperation) {
		aborted := insertSettledSuspendAbort(t, db, ctx, r.Command.MachineID, false)
		t.Cleanup(func() {
			var state string
			if e := db.QueryRowContext(ctx, `SELECT state FROM machine_checkpoints WHERE id=$1`, aborted).Scan(&state); e == nil && state != "suspend_aborted" {
				t.Error("transition cleanup changed the settled abort", state)
			}
		})
	})
}

// rv990 finding 2: a deleted machine whose only checkpoint history is a
// settled suspend abort registers as a deleted owner and admits its
// deleted-owner collection (the Go read and the replaced 0086 trigger). The
// same abort with its checkpoint reservation still held, or any other
// checkpoint row, is still history (deleted_owner_scope, and the trigger
// refuses the collection row).
func TestRebootDeletedOwnerWithSettledSuspendAbort(t *testing.T) {
	t.Run("settled abort registers and collects", func(t *testing.T) {
		f := newRebootDeletedCP(t, false, nil)
		insertSettledSuspendAbort(t, f.db, f.ctx, f.machine, false)
		id := strings.Repeat("2", 32)
		f.input = f.reg(t, id, f.graph)
		f.register(t, f.input)
		if closure := f.closure(t, id); len(closure.Deleted) != 1 || closure.Deleted[0].MachineID != f.machine {
			t.Fatal("deleted owner with a settled abort not registered as deleted", closure)
		}
		next := f.fresh(t, strings.Repeat("3", 32), f.graph, 10*time.Minute)
		command, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, f.machine, next.Registration.RegistrationID, "collect-deleted", true)
		if e != nil || command.DeletedOwner == nil || *command.DeletedOwner != f.binding() {
			t.Fatal("deleted-owner collection beside a settled abort", e)
		}
	})
	for name, seed := range map[string]func(f *rebootDeletedCP){
		"abort hold not released": func(f *rebootDeletedCP) { insertSettledSuspendAbort(t, f.db, f.ctx, f.machine, true) },
		"other checkpoint beside": func(f *rebootDeletedCP) {
			insertSettledSuspendAbort(t, f.db, f.ctx, f.machine, false)
			f.tamper(t, `INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at) VALUES(repeat('e',32),'`+execProject+`','`+f.machine+`','node-a','admin','`+f.head.OperationID+`',repeat('e',32),'retired','{}',clock_timestamp())`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRebootDeletedCP(t, false, nil)
			seed(f)
			e := f.s.RegisterRebootRoot(f.ctx, "admin", f.reg(t, strings.Repeat("4", 32), f.graph))
			if !errors.Is(e, ErrConflict) || deletedRefusalReason(e) != RebootRefusalDeletedOwnerScope {
				t.Fatal("checkpoint history registered as a deleted owner", e)
			}
			// The trigger refuses the collection row on its own.
			_, e = f.db.ExecContext(f.ctx, `INSERT INTO machine_reboot_collections(operation_id,deletion_operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,command_sha256,command) VALUES(repeat('c',32),$1,repeat('f',32),'node-a',$2,$3,'admin','k',repeat('f',64),'{}')`, f.deletion.OperationID, f.machine, execProject)
			if e == nil || !strings.Contains(e.Error(), "without checkpoint history") {
				t.Fatal("trigger admitted a collection beside checkpoint history", e)
			}
		})
	}
}
