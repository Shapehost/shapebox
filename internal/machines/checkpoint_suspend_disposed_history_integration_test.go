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

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/transitiontest"
)

// insertSettledSuspendDisposal writes, for machine, the checkpoint row a
// completed R4 residue disposal (CKP-105 S5b) leaves once the machine's
// delete completed: state suspend_disposed, the failure, probe and
// owner-lost observation, and its checkpoint reservation released with the
// delete's disposal proof (held=true keeps it unreleased). Foreign keys and
// user triggers are off (replica) because the disposed suspend's operations
// are not this fixture's; every CHECK still applies.
func insertSettledSuspendDisposal(t *testing.T, db *sql.DB, ctx context.Context, machine string, held bool) string {
	t.Helper()
	var project, node, current string
	if e := db.QueryRowContext(ctx, `SELECT project_id,node_id,current_operation_id FROM machines WHERE id=$1`, machine).Scan(&project, &node, &current); e != nil {
		t.Fatal(e)
	}
	id, suspendOp := newTestID(t), newTestID(t)
	c, _ := transitiontest.Suspend()
	c.CheckpointID = id
	d := transitiontest.Discovery()
	now := time.Now().UTC()
	q := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("6", 32), Suspend: c, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
	o := hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResidueOwnerLost, Residue: []hostruntime.SuspendResidueObject{}, ObservedAt: now}
	failure := SuspendFailureReport{Version: 1, CheckpointID: id, OperationID: c.Source.SuspendOperationID, CommandSHA256: c.SHA256(), Cause: hostruntime.FailureCause{Version: 1, Stage: "snapshot_create", Class: "deadline_exceeded"}}
	js := func(v any) string { raw, _ := json.Marshal(v); return string(raw) }
	release, proof := "clock_timestamp()", `'{"kind":"checkpoint_suspend_residue_disposal"}'`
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
		{`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command,suspend_failure,suspend_failure_recorded_at,suspend_probe,suspend_observation) VALUES($1,$2,$3,$4,'operator',$5,$6,'suspend_disposed',$7,clock_timestamp(),$8,$9,$10,clock_timestamp(),$11,$12)`,
			[]any{id, project, machine, node, current, suspendOp, js(d.Discovery), js(d), js(c), js(failure), js(q), js(o)}},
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

// CKP-118 (found by the #990 re-review): a deleted machine whose only
// checkpoint history is a disposed R4 suspend (suspend_disposed, its hold
// released by the delete) registers as a deleted owner and admits its
// deleted-owner collection, like a settled suspend abort: the Go read, the
// graph manifest binding and the replaced 0086 trigger agree. The same
// disposal with its checkpoint reservation still held, or any other
// checkpoint row beside it, is still history (deleted_owner_scope, and the
// trigger refuses the collection row).
func TestRebootDeletedOwnerWithDisposedSuspend(t *testing.T) {
	t.Run("disposed suspend registers and collects", func(t *testing.T) {
		f := newRebootDeletedCP(t, false, nil)
		insertSettledSuspendDisposal(t, f.db, f.ctx, f.machine, false)
		id := strings.Repeat("2", 32)
		f.input = f.reg(t, id, f.graph)
		f.register(t, f.input)
		if closure := f.closure(t, id); len(closure.Deleted) != 1 || closure.Deleted[0].MachineID != f.machine {
			t.Fatal("deleted owner with a disposed suspend not registered as deleted", closure)
		}
		next := f.fresh(t, strings.Repeat("3", 32), f.graph, 10*time.Minute)
		command, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, f.machine, next.Registration.RegistrationID, "collect-deleted", true)
		if e != nil || command.DeletedOwner == nil || *command.DeletedOwner != f.binding() {
			t.Fatal("deleted-owner collection beside a disposed suspend", e)
		}
	})
	t.Run("disposed suspend beside a settled abort", func(t *testing.T) {
		f := newRebootDeletedCP(t, false, nil)
		insertSettledSuspendAbort(t, f.db, f.ctx, f.machine, false)
		insertSettledSuspendDisposal(t, f.db, f.ctx, f.machine, false)
		f.register(t, f.reg(t, strings.Repeat("2", 32), f.graph))
	})
	for name, seed := range map[string]func(f *rebootDeletedCP){
		"disposal hold not released": func(f *rebootDeletedCP) { insertSettledSuspendDisposal(t, f.db, f.ctx, f.machine, true) },
		"other checkpoint beside": func(f *rebootDeletedCP) {
			insertSettledSuspendDisposal(t, f.db, f.ctx, f.machine, false)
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
