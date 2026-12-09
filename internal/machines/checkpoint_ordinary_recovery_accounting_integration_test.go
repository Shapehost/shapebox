//go:build integration

package machines

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestOrdinaryRecoveryAccountingRequiresIndependentSourceChain(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	prior := warmCleanupCycle(t, s, ctx, cert, start, "predecessor")
	var raw []byte
	if err := db.QueryRowContext(ctx, `SELECT resume_receipt FROM machine_checkpoints WHERE resume_operation_id=$1`, prior.OperationID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var priorResult hostruntime.ResumeResult
	if err := json.Unmarshal(raw, &priorResult); err != nil {
		t.Fatal(err)
	}
	current, _ := collectionResumeAttempt(t, s, ctx, cert, prior, "failed-current", &priorResult)
	in := ordinaryRecoveryAdmissionFor(t, db, ctx, current)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	o, _, err := s.RequestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", in)
	if err != nil {
		t.Fatal(err)
	}
	wantOperatorAdmissions(t, ctx, db, "machine.checkpoint.ordinary-resume-recovery", "admin", true)
	cp, err := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, o.CheckpointID))
	if err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		budget, e := ordinaryRecoveryCopyAllocation(ctx, tx, cp, o)
		if !want {
			if e == nil {
				t.Fatal("unproven allocation accepted")
			}
			return
		}
		if e != nil || budget != o.Command.Resume.Manifest.Resources.MemoryMiB+o.Command.Resume.Manifest.Resources.DiskMiB+64 {
			t.Fatal("copy allocation", budget, e)
		}
		chain, e := ordinaryRecoveryChain(ctx, tx, cp, o)
		if e != nil || len(chain.Checkpoints) != 2 || chain.Source.OperationID != start.OperationID {
			t.Fatal("source chain", len(chain.Checkpoints), e)
		}
	}
	check(false)
	// Seed the accepted-result boundary for these read-only graph tests. Actual
	// signed authorization, completion timing and revocation are independently
	// exercised by TestOrdinaryResumeRecoveryDeliveryRetainsHistoryAndRequiresIssuedGrant.
	at := o.Command.NotBefore.Add(time.Millisecond)
	q := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: o.Command, IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
	p := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: o.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: o.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: o.Command.RecoveryHelperSHA256, ObservedAt: at}, PreparedAt: at, ExpiresAt: q.ExpiresAt}
	e := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: p}
	result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: p, ExecutionSHA256: e.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: at.Add(time.Millisecond)}
	if !result.ValidFor(o.Command) {
		t.Fatal("invalid result fixture")
	}
	o.Result = &result
	check(false) // A caller-provided result is not an accepted CP receipt.
	encoded, _ := json.Marshal(result)
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_recoveries SET result=$2 WHERE operation_id=$1`, o.Command.OperationID, string(encoded)); err != nil {
		t.Fatal(err)
	}
	before := ordinaryRecoverySnapshot(t, db, ctx, current.OperationID)
	check(true)
	if before != ordinaryRecoverySnapshot(t, db, ctx, current.OperationID) {
		t.Fatal("graph inspection changed reservations or original history")
	}
	// Equal operation/hash without the exact prior physical runtime is not enough.
	changed := cp
	changed.SuspendReceipt = new(hostruntime.SuspendResult)
	*changed.SuspendReceipt = *cp.SuspendReceipt
	changed.SuspendReceipt.SourceExit.Runtime.StartTicks++
	changedRaw, _ := json.Marshal(changed.SuspendReceipt)
	if _, err = db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_receipt=$2 WHERE id=$1`, cp.ID, string(changedRaw)); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ordinaryRecoveryChain(ctx, tx, cp, o); err == nil {
		t.Fatal("substituted predecessor physical identity accepted")
	}
	tx.Rollback()
	originalRaw, _ := json.Marshal(cp.SuspendReceipt)
	if _, err = db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_receipt=$2 WHERE id=$1`, cp.ID, string(originalRaw)); err != nil {
		t.Fatal(err)
	}
	check(true)
	if _, err = db.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=disk_mib-1 WHERE checkpoint_id=$1`, cp.ID); err != nil {
		t.Fatal(err)
	}
	check(false)
}
