//go:build integration

package machines

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestRebootRegistrationAcceptsAbortedCheckpointButNeverRetires pins the
// control-plane side of the CKP-102 abort-closure inventory adapter. The
// inventory now accepts an owner whose warm resume was refused before its
// claim and fenced by a completed abort. Registration binds machine
// checkpoints only by their suspend receipt and the graph manifest, so it
// accepts the aborted checkpoint unchanged: no registration rule changes.
// The machine is still never reboot-retired: admission leaves its checkpoint
// aborted, which both busy sets refuse, and the refusal changes nothing. The
// abort stays a closed, non-resumable record; only cold recovery (CKP-10 Q6)
// or a checkpoint delete continues from it.
func TestRebootRegistrationAcceptsAbortedCheckpointButNeverRetires(t *testing.T) {
	f := newRebootCollectionCP(t, true, false)
	db, ctx, machine := f.db, f.ctx, f.start.MachineID
	abort := strings.Repeat("9", 32)
	execAll(t, db, ctx,
		fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES('%s','%s','machine.checkpoint.abort','abort-ckp-102',decode(repeat('a',64),'hex'),'{}','succeeded')`, abort, execProject),
		fmt.Sprintf(`UPDATE machine_checkpoints SET state='aborted',abort_operation_id='%s',abort_command='{}',abort_receipt='{}' WHERE id='%s'`, abort, f.cpID),
	)
	// A registration of the same retained graph after the abort completed
	// is accepted and confirmed (register fails the test otherwise).
	f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
	if !rebootBusy(t, db, ctx, execProject, machine) || !rebootCollectionBusyFor(t, db, ctx, execProject, machine) {
		t.Fatal("aborted checkpoint machine not busy for retirement and collection")
	}
	state := func() string {
		t.Helper()
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT jsonb_build_object('machine',(SELECT to_jsonb(m) FROM machines m WHERE id=$1),'checkpoints',(SELECT jsonb_agg(to_jsonb(c) ORDER BY id) FROM machine_checkpoints c WHERE machine_id=$1),'fences',(SELECT count(*) FROM machine_reboot_retirements WHERE machine_id=$1),'reservations',(SELECT jsonb_agg(to_jsonb(x) ORDER BY machine_id) FROM machine_reservations x),'epochs',(SELECT count(*) FROM node_recovery_epochs))::text`, machine).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	before := state()
	if _, e := f.s.AdmitRebootRetirement(ctx, "operator", execProject, machine, strings.Repeat("c", 32), "retire-aborted", true); !errors.Is(e, ErrConflict) {
		t.Fatal("aborted checkpoint machine fenced", e)
	}
	if state() != before {
		t.Fatal("refused admission changed state")
	}
}
