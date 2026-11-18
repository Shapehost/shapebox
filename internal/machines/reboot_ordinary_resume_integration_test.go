//go:build integration

package machines

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestRebootAdmissionRefusesOrdinaryRecoveringMachine pins the control-plane
// side of the ordinary-resume inventory group. A root may now be registered
// with an owner holding completed ordinary terminal recovery and failed-copy
// disposal history, but that machine is never reboot-retired (and so never
// collected): admission leaves its checkpoint resume_recovering, which both
// busy sets refuse even after every ordinary result is durable, and the
// refusal changes nothing. Peer independence is pinned per clause by
// TestRebootAdmissionBusySetClauses.
func TestRebootAdmissionRefusesOrdinaryRecoveringMachine(t *testing.T) {
	// A real suspended checkpoint of the selected machine is in the graph; its
	// resume attempt launched and went through ordinary terminal recovery and
	// failed-copy disposal, both with durable results.
	f := newRebootCollectionCP(t, true, false)
	db, ctx, machine := f.db, f.ctx, f.start.MachineID
	op := func(c, action string) string {
		return fmt.Sprintf(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES(repeat('%s',32),'%s','%s','ordinary-%s',decode(repeat('a',64),'hex'),'{}','succeeded')`, c, execProject, action, c)
	}
	execAll(t, db, ctx,
		op("8", "checkpoint.ordinary_recovery"),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_resume_recoveries(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,command) VALUES(repeat('8',32),'%s','%s','admin',repeat('a',64),'{}')`, f.copyOp, f.cpID),
		`UPDATE checkpoint_ordinary_resume_recoveries SET result='{}' WHERE operation_id=repeat('8',32)`,
		op("a", "checkpoint.ordinary_disposal"),
		fmt.Sprintf(`INSERT INTO checkpoint_ordinary_resume_disposals(operation_id,recovery_operation_id,resume_operation_id,checkpoint_id,issuer_id,copy_disk_mib,command) VALUES(repeat('a',32),repeat('8',32),'%s','%s','admin',1,'{}')`, f.copyOp, f.cpID),
		`UPDATE checkpoint_ordinary_resume_disposals SET result='{}',completed_at=clock_timestamp() WHERE operation_id=repeat('a',32)`,
		fmt.Sprintf(`UPDATE machine_checkpoints SET state='resume_recovering' WHERE id='%s'`, f.cpID),
	)
	if !rebootBusy(t, db, ctx, execProject, machine) || !rebootCollectionBusyFor(t, db, ctx, execProject, machine) {
		t.Fatal("resume_recovering machine not busy for retirement and collection")
	}
	state := func() string {
		t.Helper()
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT jsonb_build_object('machine',(SELECT to_jsonb(m) FROM machines m WHERE id=$1),'checkpoints',(SELECT jsonb_agg(to_jsonb(c) ORDER BY id) FROM machine_checkpoints c WHERE machine_id=$1),'fences',(SELECT count(*) FROM machine_reboot_retirements WHERE machine_id=$1),'reservations',(SELECT jsonb_agg(to_jsonb(x) ORDER BY machine_id) FROM machine_reservations x),'epochs',(SELECT count(*) FROM node_recovery_epochs))::text`, machine).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	r := f.input.Registration
	before := state()
	if _, e := f.s.AdmitRebootRetirement(ctx, "operator", execProject, machine, r.RegistrationID, "retire-ordinary", true); !errors.Is(e, ErrConflict) {
		t.Fatal("ordinary recovering machine fenced", e)
	}
	if state() != before {
		t.Fatal("refused admission changed state")
	}
	// Only cleanup completion (checkpoint retired, machine deleted) ends this
	// state; the owner is then registrable only as a cleaned owner.
}

// TestRebootRegistrationRefusesReleasedOwnerWithoutCleanup pins the boundary
// of the cleaned-owner rule: an owner whose reservation is released without an
// accepted ordinary source cleanup (here: none at all, and the machine is not
// even deleted) is not a cleaned owner, so a root still holding its directory
// is refused. TestRebootRegistrationAcceptsCleanedOrdinaryOwner covers the
// accepted case through the real cleanup path.
func TestRebootRegistrationRefusesReleasedOwnerWithoutCleanup(t *testing.T) {
	s, db, ctx, _, start, input := rebootCPFixture(t, true)
	peer := input.Graph.Owners[0].MachineID
	if peer == start.MachineID {
		peer = input.Graph.Owners[1].MachineID
	}
	execAll(t, db, ctx, `UPDATE machine_reservations SET released_at=clock_timestamp(),disk_released_at=clock_timestamp(),compute_released_at=clock_timestamp() WHERE machine_id='`+strings.ReplaceAll(peer, "'", "")+`'`)
	if e := s.RegisterRebootRoot(ctx, "admin", input); !errors.Is(e, ErrConflict) {
		t.Fatal("root with a released owner registered", e)
	}
}
