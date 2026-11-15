//go:build integration

package machines

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestExpiringExecRetainsReplayAndRejectsCollectedIdentity(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	issued := time.Now().Unix()
	key := fmt.Sprintf("exec-v2-%010d-%s", issued, strings.Repeat("a", 64))
	row, replay, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, key, execInput())
	if e != nil || replay {
		t.Fatal(row, e)
	}
	command, e := s.NextExec(ctx, cert)
	if e != nil || command == nil || command.RequestWindowUnix != issued {
		t.Fatal(command, e)
	}
	if _, e = s.CompleteExec(ctx, cert, *command, execResult(*command)); e != nil {
		t.Fatal(e)
	}
	again, replay, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, key, execInput())
	if e != nil || !replay || again.ID != row.ID {
		t.Fatal("replay", again, e)
	}
	changed := execInput()
	changed.Argv = []string{"/bin/false"}
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, key, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed payload", e)
	}
	// Model a durable floor advanced before deletion, followed by clock rollback.
	if _, e = db.ExecContext(ctx, `UPDATE exec_request_watermarks SET reject_through_unix=$2 WHERE project_id=$1`, execProject, issued); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `DELETE FROM machine_execs WHERE id=$1`, row.ID); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, key, execInput()); !errors.Is(e, ErrInvalid) {
		t.Fatal("collected identity resurrected", e)
	}
}
func TestExpiringExecReclaimsCapacityWithoutDeletingLegacyOrUnknown(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	row, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "legacy", execInput())
	if e != nil {
		t.Fatal(e)
	}
	command, e := s.NextExec(ctx, cert)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteExec(ctx, cert, *command, execResult(*command)); e != nil {
		t.Fatal(e)
	}
	// Fill the original1024 bound with terminal expired v2 identities.
	_, e = db.ExecContext(ctx, `INSERT INTO machine_execs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,status,result_sha256,completion,request_window_unix) SELECT lpad(to_hex(g),32,'0'),project_id,machine_id,requester_user_id,'exec-v2-1700000000-'||lpad(to_hex(g),64,'0'),request_sha256,node_id,start_operation_id,assignment_id,command_sha256,statement_timestamp()-interval '1 hour',statement_timestamp()-interval '55 minutes',statement_timestamp()-interval '40 minutes','completed',result_sha256,completion,1700000000 FROM machine_execs CROSS JOIN generate_series(1,1023)g WHERE id=$1`, row.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_execs SET status='unknown' WHERE id=lpad(to_hex(1),32,'0')`); e != nil {
		t.Fatal(e)
	}
	key := fmt.Sprintf("exec-v2-%010d-%s", time.Now().Unix(), strings.Repeat("b", 64))
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, key, execInput()); e != nil {
		t.Fatal("capacity not reclaimed", e)
	}
	var total int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_execs`).Scan(&total); e != nil || total != 3 {
		t.Fatal(total, e)
	}
	if _, e = s.GetExec(ctx, "operator", execProject, c.MachineID, row.ID); e != nil {
		t.Fatal("legacy deleted", e)
	}
}
