//go:build integration

package machines

import (
	"errors"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"strings"
	"testing"
	"time"
)

func TestExecRetirementBatchesReceiptAndAck(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	row, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, "legacy-retained", execInput())
	if e != nil {
		t.Fatal(e)
	}
	source, e := s.NextExec(ctx, cert)
	if e != nil || source == nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteExec(ctx, cert, *source, execResult(*source)); e != nil {
		t.Fatal(e)
	}
	window := time.Now().Add(-time.Hour).Unix()
	_, e = db.ExecContext(ctx, `INSERT INTO machine_execs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,status,result_sha256,completion,request_window_unix,helper_retirement_eligible) SELECT lpad(to_hex(g),32,'0'),project_id,machine_id,requester_user_id,'exec-v2-'||($2::bigint)::text||'-'||lpad(to_hex(g),64,'0'),request_sha256,node_id,start_operation_id,assignment_id,command_sha256,to_timestamp($2::double precision),to_timestamp($2::double precision)+interval '5 minutes',to_timestamp($2::double precision)+interval '20 minutes','completed',result_sha256,jsonb_set(completion,'{exec_id}',to_jsonb(lpad(to_hex(g),32,'0'))),$2::bigint,true FROM machine_execs CROSS JOIN generate_series(1,67)g WHERE id=$1`, row.ID, window)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_execs SET helper_retirement_eligible=false WHERE id=lpad(to_hex(67),32,'0')`); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_execs SET status='unknown' WHERE id=lpad(to_hex(66),32,'0')`); e != nil {
		t.Fatal(e)
	}
	pending, _, e := s.AdmitExec(ctx, "operator", execProject, c.MachineID, fmt.Sprintf("exec-v2-%d-%s", time.Now().Unix(), strings.Repeat("e", 64)), execInput())
	if e != nil {
		t.Fatal(e)
	}
	count := func(want int) {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_execs`).Scan(&n); e != nil || n != want {
			t.Fatal("row count", n, want, e)
		}
	}
	count(69)
	batch, e := s.NextExecRetirement(ctx, cert)
	if e != nil || batch == nil {
		t.Fatal(batch, e)
	}
	if len(batch.Command.Entries) != 64 || batch.Command.Sequence != 1 || batch.Command.OwnerOperationID != c.OperationID {
		t.Fatal(batch)
	}
	if _, _, e = s.Stop(ctx, "operator", execProject, c.MachineID, "stop-during-retirement"); !errors.Is(e, ErrExecRetirementPending) {
		t.Fatal("lifecycle did not return exact rollback proof", e)
	}
	again, e := s.NextExecRetirement(ctx, cert)
	if e != nil || again.Command.RetirementID != batch.Command.RetirementID {
		t.Fatal("pending replay", e)
	}
	grant, e := s.AuthorizeExecRetirement(ctx, cert, batch.Command)
	if e != nil || grant.Payload.Scope != executiongrant.ExecRetirementScope {
		t.Fatal(grant, e)
	}
	if _, e = s.AckExecRetirement(ctx, cert, batch.Command); e == nil {
		t.Fatal("ACK before helper receipt")
	}
	count(69)
	hash, _ := batch.Command.SHA256()
	receipt := guestexec.RetirementReceipt{RetiredCount: uint64(len(batch.Command.Entries)), Version: 1, RetirementID: batch.Command.RetirementID, CommandSHA256: hash, OwnerOperationID: c.OperationID, Sequence: 1, RejectThroughUnix: batch.Command.RejectThroughUnix, CompletedAt: time.Now().UTC()}
	bad := receipt
	bad.CommandSHA256 = strings.Repeat("f", 64)
	if _, e = s.CompleteExecRetirement(ctx, cert, batch.Command, bad); e == nil {
		t.Fatal("foreign receipt")
	}
	count(69)
	if _, e = s.CompleteExecRetirement(ctx, cert, batch.Command, receipt); e != nil {
		t.Fatal(e)
	}
	count(5)
	if _, e = s.CompleteExecRetirement(ctx, cert, batch.Command, receipt); e != nil {
		t.Fatal("lost reply replay", e)
	}
	again, e = s.NextExecRetirement(ctx, cert)
	if e != nil || again.Command.RetirementID != batch.Command.RetirementID || again.Receipt == nil {
		t.Fatal("next bypassed ACK", e)
	}
	if _, e = s.AckExecRetirement(ctx, cert, batch.Command); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AckExecRetirement(ctx, cert, batch.Command); e != nil {
		t.Fatal("ACK replay", e)
	}
	second, e := s.NextExecRetirement(ctx, cert)
	if e != nil || second == nil || len(second.Command.Entries) != 1 || second.Command.Sequence != 2 || second.Command.RetiredBefore != 64 {
		t.Fatal(second, e)
	}
	if _, e = s.GetExec(ctx, "operator", execProject, c.MachineID, row.ID); e != nil {
		t.Fatal("legacy lost", e)
	}
	if _, e = s.AuthorizeExec(ctx, cert, pending.ID, pending.CommandSHA256); e != nil {
		t.Fatal("current pending rejected by floor", e)
	}
	current, e := s.NextExec(ctx, cert)
	if e != nil || current == nil {
		t.Fatal(e)
	}
	marked := execResult(*current)
	marked.RetirementVersion = 1
	if _, e = s.CompleteExec(ctx, cert, *current, marked); e != nil {
		t.Fatal("eligible original completion", e)
	}
	var eligible bool
	if e = db.QueryRowContext(ctx, `SELECT helper_retirement_eligible FROM machine_execs WHERE id=$1`, pending.ID).Scan(&eligible); e != nil || !eligible {
		t.Fatal("helper marker not retained", e)
	}
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, fmt.Sprintf("exec-v2-%d-%s", window, strings.Repeat("0", 63)+"1"), execInput()); e == nil {
		t.Fatal("retired identity resurrected")
	}
}
