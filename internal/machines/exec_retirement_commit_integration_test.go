//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexec"
)

func TestExecRetirementCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	seedExecRetirement(t, s, db, ctx, cert, start)
	var saved string
	for _, commit := range []bool{false, true, true} {
		batch, err := unconfirmedRelease(t, ctx, s, commit).NextExecRetirement(ctx, cert)
		checkRecoveryError(t, "batch", err, batch)
		var command string
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT command::text FROM exec_helper_retirements WHERE owner_operation_id=$1),'')`, start.OperationID).Scan(&command)
		if err != nil || (command != "") != commit || (saved != "" && command != saved) {
			t.Fatal("batch persistence", err)
		}
		saved = command
	}
	batch, err := s.NextExecRetirement(ctx, cert)
	if err != nil || batch == nil || batch.Validate() != nil || len(batch.Command.Entries) != 2 {
		t.Fatal("batch retry", err)
	}
	c := batch.Command
	for _, commit := range []bool{false, true} {
		grant, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeExecRetirement(ctx, cert, c)
		checkRecoveryError(t, "grant", err, grant)
	}
	if _, err := s.AuthorizeExecRetirement(ctx, cert, c); err != nil {
		t.Fatal(err)
	}
	ack, err := s.AckExecRetirement(ctx, cert, c)
	if !errors.Is(err, ErrConflict) || !reflect.ValueOf(ack).IsZero() {
		t.Error("early acknowledgement exposed batch", err)
	}
	hash, _ := c.SHA256()
	receipt := guestexec.RetirementReceipt{RetiredCount: 2, Version: 1, RetirementID: c.RetirementID, CommandSHA256: hash, OwnerOperationID: c.OwnerOperationID, Sequence: c.Sequence, RejectThroughUnix: c.RejectThroughUnix, CompletedAt: time.Now().UTC()}
	check := func(completed, acknowledged bool) {
		t.Helper()
		var expired, legacy, events int
		var floor int64
		var recorded, acked bool
		err := db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM machine_execs WHERE machine_id=$1 AND request_window_unix>0),
 (SELECT count(*) FROM machine_execs WHERE machine_id=$1 AND request_key='legacy-retained'),
 (SELECT count(*) FROM audit_events WHERE action='exec.start' AND target_id=$1),
 COALESCE((SELECT reject_through_unix FROM exec_request_watermarks WHERE project_id=$2),0),
 receipt IS NOT NULL,acknowledged FROM exec_helper_retirements WHERE owner_operation_id=$3`, start.MachineID, execProject, c.OwnerOperationID).Scan(&expired, &legacy, &events, &floor, &recorded, &acked)
		wantExpired, wantFloor := 2, int64(0)
		if completed {
			wantExpired, wantFloor = 0, c.RejectThroughUnix
		}
		if err != nil || expired != wantExpired || legacy != 1 || events != 1 || floor != wantFloor || recorded != completed || acked != acknowledged {
			t.Fatal("retirement accounting", expired, legacy, events, floor, recorded, acked, err)
		}
	}
	// Losing eligibility on the second entry must undo the first delete and watermark.
	eligibility := func(value bool) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `UPDATE machine_execs SET helper_retirement_eligible=$1 WHERE id=$2`, value, c.Entries[1].ExecID); err != nil {
			t.Fatal(err)
		}
	}
	eligibility(false)
	if _, err = s.CompleteExecRetirement(ctx, cert, c, receipt); !errors.Is(err, ErrConflict) {
		t.Fatal("partial batch accepted", err)
	}
	check(false, false)
	eligibility(true)
	for _, commit := range []bool{false, true, true} {
		result, err := unconfirmedRelease(t, ctx, s, commit).CompleteExecRetirement(ctx, cert, c, receipt)
		checkRecoveryError(t, "completion", err, result)
		check(commit, false)
	}
	confirmed, err := s.CompleteExecRetirement(ctx, cert, c, receipt)
	if err != nil || confirmed.Receipt == nil || *confirmed.Receipt != receipt || confirmed.Acknowledged {
		t.Fatal("receipt retry", err)
	}
	wrong := c
	wrong.RejectThroughUnix++
	if got, err := s.AckExecRetirement(ctx, cert, wrong); !errors.Is(err, ErrConflict) || !reflect.ValueOf(got).IsZero() {
		t.Fatal("mismatched acknowledgement", err)
	}
	check(true, false)
	changed := receipt
	changed.CompletedAt = changed.CompletedAt.Add(time.Second)
	if _, err = s.CompleteExecRetirement(ctx, cert, c, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed receipt", err)
	}
	for _, commit := range []bool{false, true, true} {
		result, err := unconfirmedRelease(t, ctx, s, commit).AckExecRetirement(ctx, cert, c)
		checkRecoveryError(t, "acknowledgement", err, result)
		check(true, commit)
	}
	ack, err = s.AckExecRetirement(ctx, cert, c)
	if err != nil || !ack.Acknowledged || ack.Receipt == nil || *ack.Receipt != receipt {
		t.Fatal("acknowledgement retry", err)
	}
	if next, err := s.NextExecRetirement(ctx, cert); err != nil || next != nil {
		t.Fatal("retired entries offered again", err)
	}
	check(true, true)
}
