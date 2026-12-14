//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexecjob"
)

func TestExecCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	admit := func(store *Store) (ExecRecord, bool, error) {
		return store.AdmitExec(ctx, "operator", execProject, c.MachineID, "exec-confirm", execInput())
	}
	for _, commit := range []bool{false, true, true} {
		record, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		checkRecoveryError(t, "admission", err, record, replay)
		var requests, events int
		err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_execs WHERE machine_id=$1),(SELECT count(*) FROM audit_events WHERE action='exec.start' AND target_id=$1)`, c.MachineID).Scan(&requests, &events)
		if err != nil || events != requests || requests > 1 || (requests == 1) != commit {
			t.Fatal("request and audit persistence", err)
		}
	}
	r, replayed, err := admit(s)
	if err != nil || !replayed || r.Status != "pending" {
		t.Fatal("admission retry", err)
	}
	cmd, err := s.NextExec(ctx, cert)
	if err != nil || cmd == nil || cmd.ExecID != r.ID {
		t.Fatal("delivery", err)
	}
	for _, commit := range []bool{false, true} {
		faulty := unconfirmedRelease(t, ctx, s, commit)
		delivery, err := faulty.NextExec(ctx, cert)
		checkRecoveryError(t, "discovery", err, delivery)
		delivery, err = unconfirmedAfter(t, ctx, s, commit, 1).NextExec(ctx, cert)
		checkRecoveryError(t, "private delivery", err, delivery)
		grant, err := faulty.AuthorizeExec(ctx, cert, r.ID, r.CommandSHA256)
		checkRecoveryError(t, "grant", err, grant)
	}
	if _, err = s.AuthorizeExec(ctx, cert, r.ID, r.CommandSHA256); err != nil {
		t.Fatal(err)
	}
	result := execResult(*cmd)
	var stored string
	for _, commit := range []bool{false, true, true} {
		faulty := unconfirmedRelease(t, ctx, s, commit)
		receipt, err := faulty.CompleteExec(ctx, cert, *cmd, result)
		checkRecoveryError(t, "completion", err, receipt)
		record, err := faulty.GetExec(ctx, "operator", execProject, c.MachineID, r.ID)
		checkRecoveryError(t, "read", err, record)
		var raw string
		err = db.QueryRowContext(ctx, `SELECT COALESCE(completion::text,'') FROM machine_execs WHERE id=$1`, r.ID).Scan(&raw)
		if err != nil || (raw != "") != commit || (stored != "" && raw != stored) {
			t.Fatal("completion persistence", err)
		}
		stored = raw
	}
	receipt, err := s.CompleteExec(ctx, cert, *cmd, result)
	var expected ExecCompletion
	if err != nil || json.Unmarshal([]byte(stored), &expected) != nil || receipt != expected || receipt.ExecID != r.ID {
		t.Fatal("completion retry", err)
	}
	result.Stdout = []byte("changed")
	if _, err = s.CompleteExec(ctx, cert, *cmd, result); !errors.Is(err, ErrConflict) {
		t.Fatal("changed completion", err)
	}
	if next, err := s.NextExec(ctx, cert); err != nil || next != nil {
		t.Fatal("completed request offered again", err)
	}
}

func TestExecJobCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	admit := func(store *Store) (ExecJobRecord, bool, error) {
		return store.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "job-confirm", jobInput())
	}
	for _, commit := range []bool{false, true, true} {
		record, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		checkRecoveryError(t, "job admission", err, record, replay)
		var requests int
		err = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_exec_jobs WHERE machine_id=$1`, c.MachineID).Scan(&requests)
		if err != nil || requests > 1 || (requests == 1) != commit {
			t.Fatal("job persistence", err)
		}
	}
	r, replayed, err := admit(s)
	if err != nil || !replayed || r.State != guestexecjob.StatePending {
		t.Fatal("job retry", err)
	}
	work := nextJob(t, s, cert, r.ID)
	if work == nil || work.Action != guestexecjob.ActionStart {
		t.Fatal("missing job")
	}
	var firstGrant string
	for _, commit := range []bool{false, true, true} {
		faulty := unconfirmedRelease(t, ctx, s, commit)
		jobs, err := faulty.NextExecJobs(ctx, cert)
		checkRecoveryError(t, "job delivery", err, jobs)
		grant, err := faulty.AuthorizeExecJob(ctx, cert, r.ID, r.CommandSHA256, guestexecjob.ActionStart)
		checkRecoveryError(t, "start", err, grant)
		var stamp string
		err = db.QueryRowContext(ctx, `SELECT COALESCE(start_authorized_at::text,'') FROM machine_exec_jobs WHERE id=$1`, r.ID).Scan(&stamp)
		if err != nil || (stamp != "") != commit || (firstGrant != "" && stamp != firstGrant) {
			t.Fatal("grant persistence", err)
		}
		firstGrant = stamp
	}
	if _, err = s.AuthorizeExecJob(ctx, cert, r.ID, r.CommandSHA256, guestexecjob.ActionStart); err != nil {
		t.Fatal(err)
	}
	running := jobObservation(t, work.Command, guestexecjob.StateRunning, "progress")
	stale := running
	stale.ObservedAt = running.ObservedAt.Add(-time.Microsecond)
	final := jobObservation(t, work.Command, guestexecjob.StateCanceled, "finished")
	final.CancelRequested = true
	for _, commit := range []bool{false, true} {
		faulty := unconfirmedRelease(t, ctx, s, commit)
		report, err := faulty.ReportExecJob(ctx, cert, r.ID, r.CommandSHA256, running)
		checkRecoveryError(t, "running", err, report)
		current, err := s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
		if err != nil || (current.State == guestexecjob.StateRunning) != commit {
			t.Fatal("running persistence", err)
		}
	}
	for _, commit := range []bool{false, true, true} {
		faulty := unconfirmedRelease(t, ctx, s, commit)
		report, err := faulty.ReportExecJob(ctx, cert, r.ID, r.CommandSHA256, stale)
		checkRecoveryError(t, "stale observation", err, report)
		canceled, err := faulty.CancelExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
		checkRecoveryError(t, "cancel", err, canceled)
		current, err := s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
		if err != nil || current.CancelRequested != commit || current.Observation == nil || !current.Observation.ObservedAt.Equal(running.ObservedAt) {
			t.Fatal("cancel persistence", err)
		}
	}
	if next := nextJob(t, s, cert, r.ID); next == nil || next.Action != guestexecjob.ActionCancel {
		t.Fatal("cancel not offered")
	}
	for _, commit := range []bool{false, true, true} {
		faulty := unconfirmedRelease(t, ctx, s, commit)
		report, err := faulty.ReportExecJob(ctx, cert, r.ID, r.CommandSHA256, final)
		checkRecoveryError(t, "terminal", err, report)
		record, err := faulty.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
		checkRecoveryError(t, "read", err, record)
		current, err := s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
		if err != nil || (current.State == guestexecjob.StateCanceled) != commit {
			t.Fatal("terminal persistence", err)
		}
	}
	report, err := s.ReportExecJob(ctx, cert, r.ID, r.CommandSHA256, final)
	if err != nil || report.State != guestexecjob.StateCanceled || nextJob(t, s, cert, r.ID) != nil {
		t.Fatal("terminal retry", err)
	}
}
