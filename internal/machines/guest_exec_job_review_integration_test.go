//go:build integration

package machines

import (
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexecjob"
)

// The per-project row cap bounds rows still holding private data. Rows past
// their private retention window keep only metadata (and their request key
// for exact replays); they must never exhaust job admission permanently.
func TestExecJobProjectCapCountsOnlyRetainedRows(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	seed, _, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "cap-seed", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CancelExecJob(ctx, "operator", execProject, c.MachineID, seed.ID); e != nil {
		t.Fatal(e)
	}
	// A full project's worth of finished history, all past retention.
	if _, e = db.ExecContext(ctx, `INSERT INTO machine_exec_jobs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,max_runtime_ms,issued_at,expires_at,private_until,state,cancel_requested_at,finished_at)
SELECT md5('cap-'||g),project_id,machine_id,requester_user_id,'cap-history-'||g,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,max_runtime_ms,issued_at-interval '10 hours',expires_at-interval '10 hours',private_until-interval '10 hours','canceled',cancel_requested_at-interval '10 hours',finished_at-interval '10 hours' FROM machine_exec_jobs, generate_series(1,$2) g WHERE id=$1`, seed.ID, guestexecjob.MaxRetainedPerProject); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "cap-after-history", jobInput()); e != nil {
		t.Fatal("expired job history exhausted project admission", e)
	}
	// The same rows inside their retention window still enforce the cap.
	if _, e = db.ExecContext(ctx, `UPDATE machine_exec_jobs SET issued_at=issued_at+interval '10 hours',expires_at=expires_at+interval '10 hours',private_until=private_until+interval '10 hours',cancel_requested_at=cancel_requested_at+interval '10 hours',finished_at=finished_at+interval '10 hours' WHERE request_key LIKE 'cap-history-%'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "cap-over", jobInput()); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("retained rows over the cap admitted", e)
	}
	// An exact retry of an old request key still replays its job.
	if r, replay, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "cap-seed", jobInput()); e != nil || !replay || r.ID != seed.ID {
		t.Fatal("old request key did not replay", r, replay, e)
	}
}

// A node turns a 403 on a start authorization into rejected/unauthorized
// without calling the helper. Once an earlier start grant exists, that start
// may already run in the guest (its reply lost), so the refusal must not make
// the job final; the job is observed after its start command expires.
func TestExecJobLateUnauthorizedRefusalKeepsGrantedJobActive(t *testing.T) {
	s, _, ctx, cert, c, _ := execStoreFixture(t)
	r, _, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "late-403", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	work := nextJob(t, s, cert, r.ID)
	if work == nil || work.Action != guestexecjob.ActionStart {
		t.Fatal("start not offered", work)
	}
	refusal, e := guestexecjob.Refusal(work.Command, guestexecjob.StateRejected, guestexecjob.ErrorUnauthorized, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeExecJob(ctx, cert, r.ID, r.CommandSHA256, guestexecjob.ActionStart); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ReportExecJob(ctx, cert, r.ID, r.CommandSHA256, refusal); !errors.Is(e, ErrConflict) {
		t.Fatal("unauthorized refusal finalized a job with a start grant", e)
	}
	got, e := s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || got.State != guestexecjob.StatePending {
		t.Fatal(got, e)
	}
	// Without any earlier grant the same refusal is final: nothing ran.
	fresh, _, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "early-403", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	freshWork := nextJob(t, s, cert, fresh.ID)
	early, _ := guestexecjob.Refusal(freshWork.Command, guestexecjob.StateRejected, guestexecjob.ErrorUnauthorized, time.Now())
	if res, e := s.ReportExecJob(ctx, cert, fresh.ID, fresh.CommandSHA256, early); e != nil || res.State != guestexecjob.StateRejected {
		t.Fatal(res, e)
	}
}

// Purging a job whose incarnation is gone records the outcome that was shown
// for it while it was active (lost/machine_stopped), not a different one.
func TestExecJobPurgeKeepsDerivedOutcome(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	r, _, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "purge-gone", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	work := nextJob(t, s, cert, r.ID)
	if _, e = s.AuthorizeExecJob(ctx, cert, r.ID, r.CommandSHA256, guestexecjob.ActionStart); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ReportExecJob(ctx, cert, r.ID, r.CommandSHA256, jobObservation(t, work.Command, guestexecjob.StateRunning, "x")); e != nil {
		t.Fatal(e)
	}
	// The runtime failed without a stop admission (for example a host crash).
	if _, e = db.ExecContext(ctx, `UPDATE machines SET observed_state='recovery_required',observed_revision=observed_revision+1,observed_at=clock_timestamp() WHERE id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_exec_jobs SET issued_at=issued_at-interval '10 hours',expires_at=expires_at-interval '10 hours',private_until=private_until-interval '10 hours',observed_at=observed_at-interval '10 hours' WHERE id=$1`, r.ID); e != nil {
		t.Fatal(e)
	}
	before, e := s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || before.State != guestexecjob.StateLost || before.ErrorCode != guestexecjob.ErrorMachineStopped {
		t.Fatal(before, e)
	}
	if n, e := s.PurgeExecJobPrivate(ctx, 16); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	after, e := s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || after.State != before.State || after.ErrorCode != before.ErrorCode || after.FinishedAt == nil {
		t.Fatal("purge changed the job's outcome", before.State, before.ErrorCode, after, e)
	}
}

// A reboot-fenced machine's jobs are frozen like the rest of its history:
// every write is refused, and the private purge skips them without failing
// the batch for other machines.
func TestExecJobRebootFenceFreezesRowsAndPurgeSkipsThem(t *testing.T) {
	s, db, ctx, cert, c, template := execStoreFixture(t)
	fencedJob, _, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "fenced-job", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	other := execStoreMachine(t, s, ctx, cert, template, "fence-other")
	otherJob, _, e := s.AdmitExecJob(ctx, "operator", execProject, other.MachineID, "unfenced-job", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_exec_jobs SET issued_at=issued_at-interval '10 hours',expires_at=expires_at-interval '10 hours',private_until=private_until-interval '10 hours' WHERE id IN ($1,$2)`, fencedJob.ID, otherJob.ID); e != nil {
		t.Fatal(e)
	}
	release := fencePublicationSource(t, db, ctx, c.NodeID, execProject, c.MachineID)
	if _, e = db.ExecContext(ctx, `UPDATE machine_exec_jobs SET cancel_requested_at=clock_timestamp() WHERE id=$1`, fencedJob.ID); e == nil {
		t.Fatal("fenced job row written")
	}
	if _, e = s.CancelExecJob(ctx, "operator", execProject, c.MachineID, fencedJob.ID); e == nil {
		t.Fatal("fenced job canceled")
	}
	if n, e := s.PurgeExecJobPrivate(ctx, 16); e != nil || n != 1 {
		t.Fatal("purge with a fenced row", n, e)
	}
	var command []byte
	if e = db.QueryRowContext(ctx, `SELECT command_private FROM machine_exec_jobs WHERE id=$1`, fencedJob.ID).Scan(&command); e != nil || command == nil {
		t.Fatal("fenced job changed", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT command_private FROM machine_exec_jobs WHERE id=$1`, otherJob.ID).Scan(&command); e != nil || command != nil {
		t.Fatal("unfenced job not purged", e)
	}
	release()
}
