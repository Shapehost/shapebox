//go:build integration

package machines

import (
	"crypto/x509"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexecjob"
)

func jobInput() ExecJobInput {
	return ExecJobInput{Argv: []string{"/usr/bin/apt-get", "install", "-y", "private-package"}, Env: []string{"Z=last", "A=first"}, Cwd: "/", MaxRuntimeMS: 120000, TailBytes: 64}
}

func jobObservation(t *testing.T, c guestexecjob.Command, state string, stdout string) guestexecjob.Observation {
	t.Helper()
	hash, _ := c.SHA256()
	o := guestexecjob.Observation{Version: 1, JobID: c.JobID, CommandSHA256: hash, State: state, AgentEpoch: strings.Repeat("e", 32), ElapsedMS: 31000, ObservedAt: time.Now().UTC(), Stdout: []byte(stdout), StdoutBytes: int64(len(stdout))}
	if state == guestexecjob.StateExited {
		code := 0
		o.ExitCode = &code
	}
	if e := o.ValidateFor(c); e != nil {
		t.Fatal(e)
	}
	return o
}

func nextJob(t *testing.T, s *Store, cert *x509.Certificate, id string) *ExecJobWork {
	t.Helper()
	work, e := s.NextExecJobs(t.Context(), cert)
	if e != nil {
		t.Fatal(e)
	}
	for i := range work {
		if work[i].Command.JobID == id {
			return &work[i]
		}
	}
	return nil
}

func TestExecJobAdmissionAuthorityReplayAndLimits(t *testing.T) {
	s, db, ctx, cert, c, template := execStoreFixture(t)
	r, replay, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "job-key", jobInput())
	if e != nil || replay || r.State != guestexecjob.StatePending || r.MaxRuntimeMS != 120000 || r.CancelRequested {
		t.Fatal(r, replay, e)
	}
	reordered := jobInput()
	reordered.Env = []string{"A=first", "Z=last"}
	again, replay, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "job-key", reordered)
	if e != nil || !replay || !reflect.DeepEqual(r, again) {
		t.Fatal("unstable canonical replay", again, e)
	}
	changed := jobInput()
	changed.TailBytes++
	if _, _, e = s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "job-key", changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed key accepted", e)
	}
	// Authority is identical to bounded exec: write membership. Unknown and
	// foreign identifiers answer exactly like a non-member.
	other := execStoreMachine(t, s, ctx, cert, template, "job-other")
	for _, actor := range []string{"viewer", "foreign", "admin"} {
		if _, _, e = s.AdmitExecJob(ctx, actor, execProject, c.MachineID, "job-key-2", jobInput()); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, "admit", e)
		}
		if _, e = s.GetExecJob(ctx, actor, execProject, c.MachineID, r.ID); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, "get", e)
		}
		if _, e = s.CancelExecJob(ctx, actor, execProject, c.MachineID, r.ID); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, "cancel", e)
		}
	}
	unknownProject := strings.Repeat("9", 32)
	for _, probe := range []struct{ project, machine, job string }{
		{execProject, c.MachineID, strings.Repeat("8", 32)},
		{execProject, other.MachineID, r.ID},
		{unknownProject, c.MachineID, r.ID},
	} {
		if _, e = s.GetExecJob(ctx, "operator", probe.project, probe.machine, probe.job); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("foreign/unknown get", probe, e)
		}
		if _, e = s.CancelExecJob(ctx, "operator", probe.project, probe.machine, probe.job); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("foreign/unknown cancel", probe, e)
		}
	}
	if _, _, e = s.AdmitExecJob(ctx, "operator", unknownProject, c.MachineID, "job-key-3", jobInput()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown project admit", e)
	}
	// Configured maximum runtime (bounded by the protocol ceiling).
	if s.SetExecJobMaxRuntime(30*time.Second) == nil || s.SetExecJobMaxRuntime(guestexecjob.MaxRuntimeCeiling+time.Second) == nil {
		t.Fatal("out-of-range maximum accepted")
	}
	if e = s.SetExecJobMaxRuntime(time.Minute); e != nil {
		t.Fatal(e)
	}
	long := jobInput()
	long.MaxRuntimeMS = 61000
	if _, _, e = s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "job-long", long); !errors.Is(e, ErrInvalid) {
		t.Fatal("runtime above configured maximum admitted", e)
	}
	if e = s.SetExecJobMaxRuntime(0); e != nil {
		t.Fatal(e)
	}
	// Per-machine concurrency cap.
	if _, _, e = s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "job-2", jobInput()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "job-3", jobInput()); !errors.Is(e, ErrExecJobLimit) || !errors.Is(e, ErrConflict) {
		t.Fatal("per-machine cap not enforced", e)
	}
	// Another machine has its own cap.
	if _, _, e = s.AdmitExecJob(ctx, "operator", execProject, other.MachineID, "job-other", jobInput()); e != nil {
		t.Fatal(e)
	}
	// Private command never appears in the user record.
	var raw []byte
	if e = db.QueryRowContext(ctx, `SELECT command_private FROM machine_exec_jobs WHERE id=$1`, r.ID).Scan(&raw); e != nil || !strings.Contains(string(raw), "private-package") {
		t.Fatal("command not retained privately", e)
	}
}

func TestExecJobNodeLifecycleObservationAndCancel(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	r, _, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "life", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	work := nextJob(t, s, cert, r.ID)
	if work == nil || work.Action != guestexecjob.ActionStart {
		t.Fatal("pending job not offered for start", work)
	}
	command := work.Command
	hash, _ := command.SHA256()
	if hash != r.CommandSHA256 || command.NodeID != "node-a" || command.StartOperationID != c.OperationID {
		t.Fatal("command binding")
	}
	// No observation is accepted before a start grant exists.
	if _, e = s.ReportExecJob(ctx, cert, r.ID, hash, jobObservation(t, command, guestexecjob.StateRunning, "")); !errors.Is(e, ErrConflict) {
		t.Fatal("report before start grant accepted", e)
	}
	if _, e = s.AuthorizeExecJob(ctx, cert, r.ID, strings.Repeat("0", 64), guestexecjob.ActionStart); !errors.Is(e, ErrConflict) {
		t.Fatal("wrong hash authorized", e)
	}
	grant, e := s.AuthorizeExecJob(ctx, cert, r.ID, hash, guestexecjob.ActionStart)
	if e != nil {
		t.Fatal(e)
	}
	if e = executiongrant.VerifyExecJobFor(s.signer.PublicKey(), grant, executiongrant.ExecJobStartScope, hash, command.NodeID, command.NodeGenerationSHA256, command.StartOperationID, command.JobID, time.Now()); e != nil {
		t.Fatal(e)
	}
	if executiongrant.VerifyExecFor(s.signer.PublicKey(), grant, hash, command.NodeID, command.NodeGenerationSHA256, command.StartOperationID, command.JobID, time.Now()) == nil {
		t.Fatal("job grant usable as bounded exec")
	}
	first := jobObservation(t, command, guestexecjob.StateRunning, "progress-1")
	if res, e := s.ReportExecJob(ctx, cert, r.ID, hash, first); e != nil || res.State != guestexecjob.StateRunning || res.CancelRequested {
		t.Fatal(res, e)
	}
	// A second start grant is refused once running; observe is offered.
	if _, e = s.AuthorizeExecJob(ctx, cert, r.ID, hash, guestexecjob.ActionStart); !errors.Is(e, ErrConflict) {
		t.Fatal("running job re-authorized for start", e)
	}
	if work = nextJob(t, s, cert, r.ID); work == nil || work.Action != guestexecjob.ActionObserve {
		t.Fatal("running job not offered for observation", work)
	}
	second := jobObservation(t, command, guestexecjob.StateRunning, "progress-2")
	if _, e = s.ReportExecJob(ctx, cert, r.ID, hash, second); e != nil {
		t.Fatal(e)
	}
	// An older running observation never overwrites a newer one.
	if _, e = s.ReportExecJob(ctx, cert, r.ID, hash, first); e != nil {
		t.Fatal(e)
	}
	got, e := s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || got.State != guestexecjob.StateRunning || got.Observation == nil || string(got.Observation.Stdout) != "progress-2" || got.ObservedAt == nil {
		t.Fatal("latest observation", got, e)
	}
	// Viewers and other projects can never read output.
	if _, e = s.GetExecJob(ctx, "viewer", execProject, c.MachineID, r.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	canceled, e := s.CancelExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || canceled.State != guestexecjob.StateRunning || !canceled.CancelRequested {
		t.Fatal("cancel of a running job must go through the guest", canceled, e)
	}
	if work = nextJob(t, s, cert, r.ID); work == nil || work.Action != guestexecjob.ActionCancel {
		t.Fatal("cancel not offered", work)
	}
	if _, e = s.AuthorizeExecJob(ctx, cert, r.ID, hash, guestexecjob.ActionCancel); e != nil {
		t.Fatal(e)
	}
	final := jobObservation(t, command, guestexecjob.StateCanceled, "bye")
	final.CancelRequested = true
	if res, e := s.ReportExecJob(ctx, cert, r.ID, hash, final); e != nil || res.State != guestexecjob.StateCanceled {
		t.Fatal(res, e)
	}
	if nextJob(t, s, cert, r.ID) != nil {
		t.Fatal("terminal job still offered")
	}
	// Terminal is final; any later report is acknowledged without change.
	if res, e := s.ReportExecJob(ctx, cert, r.ID, hash, jobObservation(t, command, guestexecjob.StateExited, "late")); e != nil || res.State != guestexecjob.StateCanceled {
		t.Fatal(res, e)
	}
	if _, e = s.AuthorizeExecJob(ctx, cert, r.ID, hash, guestexecjob.ActionObserve); !errors.Is(e, ErrConflict) {
		t.Fatal("terminal job authorized", e)
	}
	var private []byte
	if e = db.QueryRowContext(ctx, `SELECT command_private FROM machine_exec_jobs WHERE id=$1`, r.ID).Scan(&private); e != nil || private != nil {
		t.Fatal("terminal job kept its private command", e)
	}
	got, e = s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || got.State != guestexecjob.StateCanceled || got.FinishedAt == nil || string(got.Observation.Stdout) != "bye" {
		t.Fatal(got, e)
	}
	// Another node can neither see nor report the job.
	if _, e = db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,last_heartbeat_at,capabilities,reported_generation,qualification_epoch) VALUES('node-job-b','lab','node-job-b',decode(repeat('ab',32),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour',1,clock_timestamp(),'{}',repeat('d',64),1)`); e != nil {
		t.Fatal(e)
	}
	foreignNode := deliveryCert(t, db, ctx, "node-job-b")
	if work, e := s.NextExecJobs(ctx, foreignNode); e != nil || len(work) != 0 {
		t.Fatal("foreign node saw jobs", work, e)
	}
	if _, e = s.AuthorizeExecJob(ctx, foreignNode, r.ID, hash, guestexecjob.ActionObserve); !errors.Is(e, ErrConflict) {
		t.Fatal("foreign node authorized", e)
	}
	if _, e = s.ReportExecJob(ctx, foreignNode, r.ID, hash, final); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("foreign node report", e)
	}
}

func TestExecJobCancelBeforeStartAndUnstartedCancel(t *testing.T) {
	s, _, ctx, cert, c, _ := execStoreFixture(t)
	// No grant was ever issued: cancellation is final at once.
	r, _, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "early", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	got, e := s.CancelExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || got.State != guestexecjob.StateCanceled || got.FinishedAt == nil {
		t.Fatal(got, e)
	}
	if _, e = s.AuthorizeExecJob(ctx, cert, r.ID, r.CommandSHA256, guestexecjob.ActionStart); !errors.Is(e, ErrConflict) {
		t.Fatal("canceled job authorized", e)
	}
	// A start grant exists but the helper never sent the start: its journal
	// answers job_not_found and the cancellation wins.
	r, _, e = s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "late", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	work := nextJob(t, s, cert, r.ID)
	if _, e = s.AuthorizeExecJob(ctx, cert, r.ID, r.CommandSHA256, guestexecjob.ActionStart); e != nil {
		t.Fatal(e)
	}
	got, e = s.CancelExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || got.State != guestexecjob.StatePending || !got.CancelRequested {
		t.Fatal("authorized job canceled without the guest", got, e)
	}
	if w := nextJob(t, s, cert, r.ID); w == nil || w.Action != guestexecjob.ActionCancel {
		t.Fatal("cancel not offered", w)
	}
	notFound, _ := guestexecjob.Refusal(work.Command, guestexecjob.StateUnknown, guestexecjob.ErrorJobNotFound, time.Now())
	if res, e := s.ReportExecJob(ctx, cert, r.ID, r.CommandSHA256, notFound); e != nil || res.State != guestexecjob.StateCanceled {
		t.Fatal(res, e)
	}
	// A guest without the job protocol is a typed refusal.
	r, _, e = s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "old-guest", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	work = nextJob(t, s, cert, r.ID)
	if _, e = s.AuthorizeExecJob(ctx, cert, r.ID, r.CommandSHA256, guestexecjob.ActionStart); e != nil {
		t.Fatal(e)
	}
	refusal, _ := guestexecjob.Refusal(work.Command, guestexecjob.StateRejected, guestexecjob.ErrorUnsupportedByGuest, time.Now())
	if _, e = s.ReportExecJob(ctx, cert, r.ID, r.CommandSHA256, refusal); e != nil {
		t.Fatal(e)
	}
	got, e = s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || got.State != guestexecjob.StateRejected || got.ErrorCode != guestexecjob.ErrorUnsupportedByGuest {
		t.Fatal(got, e)
	}
}

func TestExecJobRefusesSuspendAndEndsWithStopAndDelete(t *testing.T) {
	s, db, ctx, cert, c, template := execStoreFixture(t)
	r, _, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "suspend", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, c.MachineID, "suspend-1"); !errors.Is(e, ErrExecJobActive) {
		t.Fatal("suspend admitted while a job may run", e)
	}
	if _, e = s.CancelExecJob(ctx, "operator", execProject, c.MachineID, r.ID); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, c.MachineID, "suspend-2"); errors.Is(e, ErrExecJobActive) {
		t.Fatal("finished job still blocks suspend", e)
	}
	// Stop ends a running job as lost; delete also drops private output.
	stopped := execStoreMachine(t, s, ctx, cert, template, "job-stop")
	running, _, e := s.AdmitExecJob(ctx, "operator", execProject, stopped.MachineID, "stop-job", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	work := nextJob(t, s, cert, running.ID)
	if _, e = s.AuthorizeExecJob(ctx, cert, running.ID, running.CommandSHA256, guestexecjob.ActionStart); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ReportExecJob(ctx, cert, running.ID, running.CommandSHA256, jobObservation(t, work.Command, guestexecjob.StateRunning, "kept")); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Stop(ctx, "operator", execProject, stopped.MachineID, "stop"); e != nil {
		t.Fatal(e)
	}
	got, e := s.GetExecJob(ctx, "operator", execProject, stopped.MachineID, running.ID)
	if e != nil || got.State != guestexecjob.StateLost || got.ErrorCode != guestexecjob.ErrorMachineStopped || got.Observation == nil {
		t.Fatal(got, e)
	}
	deleted := execStoreMachine(t, s, ctx, cert, template, "job-delete")
	finished, _, e := s.AdmitExecJob(ctx, "operator", execProject, deleted.MachineID, "delete-finished", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	work = nextJob(t, s, cert, finished.ID)
	if _, e = s.AuthorizeExecJob(ctx, cert, finished.ID, finished.CommandSHA256, guestexecjob.ActionStart); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ReportExecJob(ctx, cert, finished.ID, finished.CommandSHA256, jobObservation(t, work.Command, guestexecjob.StateExited, "private-output")); e != nil {
		t.Fatal(e)
	}
	doomed, _, e := s.AdmitExecJob(ctx, "operator", execProject, deleted.MachineID, "delete-job", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Delete(ctx, "operator", execProject, deleted.MachineID, "delete"); e != nil {
		t.Fatal(e)
	}
	var state, code string
	var command, observation []byte
	if e = db.QueryRowContext(ctx, `SELECT state,error_code,command_private,observation_private FROM machine_exec_jobs WHERE id=$1`, doomed.ID).Scan(&state, &code, &command, &observation); e != nil || state != guestexecjob.StateLost || code != guestexecjob.ErrorMachineDeleted || command != nil || observation != nil {
		t.Fatal("delete cleanup", state, code, e)
	}
	// Any other delete path (checkpoint delete, transition cleanup, restore
	// abort) sets desired_state='deleted' and gets the same cleanup.
	other := execStoreMachine(t, s, ctx, cert, template, "job-other-delete")
	pendingJob, _, e := s.AdmitExecJob(ctx, "operator", execProject, other.MachineID, "other-delete-job", jobInput())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machines SET desired_state='deleted',desired_revision=desired_revision+1 WHERE id=$1`, other.MachineID); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT state,error_code,command_private FROM machine_exec_jobs WHERE id=$1`, pendingJob.ID).Scan(&state, &code, &command); e != nil || state != guestexecjob.StateLost || code != guestexecjob.ErrorMachineDeleted || command != nil {
		t.Fatal("non-generic delete path kept the job", state, code, e)
	}
	// A job that had already finished keeps its state but loses its output.
	if e = db.QueryRowContext(ctx, `SELECT state,observation_private FROM machine_exec_jobs WHERE id=$1`, finished.ID).Scan(&state, &observation); e != nil || state != guestexecjob.StateExited || observation != nil {
		t.Fatal("delete kept a finished job's private output", state, e)
	}
}

func TestExecJobPurgeFinalizesExpiredRows(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	r, _, e := s.AdmitExecJob(ctx, "operator", execProject, c.MachineID, "purge", jobInput())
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
	if _, e = db.ExecContext(ctx, `UPDATE machine_exec_jobs SET issued_at=issued_at-interval '10 hours',expires_at=expires_at-interval '10 hours',private_until=private_until-interval '10 hours',observed_at=observed_at-interval '10 hours' WHERE id=$1`, r.ID); e != nil {
		t.Fatal(e)
	}
	// Before purge the stale running job is already shown as unknown and no
	// longer counts against the machine cap or blocks suspension.
	got, e := s.GetExecJob(ctx, "operator", execProject, c.MachineID, r.ID)
	if e != nil || got.State != guestexecjob.StateUnknown || got.ErrorCode != guestexecjob.ErrorObservationLost || got.Observation != nil {
		t.Fatal(got, e)
	}
	if n, e := s.PurgeExecJobPrivate(ctx, 16); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	var state, code string
	var command, observation []byte
	if e = db.QueryRowContext(ctx, `SELECT state,error_code,command_private,observation_private FROM machine_exec_jobs WHERE id=$1`, r.ID).Scan(&state, &code, &command, &observation); e != nil || state != guestexecjob.StateUnknown || code != guestexecjob.ErrorObservationLost || command != nil || observation != nil {
		t.Fatal("purge", state, code, e)
	}
}
