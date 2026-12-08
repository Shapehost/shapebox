//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CKP-12: the node's typed resume failure cause is recorded on its own
// attempt, read back exactly, kept out of the tenant-facing checkpoint
// record, never changes lifecycle state, and never blocks a later completion.
func TestCheckpointResumeFailureCauseRecord(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, launched := warmCleanupResumeAttempt(t, s, ctx, cert, start, "failure-cause")
	rc := *current.CheckpointResume
	cause := hostruntime.FailureCause{Version: 1, Stage: "network_rebind", Class: "unknown", Errno: 22, ErrnoName: "EINVAL", Message: "restore gate guest route: ip exit 2"}
	report := CheckpointResumeFailureReport{Version: 1, CheckpointID: rc.Manifest.CheckpointID, OperationID: current.OperationID, CommandSHA256: rc.SHA256(), Cause: cause}
	snapshot := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT row_to_json(x)::text FROM (SELECT c.state,c.resume_receipt,m.observed_state,m.observed_revision,m.current_operation_id,o.status,o.revision FROM machine_checkpoints c JOIN machines m ON m.id=c.machine_id JOIN operations o ON o.id=m.current_operation_id WHERE c.id=$1) x`, rc.Manifest.CheckpointID).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := snapshot()

	invalid := report
	invalid.Cause.Message = "open /etc/shadow"
	if _, e := s.RecordCheckpointResumeFailure(ctx, cert, invalid); !errors.Is(e, ErrInvalid) {
		t.Fatal("untrusted message accepted", e)
	}
	for name, mutate := range map[string]func(*CheckpointResumeFailureReport){
		"command":    func(r *CheckpointResumeFailureReport) { r.CommandSHA256 = strings.Repeat("0", 64) },
		"operation":  func(r *CheckpointResumeFailureReport) { r.OperationID = strings.Repeat("0", 32) },
		"checkpoint": func(r *CheckpointResumeFailureReport) { r.CheckpointID = strings.Repeat("0", 32) },
		// CKP-12 remainder: a transition-kind report never binds an
		// ordinary attempt.
		"transition kind": func(r *CheckpointResumeFailureReport) { r.AttemptKind, r.Phase = ResumeAttemptTransition, "launch" },
	} {
		wrong := report
		mutate(&wrong)
		if _, e := s.RecordCheckpointResumeFailure(ctx, cert, wrong); e == nil {
			t.Fatal(name, "binding accepted")
		}
	}
	if _, e := s.RecordCheckpointResumeFailure(ctx, crossNodeCert(t, db, ctx), report); e == nil {
		t.Fatal("another node recorded a cause")
	}
	if _, found, e := s.CheckpointResumeFailureCause(ctx, current.OperationID); e != nil || found {
		t.Fatal("cause before any report", found, e)
	}

	replay, e := s.RecordCheckpointResumeFailure(ctx, cert, report)
	if e != nil || replay {
		t.Fatal("record", replay, e)
	}
	if replay, e = s.RecordCheckpointResumeFailure(ctx, cert, report); e != nil || !replay {
		t.Fatal("identical report is not a replay", replay, e)
	}
	got, found, e := s.CheckpointResumeFailureCause(ctx, current.OperationID)
	if e != nil || !found || got.Report != report || got.RecordedAt.IsZero() {
		t.Fatal("read back", got, found, e)
	}
	later := report
	later.Cause = hostruntime.FailureCause{Version: 1, Stage: "guest_ready", Class: "deadline_exceeded"}
	if replay, e = s.RecordCheckpointResumeFailure(ctx, cert, later); e != nil || replay {
		t.Fatal("later report", replay, e)
	}
	if got, _, _ = s.CheckpointResumeFailureCause(ctx, current.OperationID); got.Report != later {
		t.Fatal("later report not kept", got.Report)
	}
	// Retention (#663 review): an accepted report first prunes causes older
	// than 30 days. A 29-day-old identical cause is still a replay; a
	// 31-day-old one is deleted and the report is recorded afresh.
	age := func(days int) float64 {
		t.Helper()
		if days > 0 {
			if _, e := db.ExecContext(ctx, `UPDATE checkpoint_resume_failures SET recorded_at=clock_timestamp()-make_interval(days=>$2) WHERE operation_id=$1`, current.OperationID, days); e != nil {
				t.Fatal(e)
			}
		}
		var d float64
		if e := db.QueryRowContext(ctx, `SELECT extract(epoch FROM clock_timestamp()-recorded_at)/86400 FROM checkpoint_resume_failures WHERE operation_id=$1`, current.OperationID).Scan(&d); e != nil {
			t.Fatal(e)
		}
		return d
	}
	age(29)
	if replay, e = s.RecordCheckpointResumeFailure(ctx, cert, later); e != nil || !replay || age(0) < 28 {
		t.Fatal("unexpired cause pruned", replay, e)
	}
	age(31)
	if replay, e = s.RecordCheckpointResumeFailure(ctx, cert, later); e != nil || replay || age(0) > 1 {
		t.Fatal("expired cause kept", replay, e)
	}
	if snapshot() != before {
		t.Fatal("diagnostic changed lifecycle state")
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, rc.Manifest.CheckpointID))
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "failure_cause") || strings.Contains(string(raw), "ip exit") {
		t.Fatal("cause reached the checkpoint record", string(raw))
	}
	// The CHECK bounds what any writer can store.
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_resume_failures SET report=jsonb_build_object('x',repeat('x',3000)) WHERE operation_id=$1`, current.OperationID); e == nil {
		t.Fatal("unbounded cause stored")
	}
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_resume_failures SET report='[]'::jsonb WHERE operation_id=$1`, current.OperationID); e == nil {
		t.Fatal("non-object cause stored")
	}

	// A completed resume is never blocked by a recorded cause, keeps it as
	// history, and refuses later failure reports.
	if _, _, e = s.CompleteResume(ctx, cert, launched); e != nil {
		t.Fatal("completion blocked by recorded cause", e)
	}
	if _, found, _ = s.CheckpointResumeFailureCause(ctx, current.OperationID); !found {
		t.Fatal("history lost at completion")
	}
	if _, e = s.RecordCheckpointResumeFailure(ctx, cert, report); !errors.Is(e, ErrConflict) {
		t.Fatal("failure after completion", e)
	}
}
