//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// CKP-12 remainder: a node's typed transition preparation or launch cause is
// recorded on its own transition attempt through the existing route, read
// back exactly, changes no lifecycle state, and is refused for another node
// (before any lock), for the wrong kind or binding, and after the launch
// receipt.
func TestCheckpointTransitionFailureCauseRecord(t *testing.T) {
	s, db, ctx, cert, old, p, ev, artifact := transitionPreparationFixture(t)
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
		t.Fatal(e)
	}
	prep, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, old.Template.EffectiveRuntimeProfile().SHA256(), old.NodeID); e != nil {
		t.Fatal(e)
	}
	admitted, _, e := admitTransitionTest(ctx, s, db, old.MachineID, "admit", prep.ID)
	if e != nil {
		t.Fatal(e)
	}
	c := admitted.Command
	q := *c.CheckpointTransition
	cause := hostruntime.FailureCause{Version: 1, Stage: "transition_provenance", Class: "unknown", Message: "root host generation changed"}
	report := CheckpointResumeFailureReport{Version: 1, CheckpointID: admitted.CheckpointID, OperationID: c.OperationID, CommandSHA256: q.SHA256(), AttemptKind: ResumeAttemptTransition, Phase: "prepare", Cause: cause}
	snapshot := func() string {
		var out string
		if e := db.QueryRowContext(ctx, `SELECT row_to_json(x)::text FROM (SELECT c.state,c.resume_receipt,m.observed_state,m.observed_revision,m.current_operation_id,o.status,o.revision,t.result,t.preparation_request FROM machine_checkpoints c JOIN machines m ON m.id=c.machine_id JOIN operations o ON o.id=m.current_operation_id JOIN checkpoint_transition_attempts t ON t.operation_id=c.resume_operation_id WHERE c.id=$1) x`, admitted.CheckpointID).Scan(&out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := snapshot()

	for name, mutate := range map[string]func(*CheckpointResumeFailureReport){
		"command":    func(r *CheckpointResumeFailureReport) { r.CommandSHA256 = strings.Repeat("0", 64) },
		"checkpoint": func(r *CheckpointResumeFailureReport) { r.CheckpointID = strings.Repeat("0", 32) },
		"operation":  func(r *CheckpointResumeFailureReport) { r.OperationID = strings.Repeat("0", 32) },
		"ordinary kind": func(r *CheckpointResumeFailureReport) {
			r.AttemptKind, r.Phase, r.Cause.Stage = "", "", "manager_claim"
		},
		"unknown kind":     func(r *CheckpointResumeFailureReport) { r.AttemptKind = "cold" },
		"phase":            func(r *CheckpointResumeFailureReport) { r.Phase = "cleanup" },
		"no phase":         func(r *CheckpointResumeFailureReport) { r.Phase = "" },
		"transition stage": func(r *CheckpointResumeFailureReport) { r.AttemptKind, r.Phase = "", "" },
	} {
		wrong := report
		mutate(&wrong)
		if _, e := s.RecordCheckpointResumeFailure(ctx, cert, wrong); !errors.Is(e, ErrConflict) && !errors.Is(e, ErrInvalid) && !errors.Is(e, ErrUnauthorized) {
			t.Fatal(name, "binding accepted", e)
		}
	}

	// #668 review: a stored transition command whose manifest names another
	// checkpoint never binds, even when the report carries that command's
	// own (valid) digest. The 0048 history trigger keeps the attempt's
	// command and checkpoint_id immutable and admission writes both from one
	// checkpoint row, and a command's digest covers its manifest, so this
	// needs the trigger bypassed and a whole valid command of another
	// checkpoint; the check stays as defense in depth.
	var stored string
	if e = db.QueryRowContext(ctx, `SELECT command::text FROM checkpoint_resume_attempts WHERE operation_id=$1`, c.OperationID).Scan(&stored); e != nil {
		t.Fatal(e)
	}
	collect, _ := transitiontest.Collect()
	foreign := collect.Resume.Command
	if foreign.SHA256() == "" || foreign.Manifest.CheckpointID == admitted.CheckpointID {
		t.Fatal("fixture: need a valid transition command of another checkpoint")
	}
	tampered := c
	tampered.CheckpointTransition = &foreign
	tamperedRaw, _ := json.Marshal(tampered)
	setCommand := func(raw string) {
		t.Helper()
		for _, q := range []string{`ALTER TABLE checkpoint_resume_attempts DISABLE TRIGGER checkpoint_attempt_history`, `UPDATE checkpoint_resume_attempts SET command=$1 WHERE operation_id=$2`, `ALTER TABLE checkpoint_resume_attempts ENABLE TRIGGER checkpoint_attempt_history`} {
			var args []any
			if strings.HasPrefix(q, "UPDATE") {
				args = []any{raw, c.OperationID}
			}
			if _, e := db.ExecContext(ctx, q, args...); e != nil {
				t.Fatal(e)
			}
		}
	}
	setCommand(string(tamperedRaw))
	mismatched := report
	mismatched.CommandSHA256 = foreign.SHA256()
	if _, e = s.RecordCheckpointResumeFailure(ctx, cert, mismatched); !errors.Is(e, ErrConflict) {
		t.Fatal("stored command naming another checkpoint bound", e)
	}
	setCommand(stored)

	// Another node gets exactly the unknown-checkpoint answer, without
	// waiting for the project quota lock that checkpointNode takes after its
	// node check; the owning node waits for it (the control).
	other := crossNodeCert(t, db, ctx)
	unknown := report
	unknown.CheckpointID = strings.Repeat("0", 32)
	if _, e = s.RecordCheckpointResumeFailure(ctx, other, unknown); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown checkpoint", e)
	}
	var project string
	if e = db.QueryRowContext(ctx, `SELECT project_id FROM machine_checkpoints WHERE id=$1`, admitted.CheckpointID).Scan(&project); e != nil {
		t.Fatal(e)
	}
	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = hold.ExecContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project); e != nil {
		t.Fatal(e)
	}
	try := func(as *x509.Certificate, wait time.Duration) error {
		t.Helper()
		short, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		_, e := s.RecordCheckpointResumeFailure(short, as, report)
		return e
	}
	if e = try(other, 5*time.Second); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("another node recorded or waited for a lock", e)
	}
	if e = try(cert, 300*time.Millisecond); e == nil || errors.Is(e, ErrUnauthorized) {
		t.Fatal("the owning node did not wait for the held lock (control)", e)
	}
	hold.Rollback()
	if _, found, e := s.CheckpointResumeFailureCause(ctx, c.OperationID); e != nil || found {
		t.Fatal("cause before any accepted report", found, e)
	}

	replay, e := s.RecordCheckpointResumeFailure(ctx, cert, report)
	if e != nil || replay {
		t.Fatal("record", replay, e)
	}
	if replay, e = s.RecordCheckpointResumeFailure(ctx, cert, report); e != nil || !replay {
		t.Fatal("identical report is not a replay", replay, e)
	}
	got, found, e := s.CheckpointResumeFailureCause(ctx, c.OperationID)
	if e != nil || !found || got.Report != report {
		t.Fatal("read back", got, found, e)
	}
	launch := report
	launch.Phase = "launch"
	launch.Cause = hostruntime.FailureCause{Version: 1, Stage: "network_rebind", Class: "unknown", Errno: 22, ErrnoName: "EINVAL", Message: "restore gate guest route: ip exit 2"}
	if replay, e = s.RecordCheckpointResumeFailure(ctx, cert, launch); e != nil || replay {
		t.Fatal("launch report", replay, e)
	}
	if got, _, _ = s.CheckpointResumeFailureCause(ctx, c.OperationID); got.Report != launch {
		t.Fatal("latest report not kept", got.Report)
	}
	if snapshot() != before {
		t.Fatal("diagnostic changed lifecycle state")
	}

	// After the launch receipt no failure is accepted; the cause stays.
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_transition_attempts SET result='{}'::jsonb,completed_at=clock_timestamp() WHERE operation_id=$1`, c.OperationID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RecordCheckpointResumeFailure(ctx, cert, report); !errors.Is(e, ErrConflict) {
		t.Fatal("failure after the launch receipt", e)
	}
	if _, found, _ = s.CheckpointResumeFailureCause(ctx, c.OperationID); !found {
		t.Fatal("history lost")
	}
}
