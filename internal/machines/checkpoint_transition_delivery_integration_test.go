//go:build integration

package machines

import (
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestTransitionPreparedGrantExactReplayAndRevocation(t *testing.T) {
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
	q, g, e := s.prepareTransitionResume(ctx, cert, admitted.CheckpointID, c.SHA256())
	if e != nil {
		t.Fatal("prepare", e)
	}
	if !q.Valid() || g.Payload.Scope != executiongrant.CheckpointTransitionPrepareScope || g.Payload.CommandSHA256 != q.SHA256() {
		t.Fatal("preparation scope/hash")
	}
	pin := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	execution := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: pin}
	grant, e := s.authorizeTransitionResume(ctx, cert, execution)
	if e != nil {
		t.Fatal("authorize", e)
	}
	again, e := s.authorizeTransitionResume(ctx, cert, execution)
	if e != nil || grant.Signature != again.Signature {
		t.Fatal("exact grant replay", e)
	}
	if grant.Payload.Scope != executiongrant.CheckpointTransitionResumeScope || grant.Payload.CommandSHA256 != execution.SHA256() || grant.Payload.ExpiresAt.Sub(grant.Payload.IssuedAt) > 30*time.Second {
		t.Fatal("launch scope/lifetime")
	}
	if e = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), grant, executiongrant.CheckpointTransitionResumeScope, execution.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC()); e != nil {
		t.Fatal("signature", e)
	}
	if e = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.CheckpointTransitionResumeScope, execution.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC()); e == nil {
		t.Fatal("prepare grant authorized launch")
	}
	changed := execution
	changed.Preparation.RequestSHA256 = strings.Repeat("f", 64)
	if _, e = s.authorizeTransitionResume(ctx, cert, changed); !errors.Is(e, ErrInvalid) {
		t.Fatal("altered request", e)
	}
	if e = s.RevokeCheckpointTransitionPolicy(ctx, "admin", p.PolicyID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.authorizeTransitionResume(ctx, cert, execution); !errors.Is(e, ErrConflict) {
		t.Fatal("revocation after preparation", e)
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_execution_grants`).Scan(&count); e != nil || count != 1 {
		t.Fatal("duplicate authorization", count, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_transition_execution_grants SET expires_at=expires_at+interval '1 second'`); e == nil {
		t.Fatal("grant history mutable")
	}
	status := runtimeReport(c, "running", true).Status
	status.StartedAt = grant.Payload.IssuedAt.Add(time.Microsecond)
	status.ProfileSHA256 = c.CheckpointTransition.ProfileSHA256
	shape := c.Template.EffectiveRuntimeProfile()
	status.RuntimeProfile = &shape
	status.RuntimeProfileSHA256 = shape.SHA256()
	status.GuestBootID = c.CheckpointTransition.Manifest.Source.GuestBootID
	status.Evidence.GuestBootID = status.GuestBootID
	input := hostruntime.TransitionResumeResult{Version: 1, ExecutionSHA256: execution.SHA256(), Command: *c.CheckpointTransition, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: ev.Target.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: time.Now().UTC()}
	if !input.ValidForExecution(execution) {
		t.Fatal("result fixture")
	}
	wrong := input
	wrong.ExecutionSHA256 = strings.Repeat("f", 64)
	if _, _, e = s.completeTransitionResume(ctx, cert, wrong); e == nil {
		t.Fatal("unissued execution receipt")
	}
	completed, replay, e := s.completeTransitionResume(ctx, cert, input)
	if e != nil || replay || completed.Result == nil {
		t.Fatal("complete historical authorized execution after revocation", e)
	}
	if _, replay, e = s.completeTransitionResume(ctx, cert, input); e != nil || !replay {
		t.Fatal("receipt replay", e)
	}
	var state string
	if e = db.QueryRowContext(ctx, `SELECT state FROM machine_checkpoints WHERE id=$1`, admitted.CheckpointID).Scan(&state); e != nil || state != "transition_running" {
		t.Fatal("runtime state", state, e)
	}
	var released bool
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL OR disk_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&released); e != nil || released {
		t.Fatal("running result released debt", e)
	}

}
