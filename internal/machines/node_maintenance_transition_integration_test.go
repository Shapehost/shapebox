//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// expectTransitionPlan asserts the maintenance plan's assessment of a machine
// holding one transition_running checkpoint (OPS-11). Transition routes must
// appear exactly when the recorded facts meet their preconditions, and the
// machine must always block both the drain and the upgrade.
func expectTransitionPlan(t *testing.T, s *Store, ctx context.Context, node, machine, checkpointID, proof string, current, collectable bool, choices []string) NodeMaintenanceMachine {
	t.Helper()
	p, err := s.NodeMaintenancePlan(ctx, "admin", node)
	if err != nil {
		t.Fatal("plan", err)
	}
	m := planMachine(t, p, machine)
	tr := m.Transition
	if tr == nil || tr.CheckpointID != checkpointID || tr.Count != 1 || tr.Current != current || tr.ExitProof != proof || tr.Collectable != collectable {
		t.Fatalf("transition facts %+v", tr)
	}
	if !slices.Equal(m.Choices, choices) || !slices.Contains(m.Refusals, RefuseTransitionUncollected) || !m.BlocksRuntimeDrain || !m.BlocksUpgrade || m.RetainsDisk {
		t.Fatalf("transition assessment choices=%v refusals=%v", m.Choices, m.Refusals)
	}
	if p.RuntimeDrained || p.Upgrade.Allowed || !slices.Contains(p.Upgrade.Reasons, RefuseTransitionUncollected) || !slices.Contains(p.Upgrade.Blockers, machine) {
		t.Fatalf("transition did not block upgrade: %+v", p.Upgrade)
	}
	return m
}

// expectNoTransitionPlan asserts the plan no longer reports a transition for
// the machine (collected or cleaned up).
func expectNoTransitionPlan(t *testing.T, s *Store, ctx context.Context, node, machine string) {
	t.Helper()
	p, err := s.NodeMaintenancePlan(ctx, "admin", node)
	if err != nil {
		t.Fatal("plan", err)
	}
	for _, m := range p.Machines {
		if m.MachineID == machine && (m.Transition != nil || slices.Contains(m.Refusals, RefuseTransitionUncollected)) {
			t.Fatalf("settled transition still reported: %+v", m)
		}
	}
	if slices.Contains(p.Upgrade.Reasons, RefuseTransitionUncollected) {
		t.Fatal("settled transition still blocks upgrade", p.Upgrade)
	}
}

// expectTransitionCollectParity breaks one collection precondition at a time
// for a suspended, collectable successor. Each time the shared eligibility
// check refuses, collection admission refuses, and the plan stops offering
// collection; the exit record alone still decides whether cleanup appears.
func expectTransitionCollectParity(t *testing.T, s *Store, db *sql.DB, ctx context.Context, node, machine, checkpointID, successorID string) {
	t.Helper()
	var desired, observed, current string
	var receipt, discovery []byte
	if err := db.QueryRowContext(ctx, `SELECT desired_state,observed_state,current_operation_id FROM machines WHERE id=$1`, machine).Scan(&desired, &observed, &current); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT suspend_receipt,discovery FROM machine_checkpoints WHERE id=$1`, successorID).Scan(&receipt, &discovery); err != nil {
		t.Fatal(err)
	}
	cleanup := []string{ChoiceTransitionCleanup, ChoiceWait}
	type statement struct {
		q    string
		args []any
	}
	busyID, busyOperation := strings.Repeat("c", 32), strings.Repeat("d", 32)
	for i, c := range []struct {
		name    string
		apply   string
		args    []any
		proof   string
		current bool
		choices []string
		undo    []statement
	}{
		{"machine between settled states", `UPDATE machines SET observed_state='running' WHERE id=$1`, []any{machine}, TransitionExitSuccessorSuspend, true, cleanup, nil},
		{"successor not bound to the current operation", `UPDATE machine_checkpoints SET discovery=jsonb_set(discovery,'{source,start_operation_id}',to_jsonb(repeat('9',32))) WHERE id=$1`, []any{successorID}, TransitionExitSuccessorSuspend, true, cleanup, nil},
		{"successor records another runtime's exit", `UPDATE machine_checkpoints SET suspend_receipt=jsonb_set(suspend_receipt,'{source_exit,runtime,pid}','999'::jsonb) WHERE id=$1`, []any{successorID}, "", true, []string{ChoiceExplicitRecovery, ChoiceWait}, nil},
		// #649 review: the busy and held preconditions of the shared helper.
		// An older checkpoint of the machine is mid-operation (not the newest,
		// so the plan's lateral lookup still sees the suspended successor).
		{"another checkpoint operation in flight", `WITH o AS (INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) SELECT $2,project_id,'machine.suspend','rv649-busy',sha256('rv649-busy'::bytea),'{}'::jsonb FROM machine_checkpoints WHERE id=$1 RETURNING id)
			INSERT INTO machine_checkpoints SELECT (jsonb_populate_record(NULL::machine_checkpoints, (to_jsonb(k) - ARRAY(SELECT column_name::text FROM information_schema.columns WHERE table_name='machine_checkpoints' AND is_nullable='YES' AND column_name NOT IN ('discovery_result','suspend_command','suspend_receipt'))) || jsonb_build_object('id',$3::text,'suspend_operation_id',(SELECT id FROM o),'state','cleaning','created_at',k.created_at-interval '1 second','source_operation_id',(SELECT source_operation_id FROM machine_checkpoints WHERE id=$4)))).* FROM machine_checkpoints k WHERE k.id=$1`, []any{successorID, busyOperation, busyID, checkpointID}, TransitionExitSuccessorSuspend, true, cleanup, []statement{{`DELETE FROM machine_checkpoints WHERE id=$1`, []any{busyID}}, {`DELETE FROM operations WHERE id=$1`, []any{busyOperation}}}},
		{"transition capture reservation released", `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt='{}'::jsonb WHERE checkpoint_id=$1`, []any{checkpointID}, TransitionExitSuccessorSuspend, true, cleanup, []statement{{`UPDATE machine_checkpoint_reservations SET released_at=NULL,release_receipt=NULL WHERE checkpoint_id=$1`, []any{checkpointID}}}},
	} {
		if _, err := db.ExecContext(ctx, c.apply, c.args...); err != nil {
			t.Fatal(c.name, err)
		}
		expectTransitionPlan(t, s, ctx, node, machine, checkpointID, c.proof, c.current, false, c.choices)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1`, machine))
		if err != nil {
			t.Fatal(err)
		}
		cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, checkpointID))
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = transitionCollectEligible(ctx, tx, execProject, node, m, cp, "")
		tx.Rollback()
		if !errors.Is(err, ErrConflict) {
			t.Fatal(c.name, "eligibility", err)
		}
		if _, _, err = s.requestTransitionCollect(ctx, "admin", execProject, checkpointID, "collect-parity-"+string(rune('a'+i))); err == nil {
			t.Fatal(c.name, "collection admitted")
		}
		if _, err = db.ExecContext(ctx, `UPDATE machines SET desired_state=$2,observed_state=$3,current_operation_id=$4 WHERE id=$1`, machine, desired, observed, current); err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_receipt=$2,discovery=$3 WHERE id=$1`, successorID, string(receipt), string(discovery)); err != nil {
			t.Fatal(err)
		}
		for _, u := range c.undo {
			if _, err = db.ExecContext(ctx, u.q, u.args...); err != nil {
				t.Fatal(c.name, "undo", err)
			}
		}
	}
	expectTransitionPlan(t, s, ctx, node, machine, checkpointID, TransitionExitSuccessorSuspend, true, true, []string{ChoiceTransitionCollect, ChoiceWait})
}

func launchTransitionForTest(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, r TransitionOperation) (hostruntime.TransitionResumeResult, executiongrant.Grant) {
	t.Helper()
	c := r.Command
	q, _, err := s.prepareTransitionResume(ctx, cert, r.CheckpointID, c.SHA256())
	if err != nil {
		t.Fatal("launch prepare", err)
	}
	e := transitionExecutionForTest(c, q)
	g, err := s.authorizeTransitionResume(ctx, cert, e)
	if err != nil {
		t.Fatal(err)
	}
	launched := transitionLaunchResultForTest(c, e, g)
	if _, _, err = s.completeTransitionResume(ctx, cert, launched); err != nil {
		t.Fatal("launch completion", err)
	}
	return launched, g
}

func transitionExecutionForTest(c Command, q hostruntime.TransitionResumePreparationRequest) hostruntime.TransitionResumeExecution {
	ev := c.CheckpointTransition.Evidence
	p := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	return hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p}
}

func transitionLaunchResultForTest(c Command, e hostruntime.TransitionResumeExecution, g executiongrant.Grant) hostruntime.TransitionResumeResult {
	ev := c.CheckpointTransition.Evidence
	status := runtimeReport(c, "running", true).Status
	status.StartedAt = g.Payload.IssuedAt
	status.ProfileSHA256 = c.CheckpointTransition.ProfileSHA256
	shape := c.Template.EffectiveRuntimeProfile()
	status.RuntimeProfile = &shape
	status.RuntimeProfileSHA256 = shape.SHA256()
	status.GuestBootID = c.CheckpointTransition.Manifest.Source.GuestBootID
	status.Evidence.GuestBootID = status.GuestBootID
	return hostruntime.TransitionResumeResult{Version: 1, ExecutionSHA256: e.SHA256(), Command: *c.CheckpointTransition, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: ev.Target.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: time.Now().UTC()}
}

// TestNodeMaintenancePlanTransitionStopObservationCleanup drives a helper
// transition from admission through launch, an ordinary stop, the protected
// ownership observation and final cleanup. At each step the plan offers only
// the transition route whose precondition the durable state meets: never
// collection or cleanup while the transitioned runtime may still run.
func TestNodeMaintenancePlanTransitionStopObservationCleanup(t *testing.T) {
	s, db, ctx, cert, r := terminalTransitionFixture(t)
	c := r.Command

	// Admitted but not launched: the checkpoint is "transitioning", an
	// in-flight operation. The plan only waits.
	p, err := s.NodeMaintenancePlan(ctx, "admin", c.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if m := planMachine(t, p, c.MachineID); m.Transition != nil || !slices.Equal(m.Choices, []string{ChoiceWait}) || !slices.Equal(m.Refusals, []string{RefuseCheckpointInProgress}) || !m.BlocksUpgrade {
		t.Fatalf("in-flight transition admission: %+v", m)
	}

	launched, g := launchTransitionForTest(t, s, ctx, cert, r)
	// The transitioned runtime is the machine's current runtime: ordinary
	// same-host suspension or stop, never collection or cleanup.
	expectTransitionPlan(t, s, ctx, c.NodeID, c.MachineID, r.CheckpointID, "", true, false, []string{ChoiceSuspendSameHost, ChoiceStop, ChoiceWait})
	if _, _, err = s.requestTransitionCollect(ctx, "admin", execProject, r.CheckpointID, "collect-live"); err == nil {
		t.Fatal("collection admitted for a live transitioned runtime")
	}
	if _, _, err = s.requestTransitionCleanup(ctx, "admin", execProject, c.MachineID, "cleanup-live"); err == nil {
		t.Fatal("cleanup admitted for a live transitioned runtime")
	}

	stop, _, err := s.Stop(ctx, "admin", execProject, c.MachineID, "stop-transition")
	if err != nil {
		t.Fatal("stop transitioned runtime", err)
	}
	if _, err = s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal("stop authority", err)
	}
	stopped := launched.Status
	stopped.State = "stopped"
	stoppedAt := time.Now().UTC()
	stopped.StoppedAt = &stoppedAt
	stopped.Evidence.CleanupVerified = true
	if _, _, err = s.ObserveRuntime(ctx, cert, RuntimeObservation{ReportKey: strings.Repeat("e", 32), OperationID: c.OperationID, CommandSHA256: c.SHA256(), ObservedAt: stoppedAt, Status: stopped}); err != nil {
		t.Fatal("stopped observation", err)
	}
	if _, _, err = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped}); err != nil {
		t.Fatal("stop receipt", err)
	}
	// Stopped, but no accepted record binds the exit yet: only the
	// read-only protected observation. Cleanup admission agrees.
	expectTransitionPlan(t, s, ctx, c.NodeID, c.MachineID, r.CheckpointID, "", true, false, []string{ChoiceTransitionObservation, ChoiceWait})
	if _, _, err = s.requestTransitionCleanup(ctx, "admin", execProject, c.MachineID, "cleanup-unproven"); err == nil {
		t.Fatal("cleanup admitted without an accepted exit record")
	}

	observedRequest, _, err := s.requestTransitionOwnershipObservation(ctx, "admin", execProject, r.CheckpointID)
	if err != nil {
		t.Fatal("observation request", err)
	}
	r.Result = &launched
	owner := transitionExpectedOwner(r)
	exit := checkpoint.ExitProof{Runtime: launched.Runtime, ReceiptSHA256: strings.Repeat("f", 64), ExitedAt: stoppedAt}
	owner.ResumeExit = &exit
	owner.Revision++
	owner.Phase = "transition_exited"
	result := hostruntime.TransitionOwnershipObservationResult{Version: 1, Request: observedRequest, Ownership: owner, ExecutionGrant: g, PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64), ExitProofSHA256: transitionTestHash(exit), ObservedAt: time.Now().UTC()}
	if _, err = s.completeTransitionOwnershipObservation(ctx, cert, result); err != nil {
		t.Fatal("observation completion", err)
	}
	// The accepted observation proves the exit and the machine's current
	// operation is still the transition: cleanup is the release.
	expectTransitionPlan(t, s, ctx, c.NodeID, c.MachineID, r.CheckpointID, TransitionExitOwnershipObservation, true, false, []string{ChoiceTransitionCleanup, ChoiceWait})

	completeTransitionCleanupTest(t, s, db, ctx, cert, r)
	expectNoTransitionPlan(t, s, ctx, c.NodeID, c.MachineID)
}
