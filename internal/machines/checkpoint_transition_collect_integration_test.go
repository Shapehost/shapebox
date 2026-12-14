//go:build integration

package machines

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestTransitionCollectionPreservesSuccessorAllocations(t *testing.T) {
	t.Run("suspended", func(t *testing.T) { testTransitionCollection(t, false, false) })
	t.Run("running", func(t *testing.T) { testTransitionCollection(t, true, false) })
	// An accepted ownership observation after the successor suspension
	// changes which exit record cleanup would consume, but collection stays
	// admissible and is still the release the plan offers (#649 review).
	t.Run("suspended observed", func(t *testing.T) { testTransitionCollection(t, false, true) })
}
func TestTransitionCollectionCommitFailure(t *testing.T) {
	runTransitionCollection(t, false, false, "collect")
}

func TestTransitionCleanupCommitFailure(t *testing.T) {
	runTransitionCollection(t, false, false, "cleanup")
}

func testTransitionCollection(t *testing.T, running, observed bool) {
	runTransitionCollection(t, running, observed, "")
}

func runTransitionCollection(t *testing.T, running, observed bool, fault string) {
	s, db, ctx, cert, r := terminalTransitionFixture(t, false, true, true)
	c := r.Command
	var retirementID string
	if err := db.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_resume_retirements WHERE checkpoint_id=$1`, r.CheckpointID).Scan(&retirementID); err != nil {
		t.Fatal(err)
	}
	d, _, err := s.requestTransitionPredecessorDisposal(ctx, "admin", execProject, c.MachineID, "old-copy", retirementID)
	if err != nil {
		t.Fatal(err)
	}
	dq, _, err := s.prepareTransitionPredecessorDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	dp := hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: d.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: dq.IssuedAt, ExpiresAt: dq.ExpiresAt}
	if _, err = s.authorizeTransitionPredecessorDisposal(ctx, cert, hostruntime.TransitionPredecessorDisposalExecution{Command: d.Command, Preparation: dp}); err != nil {
		t.Fatal(err)
	}
	dr := hostruntime.TransitionPredecessorDisposalResult{Version: 1, Command: d.Command, Preparation: dp, QuarantineSHA256: d.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: d.Command.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
	if _, _, err = s.completeTransitionPredecessorDisposal(ctx, cert, dr); err != nil {
		t.Fatal(err)
	}
	q, _, err := s.prepareTransitionResume(ctx, cert, r.CheckpointID, c.SHA256())
	if err != nil {
		t.Fatal("launch prepare", err)
	}
	ev := c.CheckpointTransition.Evidence
	p := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	e := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p}
	g, err := s.authorizeTransitionResume(ctx, cert, e)
	if err != nil {
		t.Fatal(err)
	}
	status := runtimeReport(c, "running", true).Status
	status.StartedAt = g.Payload.IssuedAt
	status.ProfileSHA256 = c.CheckpointTransition.ProfileSHA256
	shape := c.Template.EffectiveRuntimeProfile()
	status.RuntimeProfile = &shape
	status.RuntimeProfileSHA256 = shape.SHA256()
	status.GuestBootID = c.CheckpointTransition.Manifest.Source.GuestBootID
	status.Evidence.GuestBootID = status.GuestBootID
	launched := hostruntime.TransitionResumeResult{Version: 1, ExecutionSHA256: e.SHA256(), Command: *c.CheckpointTransition, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: ev.Target.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: time.Now().UTC()}
	if _, _, err = s.completeTransitionResume(ctx, cert, launched); err != nil {
		t.Fatal("launch completion", err)
	}
	// OPS-11: a live transitioned runtime is offered ordinary same-host
	// suspension or stop, never collection.
	expectTransitionPlan(t, s, ctx, c.NodeID, c.MachineID, r.CheckpointID, "", true, false, []string{ChoiceSuspendSameHost, ChoiceStop, ChoiceWait})

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1`, c.Template.ArtifactPolicyID); err != nil {
		t.Fatal(err)
	}
	if _, err = execRuntime(ctx, tx, execProject, c.MachineID, ""); err == nil {
		t.Fatal("revoked target policy still eligible")
	}
	tx.Rollback()
	for _, policy := range []string{c.CheckpointTransition.Manifest.Source.ArtifactPolicyID, strings.Repeat("0", 32)} {
		raw, _ := json.Marshal(c)
		var changed Command
		json.Unmarshal(raw, &changed)
		changed.Template.ArtifactPolicyID = policy
		changed.CheckpointTransition.TargetArtifactPolicyID = policy
		changed.CheckpointTransition.MachineCommandSHA256 = changed.MachineCommandPreimageSHA256()
		if !changed.Valid() {
			t.Fatal("self-consistent substitution fixture")
		}
		check, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = runtimeArtifactPolicy(ctx, check, changed)
		check.Rollback()
		if err == nil {
			t.Fatal("unaccepted target policy substituted")
		}
	}
	successor, _, err := s.Suspend(ctx, "admin", execProject, c.MachineID, "successor")
	if err != nil {
		t.Fatal("successor suspend", err)
	}
	discovery := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: successor.Discovery, RequestSHA256: successor.Discovery.SHA256(), Compatibility: ev.Target.Compatibility, ProfileSHA256: status.ProfileSHA256, GuestBootID: status.GuestBootID, ObservedAt: successor.Discovery.IssuedAt}
	successor, _, err = s.CompleteCheckpointDiscovery(ctx, cert, discovery)
	if err != nil {
		t.Fatal("successor discovery", err)
	}
	sc := *successor.SuspendCommand
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: successor.ID, Source: sc.ManifestSource(), Compatibility: ev.Target.Compatibility, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: c.CheckpointTransition.Manifest.Artifacts}
	if _, err = s.AuthorizeSuspend(ctx, cert, successor.ID, sc.SHA256()); err != nil {
		t.Fatal("successor authorization", err)
	}
	sr := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: launched.Runtime, ReceiptSHA256: strings.Repeat("f", 64), ExitedAt: time.Now().UTC()}, CompletedAt: time.Now().UTC()}
	if _, _, err = s.CompleteSuspend(ctx, cert, sr); err != nil {
		t.Fatal("successor receipt", err)
	}
	// The successor receipt records the transitioned runtime's exit, so
	// collection is offered, and only before any stop.
	// A suspension keeps the transition as the machine's current operation.
	expectTransitionPlan(t, s, ctx, c.NodeID, c.MachineID, r.CheckpointID, TransitionExitSuccessorSuspend, true, true, []string{ChoiceTransitionCollect, ChoiceWait})
	// Plan and admission agree on a refused precondition: with the node
	// generation drifted, collection is neither offered nor admitted.
	if _, err = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('e',64) WHERE id=$1`, c.NodeID); err != nil {
		t.Fatal(err)
	}
	expectTransitionPlan(t, s, ctx, c.NodeID, c.MachineID, r.CheckpointID, TransitionExitSuccessorSuspend, true, false, []string{ChoiceTransitionCleanup, ChoiceWait})
	if _, _, err = s.requestTransitionCollect(ctx, "admin", execProject, r.CheckpointID, "collect-drift"); err == nil {
		t.Fatal("collection admitted on a drifted node generation")
	}
	if _, err = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, c.NodeID, c.NodeGeneration); err != nil {
		t.Fatal(err)
	}
	if !running && !observed {
		expectTransitionCollectParity(t, s, db, ctx, c.NodeID, c.MachineID, r.CheckpointID, successor.ID)
	}
	if observed {
		observedRequest, _, err := s.requestTransitionOwnershipObservation(ctx, "admin", execProject, r.CheckpointID)
		if err != nil {
			t.Fatal("observation request", err)
		}
		withResult := r
		withResult.Result = &launched
		owner := transitionExpectedOwner(withResult)
		exit := sr.SourceExit
		owner.ResumeExit = &exit
		owner.Revision++
		owner.Phase = "transition_exited"
		observation := hostruntime.TransitionOwnershipObservationResult{Version: 1, Request: observedRequest, Ownership: owner, ExecutionGrant: g, PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64), ExitProofSHA256: transitionTestHash(exit), ObservedAt: time.Now().UTC()}
		if _, err = s.completeTransitionOwnershipObservation(ctx, cert, observation); err != nil {
			t.Fatal("observation completion", err)
		}
		// Collection is still admissible, so the plan must not steer the
		// operator to the cleanup that deletes the machine.
		expectTransitionPlan(t, s, ctx, c.NodeID, c.MachineID, r.CheckpointID, TransitionExitOwnershipObservation, true, true, []string{ChoiceTransitionCollect, ChoiceWait})
	}

	var ordinaryResume *hostruntime.ResumeResult
	currentOperation := c.OperationID
	if running {
		next, _, err := s.Resume(ctx, "admin", execProject, c.MachineID, "ordinary-successor")
		if err != nil {
			t.Fatal("ordinary successor resume", err)
		}
		current := *next.ResumeCommand
		if current.Version != 5 || current.CheckpointTransition != nil || current.Template.ArtifactPolicyID != c.Template.ArtifactPolicyID {
			t.Fatal("successor command did not preserve current policy")
		}
		if _, err = s.AuthorizeResume(ctx, cert, next.ID, current.SHA256()); err != nil {
			t.Fatal("ordinary successor authority", err)
		}
		rc := *current.CheckpointResume
		report := runtimeReport(current, "running", true)
		report.Status.StartedAt = rc.IssuedAt
		report.Status.ProfileSHA256 = rc.ProfileSHA256
		report.Status.RuntimeProfile = &shape
		report.Status.RuntimeProfileSHA256 = shape.SHA256()
		report.Status.GuestBootID = rc.Manifest.Source.GuestBootID
		report.Status.Evidence.GuestBootID = report.Status.GuestBootID
		rr := hostruntime.ResumeResult{Version: 1, Command: rc, Status: report.Status, Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: rc.CurrentCompatibility.HostBootID, PID: 200, StartTicks: 2, CgroupDevice: 1, CgroupInode: 4}, CompletedAt: time.Now().UTC()}
		if _, _, err = s.CompleteResume(ctx, cert, rr); err != nil {
			t.Fatal("ordinary successor completion", err)
		}
		check, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = execRuntime(ctx, check, execProject, c.MachineID, "")
		check.Rollback()
		if err != nil {
			t.Fatal("successor current runtime consumer", err)
		}
		ordinaryResume = &rr
		currentOperation = current.OperationID
		expectTransitionPlan(t, s, ctx, c.NodeID, c.MachineID, r.CheckpointID, TransitionExitSuccessorSuspend, false, true, []string{ChoiceTransitionCollect, ChoiceWait})
	}
	if fault == "collect" {
		transitionAdmissionConfirmation(t, ctx, db, s, func(store *Store) (TransitionCollectOperation, bool, error) {
			return store.requestTransitionCollect(ctx, "admin", execProject, r.CheckpointID, "collect")
		})
	}
	collect, _, err := s.requestTransitionCollect(ctx, "admin", execProject, r.CheckpointID, "collect")
	if err != nil {
		t.Fatal("collection admission", err)
	}
	if fault == "collect" {
		transitionDeliveryConfirmation(t, ctx, s, func(store *Store) (hostruntime.TransitionCollectExecution, executiongrant.Grant, error) {
			return store.authorizeTransitionCollect(ctx, cert, collect.Command.OperationID, collect.Command.SHA256())
		})
	}
	execution, _, err := s.authorizeTransitionCollect(ctx, cert, collect.Command.OperationID, collect.Command.SHA256())
	if err != nil {
		t.Fatal("collection authorization", err)
	}
	owner := collect.Command.ExpectedOwnership
	owner.Phase = "transition_retired"
	owner.Revision++
	owner.PriorDisposals = collect.Command.PriorDisposals
	at := time.Now().UTC()
	result := hostruntime.TransitionCollectResult{Version: 1, Command: collect.Command, Collection: checkpoint.TransitionCollectionReceipt{Version: 3, Manifest: collect.Command.Resume.Command.Manifest, Ownership: owner, CollectedAt: at}, ArtifactsRemoved: true, BackingRemoved: true, CompletedAt: at}
	if !execution.AcceptsResult(result) {
		t.Fatal("collection receipt fixture")
	}
	badCollection := result
	badCollection.BackingRemoved = false
	if _, _, err = s.completeTransitionCollect(ctx, cert, badCollection); err == nil {
		t.Fatal("collection credited missing physical backing removal")
	}
	confirmed := checkpointReleaseCommit(t, ctx, s, fault == "collect", result.Command.OperationID, func(store *Store) (TransitionCollectOperation, bool, error) {
		return store.CompleteCheckpointTransitionCollect(ctx, cert, result)
	})
	if !sameCheckpointJSON(confirmed.Result, result) {
		t.Fatal("collection receipt changed")
	}
	if _, replay, err := s.completeTransitionCollect(ctx, cert, result); err != nil || !replay {
		t.Fatal("collection replay", err)
	}
	expectNoTransitionPlan(t, s, ctx, c.NodeID, c.MachineID)
	var kept bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND released_at IS NOT NULL) AND EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$2 AND released_at IS NULL) AND EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$3 AND released_at IS NULL AND disk_released_at IS NULL)`, r.CheckpointID, successor.ID, c.MachineID).Scan(&kept); err != nil || !kept {
		t.Fatal("successor allocation released", err)
	}
	var unchanged bool
	if err = db.QueryRowContext(ctx, `SELECT m.current_operation_id=$2 AND t.artifact_policy_id=$3 FROM machines m JOIN machine_templates t ON t.id=m.template_id WHERE m.id=$1`, c.MachineID, currentOperation, c.CheckpointTransition.Manifest.Source.ArtifactPolicyID).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("collection changed current operation or historical template", err)
	}

	if running {
		stop, _, err := s.Stop(ctx, "admin", execProject, c.MachineID, "stop-successor")
		if err != nil {
			t.Fatal("stop successor", err)
		}
		if _, err = s.AuthorizeStop(ctx, cert, currentOperation, ordinaryResume.Command.SHA256()); err != nil {
			t.Fatal("stop authority", err)
		}
		stopped := ordinaryResume.Status
		stopped.State = "stopped"
		stoppedAt := time.Now().UTC()
		stopped.StoppedAt = &stoppedAt
		stopped.Evidence.CleanupVerified = true
		observation := RuntimeObservation{ReportKey: strings.Repeat("d", 32), OperationID: currentOperation, CommandSHA256: ordinaryResume.Command.SHA256(), ObservedAt: stoppedAt, Status: stopped}
		if _, _, err = s.ObserveRuntime(ctx, cert, observation); err != nil {
			t.Fatal("successor stopped observation", err)
		}
		if _, _, err = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: ordinaryResume.Command.SHA256(), Status: stopped}); err != nil {
			t.Fatal("successor stop receipt", err)
		}
	}
	runTransitionCleanup(t, s, db, ctx, cert, r, fault == "cleanup")
	// The K.3 end state of the M5 success path passes teardown r4's
	// unconditional settled/cancellation checks (PR #516).
	assertR4SettledEndState(t, ctx, db)
}
