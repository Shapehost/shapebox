//go:build integration

package machines

import (
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestTransitionAmbiguousExactExpiredAuthorityRetainsHolds(t *testing.T) {
	s, db, ctx, cert, r := terminalTransitionFixture(t)
	c := r.Command
	q, _, err := s.prepareTransitionResume(ctx, cert, r.CheckpointID, c.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	// A short valid preparation interval keeps this expiry-boundary test bounded.
	q.ExpiresAt = time.Now().UTC().Add(150 * time.Millisecond)
	raw, _ := json.Marshal(q)
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_transition_attempts SET preparation_request=$2 WHERE operation_id=$1`, c.OperationID, string(raw)); err != nil {
		t.Fatal(err)
	}
	ev := c.CheckpointTransition.Evidence
	prep := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	execution := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: prep}
	grant, err := s.authorizeTransitionResume(ctx, cert, execution)
	if err != nil {
		t.Fatal(err)
	}
	authority := hostruntime.TransitionExecutionAuthorization{Version: 1, Execution: execution, Grant: grant}
	rc := *c.CheckpointTransition
	prepared := hostruntime.PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: c.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: rc.ProfileSHA256, RuntimeProfileSHA256: rc.Manifest.Resources.SHA256(), NetworkMode: rc.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: rc.CurrentCompatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 999, StartTicks: 2}, Work: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, Jail: hostruntime.ObjectIdentity{Device: 1, Inode: 3}, RootDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 4}, DataDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 5}, Cgroup: hostruntime.ObjectIdentity{Device: 1, Inode: 6}, Namespace: hostruntime.ObjectIdentity{Device: 1, Inode: 7}, RootSize: 4096, DataSize: 4096, PreparedAtUTC: grant.Payload.IssuedAt}
	if _, _, err = s.requestTransitionAmbiguous(ctx, "admin", execProject, c.MachineID, "ambiguous", transitionExpectedOwner(r), authority, prepared); err == nil {
		t.Fatal("live launch authority accepted")
	}
	time.Sleep(time.Until(grant.Payload.ExpiresAt) + time.Millisecond)
	bad := authority
	bad.Grant.Signature = strings.Repeat("a", len(bad.Grant.Signature))
	if _, _, err = s.requestTransitionAmbiguous(ctx, "admin", execProject, c.MachineID, "bad", transitionExpectedOwner(r), bad, prepared); err == nil {
		t.Fatal("forged launch authority accepted")
	}
	op, replay, err := s.requestTransitionAmbiguous(ctx, "admin", execProject, c.MachineID, "ambiguous", transitionExpectedOwner(r), authority, prepared)
	if err != nil || replay {
		t.Fatal("request", err)
	}
	aq, _, err := s.prepareTransitionAmbiguous(ctx, cert, op.Command.OperationID, op.Command.SHA256())
	if err != nil {
		t.Fatal("prepare", err)
	}
	ap := hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: aq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: aq.IssuedAt, ExpiresAt: aq.ExpiresAt}
	ae := hostruntime.TransitionAmbiguousExecution{Command: op.Command, Preparation: ap}
	if _, err = s.authorizeTransitionAmbiguous(ctx, cert, ae); err != nil {
		t.Fatal("authorize", err)
	}
	pin, _ := prepared.SHA256()
	at := time.Now().UTC()
	result := hostruntime.TransitionAmbiguousResult{Version: 1, Command: op.Command, Preparation: ap, Absence: hostruntime.TransitionAmbiguousAbsence{Version: 1, CommandSHA256: op.Command.SHA256(), PreparedSHA256: pin, Cgroup: prepared.Cgroup, Helper: prepared.Helper, HelperAbsent: true, CgroupSubtreeEmpty: true, OwnedProcessesAbsent: true, ProcessInventorySHA256: strings.Repeat("4", 64), ResourceInventorySHA256: strings.Repeat("5", 64), ObservedAt: at}, QuarantineSHA256: strings.Repeat("9", 64), CompletedAt: at}
	if _, _, err = s.completeTransitionAmbiguous(ctx, cert, result); err != nil {
		t.Fatal("complete", err)
	}
	if _, replay, err = s.completeTransitionAmbiguous(ctx, cert, result); err != nil || !replay {
		t.Fatal("replay", err)
	}
	var held bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL AND disk_released_at IS NULL AND released_at IS NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$2)`, c.MachineID, c.OperationID).Scan(&held); err != nil || !held {
		t.Fatal("ambiguous observation released physical debt", err)
	}
	disposal, _, err := s.requestTransitionAmbiguousDisposal(ctx, "admin", execProject, c.MachineID, "dispose", op.Command.OperationID)
	if err != nil {
		t.Fatal("disposal request", err)
	}
	dq, _, err := s.prepareTransitionAmbiguousDisposal(ctx, cert, disposal.Command.OperationID, disposal.Command.SHA256())
	if err != nil {
		t.Fatal("disposal preparation", err)
	}
	dp := hostruntime.TransitionAmbiguousDisposalPreparation{Version: 1, CommandSHA256: disposal.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("6", 32), InventorySHA256: strings.Repeat("5", 64), PreparedAt: dq.IssuedAt, ExpiresAt: dq.ExpiresAt}
	de := hostruntime.TransitionAmbiguousDisposalExecution{Command: disposal.Command, Preparation: dp}
	if _, err = s.authorizeTransitionAmbiguousDisposal(ctx, cert, de); err != nil {
		t.Fatal("disposal authorize", err)
	}
	dr := hostruntime.TransitionAmbiguousDisposalResult{Version: 1, Command: disposal.Command, Preparation: dp, QuarantineSHA256: result.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: disposal.Command.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
	if _, _, err = s.completeTransitionAmbiguousDisposal(ctx, cert, dr); err == nil {
		t.Fatal("missing resource drain accepted")
	}
	dr.Drain = hostruntime.TransitionAmbiguousDrain{Version: 1, CommandSHA256: disposal.Command.SHA256(), PreparedSHA256: pin, RetirementSHA256: result.SHA256(), DrainedAt: dr.CompletedAt}
	if !dr.ValidFor(disposal.Command) {
		t.Fatal("disposal fixture")
	}
	if _, _, err = s.completeTransitionAmbiguousDisposal(ctx, cert, dr); err != nil {
		t.Fatal("physical disposal", err)
	}
	if _, replay, err = s.completeTransitionAmbiguousDisposal(ctx, cert, dr); err != nil || !replay {
		t.Fatal("physical disposal replay", err)
	}
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NOT NULL AND disk_released_at IS NULL AND released_at IS NULL) AND (SELECT count(*) FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$2)=1`, c.MachineID, c.OperationID).Scan(&held); err != nil || !held {
		t.Fatal("ambiguous disposal allocation boundary", err)
	}

	completeTransitionCleanupTest(t, s, db, ctx, cert, r)

}
