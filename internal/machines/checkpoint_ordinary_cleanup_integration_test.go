//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestOrdinaryResumeCleanupReleasesExactSourceChain(t *testing.T) {
	testOrdinarySourceCleanup(t, "")
}
func TestOrdinaryResumeCleanupCommitFailure(t *testing.T) {
	testOrdinarySourceCleanup(t, "commit-failure")
}
func TestOrdinaryResumeCleanupExplicitRepair(t *testing.T) { testOrdinarySourceCleanup(t, "repair") }
func TestOrdinaryResumeCleanupEarlierTerminalSupersedesRepair(t *testing.T) {
	testOrdinarySourceCleanup(t, "earlier")
}

// CKP-18: a receipt completed inside its grant is decided by that receipt even
// when it reaches the CP after the grant expired; replay returns the recorded
// result and a later, different receipt cannot replace it.
func TestOrdinaryResumeCleanupLateReceiptAfterGrantExpiry(t *testing.T) {
	testOrdinarySourceCleanup(t, "late")
}
func testOrdinarySourceCleanup(t *testing.T, mode string) {
	repairing := mode == "repair" || mode == "earlier"
	s, db, _, cert, start, _ := execStoreFixture(t)
	ctx := ordinaryDrainContext(t)
	prior := warmCleanupCycle(t, s, ctx, cert, start, "predecessor")
	var priorRaw []byte
	if err := db.QueryRowContext(ctx, `SELECT resume_receipt FROM machine_checkpoints WHERE resume_operation_id=$1`, prior.OperationID).Scan(&priorRaw); err != nil {
		t.Fatal(err)
	}
	var priorResult hostruntime.ResumeResult
	if err := json.Unmarshal(priorRaw, &priorResult); err != nil {
		t.Fatal(err)
	}
	var retiredID string
	var retiredRelease []byte
	if !repairing {
		target := priorResult.Command.Manifest.CheckpointID
		next, nextReceipt := collectionResumeAttempt(t, s, ctx, cert, prior, "retained-predecessor", &priorResult)
		if _, _, e := s.CompleteResume(ctx, cert, nextReceipt); e != nil {
			t.Fatal(e)
		}
		collected, _, e := s.CollectCheckpoint(ctx, "operator", execProject, target, "retire-old")
		if e != nil {
			t.Fatal(e)
		}
		cc := *collected.CollectCommand
		identity := cc.Resume.Command.ResumeIdentity()
		at := time.Now().UTC()
		owner := checkpoint.Ownership{Version: 1, CheckpointID: target, ManifestSHA256: cc.Target.Manifest.SHA256(), Revision: 5, Phase: "retired", SourceExit: &cc.Target.SourceExit, Resume: &identity, Runtime: &cc.Resume.Runtime, ResumeExit: &cc.Successor.SourceExit}
		result := hostruntime.CheckpointCollectResult{Version: 1, Command: cc, Collection: checkpoint.CollectionReceipt{Version: 1, Manifest: cc.Target.Manifest, Ownership: owner, CollectedAt: at}, CompletedAt: at, ArtifactsRemoved: true, BackingRemoved: true}
		if _, _, e = s.CompleteCheckpointCollect(ctx, cert, result); e != nil {
			t.Fatal(e)
		}
		retiredID = target
		if e = db.QueryRowContext(ctx, `SELECT release_receipt FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, target).Scan(&retiredRelease); e != nil {
			t.Fatal(e)
		}
		prior, priorResult = next, nextReceipt
	}
	current, _ := collectionResumeAttempt(t, s, ctx, cert, prior, "failed-current", &priorResult)
	in := ordinaryRecoveryAdmissionFor(t, db, ctx, current)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	o, _, err := s.RequestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", in)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "before-terminal", o.Command.OperationID, in.RecoveryHelperSHA256); err == nil {
		t.Fatal("admission treated intent as terminal proof")
	}
	time.Sleep(time.Until(o.Command.NotBefore) + 10*time.Millisecond)
	q, _, err := s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	now := q.IssuedAt
	p := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: o.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: o.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: o.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
	e := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: p}
	recoveryGrant, err := s.AuthorizeOrdinaryResumeRecovery(ctx, cert, e)
	if err != nil {
		t.Fatal(err)
	}
	result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: p, ExecutionSHA256: e.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: recoveryGrant.Payload.IssuedAt}
	if _, _, err = s.CompleteOrdinaryResumeRecovery(ctx, cert, result); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		var raw string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_build_object('machine',(SELECT to_jsonb(t) FROM machines t WHERE id=$1),'machine_hold',(SELECT to_jsonb(t) FROM machine_reservations t WHERE machine_id=$1),'predecessor_holds',(SELECT jsonb_agg(to_jsonb(t) ORDER BY checkpoint_id) FROM machine_checkpoint_reservations t WHERE checkpoint_id<>$2),'attempts',(SELECT jsonb_agg(to_jsonb(t) ORDER BY operation_id) FROM checkpoint_resume_attempts t),'original_operation',(SELECT to_jsonb(t) FROM operations t WHERE id=$3),'checkpoint',(SELECT to_jsonb(t) FROM machine_checkpoints t WHERE id=$2))::text`, current.MachineID, o.CheckpointID, current.OperationID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := snapshot()
	if _, _, err = s.DisposeOrdinaryResume(ctx, "operator", execProject, current.MachineID, "not-admin", o.Command.OperationID, in.RecoveryHelperSHA256); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("non-admin disposal", err)
	}
	d, replay, err := s.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "dispose", o.Command.OperationID, in.RecoveryHelperSHA256)
	if err != nil || replay {
		t.Fatal("dispose", err)
	}
	again, replay, err := s.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "dispose", o.Command.OperationID, in.RecoveryHelperSHA256)
	if err != nil || !replay || again.Command.SHA256() != d.Command.SHA256() {
		t.Fatal("admission replay", err)
	}
	if _, _, err = s.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "dispose", o.Command.OperationID, strings.Repeat("a", 64)); !errors.Is(err, ErrConflict) {
		t.Fatal("changed helper reused key", err)
	}
	dq, _, err := s.PrepareOrdinaryResumeDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256())
	if err != nil {
		t.Fatal("prepare disposal", err)
	}

	forged := dq
	forged.Repair = hostruntime.OrdinaryResumeDisposalRepair{Generation: 1, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: strings.Repeat("8", 64)}
	forgedRaw, _ := json.Marshal(forged)
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_disposals SET preparation_request=$2 WHERE operation_id=$1`, d.Command.OperationID, string(forgedRaw)); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.PrepareOrdinaryResumeDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("ordinary route signed unadmitted repair", err)
	}
	originalQ, _ := json.Marshal(dq)
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_disposals SET preparation_request=$2 WHERE operation_id=$1`, d.Command.OperationID, string(originalQ)); err != nil {
		t.Fatal(err)
	}
	at := dq.IssuedAt
	executor := p.Executor
	executor.ObservedAt = at
	dp := hostruntime.OrdinaryResumeDisposalPreparation{Version: 1, CommandSHA256: d.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("b", 64), QuarantineSHA256: strings.Repeat("c", 64), Executor: executor, RootBytes: o.Command.Prepared.RootSize, DataBytes: o.Command.Prepared.DataSize, PreparedAt: at, ExpiresAt: dq.ExpiresAt}
	de := hostruntime.OrdinaryResumeDisposalExecution{Command: d.Command, Preparation: dp}
	dr := hostruntime.OrdinaryResumeDisposalResult{Version: 1, Command: d.Command, Preparation: dp, ExecutionSHA256: de.SHA256(), TerminalFenceSHA256: o.Command.FenceSHA256(), QuarantineSHA256: dp.QuarantineSHA256, ObjectsRemoved: true, SourcePayloadPreserved: true, CheckpointPayloadPreserved: true, RemovedRootBytes: dp.RootBytes, RemovedDataBytes: dp.DataBytes, ReleasedCopyDiskMiB: d.CopyDiskMiB, CompletedAt: at}
	if !dr.ValidFor(d.Command) {
		t.Fatal("invalid disposal fixture")
	}
	if _, _, err = s.CompleteOrdinaryResumeDisposal(ctx, cert, dr); !errors.Is(err, ErrConflict) {
		t.Fatal("unissued disposal accepted", err)
	}
	grant, err := s.AuthorizeOrdinaryResumeDisposal(ctx, cert, de)
	if err != nil {
		t.Fatal("authorize disposal", err)
	}
	if snapshot() != before {
		t.Fatal("disposal authority changed original history or holds")
	}
	var held int64
	if err = db.QueryRowContext(ctx, `SELECT disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, o.CheckpointID).Scan(&held); err != nil || held != 3*d.CopyDiskMiB {
		t.Fatal("hold released before evidence", held, err)
	}
	dr.CompletedAt = grant.Payload.IssuedAt.Add(-time.Nanosecond)
	if _, _, err = s.CompleteOrdinaryResumeDisposal(ctx, cert, dr); !errors.Is(err, ErrConflict) {
		t.Fatal("result outside issued interval", err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id='admin'`, execProject); err != nil {
		t.Fatal(err)
	}
	if _, err = s.AuthorizeOrdinaryResumeDisposal(ctx, cert, de); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked new work", err)
	}
	dr.CompletedAt = grant.Payload.IssuedAt
	if _, replay, err = s.CompleteOrdinaryResumeDisposal(ctx, cert, dr); err != nil || replay {
		t.Fatal("terminal disposal after revocation", err)
	}
	if _, replay, err = s.CompleteOrdinaryResumeDisposal(ctx, cert, dr); err != nil || !replay {
		t.Fatal("lost disposal ack", err)
	}
	if snapshot() != before {
		t.Fatal("disposal changed predecessor/machine/original state")
	}
	if err = db.QueryRowContext(ctx, `SELECT disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, o.CheckpointID).Scan(&held); err != nil || held != 2*d.CopyDiskMiB {
		t.Fatal("wrong exact copy release", held, err)
	}
	var count int
	var receipt []byte
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$1`, current.OperationID).Scan(&count); err != nil || count != 1 {
		t.Fatal("copy accounting count", count, err)
	}
	if err = db.QueryRowContext(ctx, `SELECT receipt FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$1`, current.OperationID).Scan(&receipt); err != nil {
		t.Fatal(err)
	}
	var accepted hostruntime.OrdinaryResumeDisposalResult
	if json.Unmarshal(receipt, &accepted) != nil || accepted.SHA256() != dr.SHA256() {
		t.Fatal("missing exact accounting proof")
	}
	if _, _, err = s.PrepareOrdinaryResumeDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("terminal disposal reauthorized", err)
	}

	// Disposal alone left every source allocation held. Cleanup is separate.
	if _, err = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=disk_mib-1 WHERE checkpoint_id=$1`, o.CheckpointID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.CleanupOrdinaryResume(ctx, "admin", execProject, current.MachineID, "wrong-hold", d.Command.OperationID, in.RecoveryHelperSHA256); !errors.Is(err, ErrConflict) {
		t.Fatal("changed current allocation admitted", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=disk_mib+1 WHERE checkpoint_id=$1`, o.CheckpointID); err != nil {
		t.Fatal(err)
	}
	admit := func(store *Store) (OrdinaryResumeCleanupOperation, bool, error) {
		return store.CleanupOrdinaryResume(ctx, "admin", execProject, current.MachineID, "cleanup", d.Command.OperationID, in.RecoveryHelperSHA256)
	}
	if mode == "commit-failure" {
		ordinaryAdmissionConfirmation(t, ctx, s, db, "machine.checkpoint.ordinary-resume-cleanup", admit)
	}
	cleanup, replayed, err := admit(s)
	if err != nil || replayed != (mode == "commit-failure") {
		t.Fatal("cleanup admission", err)
	}
	// Initial and repair executions share one bounded grant history.
	checkSelection := func(repairID string) {
		t.Helper()
		for _, commit := range []bool{false, true} {
			fault := unconfirmedRelease(t, ctx, s, commit)
			if repairID == "" {
				got, err := fault.NextOrdinaryResumeCleanup(ctx, cert, cleanup.Command.OperationID, cleanup.Command.SHA256())
				if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
					t.Errorf("commit=%v cleanup selection: %v", commit, err)
				}
			} else {
				got, err := fault.NextOrdinaryCleanupRepair(ctx, cert, repairID, cleanup.Command.SHA256())
				if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
					t.Errorf("commit=%v repair selection: %v", commit, err)
				}
			}
		}
	}
	checkPreparation := func(repairID string) {
		t.Helper()
		checkSelection(repairID)
		for _, commit := range []bool{false, true, true} {
			fault := unconfirmedRelease(t, ctx, s, commit)
			prepare, id, query := fault.PrepareOrdinaryResumeCleanup, cleanup.Command.OperationID, `SELECT preparation_request IS NOT NULL FROM checkpoint_ordinary_resume_cleanups WHERE operation_id=$1`
			if repairID != "" {
				prepare, id, query = fault.PrepareOrdinaryCleanupRepair, repairID, `SELECT preparation_request IS NOT NULL FROM checkpoint_ordinary_cleanup_repairs WHERE repair_id=$1`
			}
			req, g, err := prepare(ctx, cert, id, cleanup.Command.SHA256())
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(req).IsZero() || !reflect.ValueOf(g).IsZero() {
				t.Errorf("commit=%v unconfirmed preparation: %v", commit, err)
			}
			var stored bool
			if err = db.QueryRowContext(ctx, query, id).Scan(&stored); err != nil || stored != commit {
				t.Fatal("preparation", stored, err)
			}
		}
	}
	checkAuthorization := func(input hostruntime.OrdinaryResumeCleanupExecution) executiongrant.Grant {
		t.Helper()
		var issued executiongrant.Grant
		for _, commit := range []bool{false, true, true} {
			fault := unconfirmedRelease(t, ctx, s, commit)
			authorize := fault.AuthorizeOrdinaryResumeCleanup
			if !input.Preparation.Repair.IsZero() {
				authorize = fault.AuthorizeOrdinaryCleanupRepair
			}
			g, err := authorize(ctx, cert, input)
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(g).IsZero() {
				t.Errorf("commit=%v unconfirmed authorization: %v", commit, err)
			}
			var count int
			var raw []byte
			err = db.QueryRowContext(ctx, `SELECT count(*),(SELECT grant_body FROM checkpoint_ordinary_cleanup_grants WHERE operation_id=$1 AND execution_sha256=$2 ORDER BY sequence LIMIT 1) FROM checkpoint_ordinary_cleanup_grants WHERE operation_id=$1 AND execution_sha256=$2`, cleanup.Command.OperationID, input.SHA256()).Scan(&count, &raw)
			if err != nil || count > 1 || (count == 1) != commit {
				t.Errorf("commit=%v grant count=%d err=%v", commit, count, err)
			}
			if commit && json.Unmarshal(raw, &issued) != nil {
				t.Fatal("missing recorded grant")
			}
		}
		return issued
	}
	if mode == "repair" {
		checkPreparation("")
	}
	cq, _, err := s.PrepareOrdinaryResumeCleanup(ctx, cert, cleanup.Command.OperationID, cleanup.Command.SHA256())
	if err != nil {
		t.Fatal("cleanup prepare", err)
	}
	cx := executor
	cx.HelperSHA256 = cleanup.Command.HelperSHA256
	cx.ObservedAt = cq.IssuedAt
	cp := hostruntime.OrdinaryResumeCleanupPreparation{Version: 1, CommandSHA256: cleanup.Command.SHA256(), RequestSHA256: cq.SHA256(), SessionID: strings.Repeat("bc", 16), PlanSHA256: strings.Repeat("d", 64), RemainingInventorySHA256: strings.Repeat("e", 64), Executor: cx, Amounts: cleanup.Amounts, PreparedAt: cq.IssuedAt, ExpiresAt: cq.ExpiresAt}
	if mode == "late" {
		// A short preparation bounds the single execution grant, so the
		// receipt below is delivered after that grant expired.
		var dbNow time.Time
		if err = db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
			t.Fatal(err)
		}
		cp.ExpiresAt = dbNow.UTC().Add(1500 * time.Millisecond)
	}
	ce := hostruntime.OrdinaryResumeCleanupExecution{Command: cleanup.Command, Preparation: cp}
	var issued executiongrant.Grant
	if mode == "repair" {
		issued = checkAuthorization(ce)
	}
	cg, err := s.AuthorizeOrdinaryResumeCleanup(ctx, cert, ce)
	if err != nil {
		t.Fatal("cleanup authorize", err)
	}
	if mode == "repair" && cg.Signature != issued.Signature {
		t.Errorf("confirmed retry replaced initial grant")
	}
	cr := hostruntime.OrdinaryResumeCleanupResult{Version: 1, Command: cleanup.Command, Preparation: cp, ExecutionSHA256: ce.SHA256(), PlanSHA256: cp.PlanSHA256, ChainSHA256: cleanup.Command.ChainSHA256, CheckpointArtifactsRemoved: true, SourceCopiesRemoved: true, OriginalOwnerRemoved: true, Removed: cleanup.Amounts, CompletedAt: cg.Payload.IssuedAt}
	if mode == "late" {
		if !cg.Payload.ExpiresAt.Equal(cp.ExpiresAt) {
			t.Fatal("late fixture grant not bounded by preparation", cg.Payload.ExpiresAt, cp.ExpiresAt)
		}
		// Completed 1 ns before the grant expired, like the 24.8 ms margin in
		// the retained d03 report.
		cr.CompletedAt = cg.Payload.ExpiresAt.Add(-time.Nanosecond)
	}
	var repair OrdinaryCleanupRepairOperation
	var repairedExecution hostruntime.OrdinaryResumeCleanupExecution
	if repairing {
		admit := func(store *Store) (OrdinaryCleanupRepairOperation, bool, error) {
			return store.RepairOrdinaryResumeCleanup(ctx, "admin", execProject, current.MachineID, "cleanup-repair", OrdinaryCleanupRepairAdmission{CleanupOperationID: cleanup.Command.OperationID, PriorExecutionSHA256: ce.SHA256()})
		}
		if mode == "repair" {
			initial := auditCount(t, ctx, db)
			for _, commit := range []bool{false, true, true} {
				got, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
				if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
					t.Errorf("commit=%v unconfirmed admission replay=%v err=%v", commit, replay, err)
				}
				var count int
				err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_cleanup_repairs WHERE cleanup_operation_id=$1`, cleanup.Command.OperationID).Scan(&count)
				if err != nil || count > 1 || (count == 1) != commit || auditCount(t, ctx, db) != initial+count {
					t.Fatal("repair count", count, err)
				}
			}
		}
		repair, replayed, err = admit(s)
		if err != nil || replayed != (mode == "repair") {
			t.Fatal("repair admission", replayed, err)
		}
		if mode == "repair" {
			checkPreparation(repair.Repair.OperationID)
		}
		rq, _, e := s.PrepareOrdinaryCleanupRepair(ctx, cert, repair.Repair.OperationID, cleanup.Command.SHA256())
		if e != nil {
			t.Fatal("cleanup repair prepare", e)
		}
		rp := cp
		rp.Repair = rq.Repair
		rp.RequestSHA256 = rq.SHA256()
		rp.PreparedAt = rq.IssuedAt
		rp.Executor.ObservedAt = rq.IssuedAt
		rp.ExpiresAt = rq.ExpiresAt
		repairedExecution = hostruntime.OrdinaryResumeCleanupExecution{Command: cleanup.Command, Preparation: rp}
		if mode == "repair" {
			issued = checkAuthorization(repairedExecution)
		}
		rg, e := s.AuthorizeOrdinaryCleanupRepair(ctx, cert, repairedExecution)
		if e != nil || rg.Payload.OperationID != repair.Repair.OperationID {
			t.Fatal("cleanup repair authority", e)
		}
		if _, _, e = s.PrepareOrdinaryResumeCleanup(ctx, cert, cleanup.Command.OperationID, cleanup.Command.SHA256()); !errors.Is(e, ErrConflict) {
			t.Fatal("old initial cleanup grant crossed repair", e)
		}
		if mode == "repair" && rg.Signature != issued.Signature {
			t.Errorf("confirmed retry replaced repair grant")
		}
		if mode == "repair" {
			cr.Preparation = rp
			cr.ExecutionSHA256 = repairedExecution.SHA256()
			cr.CompletedAt = rg.Payload.IssuedAt
		}
	}
	bad := cr
	bad.SourceCopiesRemoved = false
	if _, _, err = s.CompleteOrdinaryResumeCleanup(ctx, cert, bad); err == nil {
		t.Fatal("missing source proof released holds")
	}
	var released bool
	if err = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&released); err != nil || released {
		t.Fatal("machine released before cleanup", err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id='admin'`, execProject); err != nil {
		t.Fatal(err)
	}
	if !repairing {
		_, err = s.AuthorizeOrdinaryResumeCleanup(ctx, cert, ce)
	} else {
		_, err = s.AuthorizeOrdinaryCleanupRepair(ctx, cert, repairedExecution)
	}
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked new cleanup", err)
	}

	if mode == "late" {
		for {
			var expired bool
			if err = db.QueryRowContext(ctx, `SELECT clock_timestamp() > $1`, cg.Payload.ExpiresAt).Scan(&expired); err != nil {
				t.Fatal(err)
			}
			if expired {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		atDeadline := cr
		atDeadline.CompletedAt = cg.Payload.ExpiresAt
		if _, _, err = s.CompleteOrdinaryResumeCleanup(ctx, cert, atDeadline); err == nil {
			t.Fatal("receipt stamped at grant expiry accepted")
		}
	}

	confirmed := checkpointReleaseCommit(t, ctx, s, mode == "commit-failure", cr.Command.OperationID, func(store *Store) (hostruntime.OrdinaryResumeCleanupResult, bool, error) {
		return store.CompleteOrdinaryResumeCleanup(ctx, cert, cr)
	})
	if mode == "repair" {
		checkSelection("")
		checkSelection(repair.Repair.OperationID)
		var total int
		if err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_cleanup_grants WHERE operation_id=$1`, cleanup.Command.OperationID).Scan(&total); err != nil || total != 2 {
			t.Fatal("grant history", total, err)
		}
	}
	if confirmed.SHA256() != cr.SHA256() {
		t.Fatal("cleanup receipt after revocation changed")
	}
	if _, replayed, err = s.CompleteOrdinaryResumeCleanup(ctx, cert, cr); err != nil || !replayed {
		t.Fatal("cleanup lost ack", err)
	}
	if mode == "late" {
		late := cr
		late.CompletedAt = cg.Payload.IssuedAt
		if got, _, e := s.CompleteOrdinaryResumeCleanup(ctx, cert, late); !errors.Is(e, ErrConflict) || got.SHA256() == late.SHA256() {
			t.Fatal("late different receipt replaced durable result", e)
		}
		var stored []byte
		if err = db.QueryRowContext(ctx, `SELECT result FROM checkpoint_ordinary_resume_cleanups WHERE operation_id=$1`, cleanup.Command.OperationID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		var recorded hostruntime.OrdinaryResumeCleanupResult
		if err = json.Unmarshal(stored, &recorded); err != nil || recorded.SHA256() != cr.SHA256() {
			t.Fatal("durable cleanup result changed", err)
		}
	}
	if err = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL AND compute_released_at IS NOT NULL AND disk_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&released); err != nil || !released {
		t.Fatal("machine exact final release", err)
	}
	var remaining int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=$1 AND h.released_at IS NULL`, current.MachineID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("checkpoint holds retained after proof", remaining, err)
	}
	if retiredID != "" {
		var unchanged []byte
		if err = db.QueryRowContext(ctx, `SELECT release_receipt FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, retiredID).Scan(&unchanged); err != nil || string(unchanged) != string(retiredRelease) {
			t.Fatal("historical collected allocation released twice", err)
		}
	}
	var desired, observed string
	if err = db.QueryRowContext(ctx, `SELECT desired_state,observed_state FROM machines WHERE id=$1`, current.MachineID).Scan(&desired, &observed); err != nil || desired != "deleted" || observed != "deleted" {
		t.Fatal("cleanup final state", desired, observed, err)
	}
	if repairing {
		var outcome, status string
		if err = db.QueryRowContext(ctx, `SELECT r.outcome,o.status FROM checkpoint_ordinary_cleanup_repairs r JOIN operations o ON o.id=r.repair_id WHERE r.repair_id=$1`, repair.Repair.OperationID).Scan(&outcome, &status); err != nil {
			t.Fatal(err)
		}
		want, op := "completed", "succeeded"
		if mode == "earlier" {
			want, op = "superseded", "canceled"
		}
		if outcome != want || status != op {
			t.Fatal("cleanup repair terminal precedence", outcome, status)
		}
	}
	if _, _, err = s.PrepareOrdinaryResumeCleanup(ctx, cert, cleanup.Command.OperationID, cleanup.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("completed cleanup reauthorized", err)
	}
}
