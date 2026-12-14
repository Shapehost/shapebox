//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestOrdinaryDisposalExplicitRepairSkipsUndeliveredGeneration(t *testing.T) {
	testOrdinaryDisposalRepair(t, false)
}
func TestOrdinaryDisposalPriorTerminalWinsAfterRepair(t *testing.T) {
	testOrdinaryDisposalRepair(t, true)
}
func testOrdinaryDisposalRepair(t *testing.T, priorWins bool) {
	s, db, ctx, cert, current, _, in := ordinaryRecoveryFixture(t)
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
	// Synthetic helper observations use the issued database interval; the Mac
	// and PostgreSQL clocks need not agree to sub-millisecond precision.
	now := q.IssuedAt
	p := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: o.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: o.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: o.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
	e := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: p}
	if _, err = s.AuthorizeOrdinaryResumeRecovery(ctx, cert, e); err != nil {
		t.Fatalf("authorize recovery: %v; command=%t request=%t preparation=%t executor=%t issued=%s notBefore=%s now=%s expires=%s", err, o.Command.Valid(), q.Valid(), p.ValidFor(o.Command), p.Executor.ValidFor(o.Command), o.Command.IssuedAt, o.Command.NotBefore, now, q.ExpiresAt)
	}
	result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: p, ExecutionSHA256: e.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: time.Now().UTC()}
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

	initialExecution, initialGrant := de, grant
	repairInput := OrdinaryDisposalRepairAdmission{DisposalOperationID: d.Command.OperationID, PriorExecutionSHA256: de.SHA256()}
	badInput := repairInput
	badInput.PriorExecutionSHA256 = strings.Repeat("f", 64)
	if _, _, err = s.RepairOrdinaryResumeDisposal(ctx, "admin", execProject, current.MachineID, "unissued", badInput); !errors.Is(err, ErrConflict) {
		t.Fatal("unissued prior execution admitted", err)
	}
	if _, _, err = s.RepairOrdinaryResumeDisposal(ctx, "operator", execProject, current.MachineID, "non-admin", repairInput); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("non-admin repair", err)
	}
	admit := func(store *Store) (OrdinaryDisposalRepairOperation, bool, error) {
		return store.RepairOrdinaryResumeDisposal(ctx, "admin", execProject, current.MachineID, "repair-one", repairInput)
	}
	if !priorWins {
		initial := auditCount(t, ctx, db)
		for _, commit := range []bool{false, true, true} {
			got, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
			if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
				t.Errorf("commit=%v repair replay=%v err=%v", commit, replay, err)
			}
			var n int
			err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_disposal_repairs WHERE disposal_operation_id=$1`, d.Command.OperationID).Scan(&n)
			if err != nil || n > 1 || (n == 1) != commit || auditCount(t, ctx, db) != initial+n {
				t.Fatal("repair count", n, err)
			}
		}
	}
	first, wasReplay, err := admit(s)
	if err != nil || wasReplay == priorWins {
		t.Fatal("repair admission", wasReplay, err)
	}
	firstReplay, replayed, err := s.RepairOrdinaryResumeDisposal(ctx, "admin", execProject, current.MachineID, "repair-one", repairInput)
	if err != nil || !replayed || firstReplay.Repair != first.Repair {
		t.Fatal("repair replay", err)
	}
	if _, _, err = s.PrepareOrdinaryResumeDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("ordinary preparation crossed repair fence", err)
	}
	if !priorWins {
		for _, commit := range []bool{false, true, true} {
			fault := unconfirmedRelease(t, ctx, s, commit)
			got, err := fault.NextOrdinaryDisposalRepair(ctx, cert, first.Repair.OperationID, d.Command.SHA256())
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
				t.Errorf("commit=%v selection: %v", commit, err)
			}
			req, g, err := fault.PrepareOrdinaryDisposalRepair(ctx, cert, first.Repair.OperationID, d.Command.SHA256())
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(req).IsZero() || !reflect.ValueOf(g).IsZero() {
				t.Errorf("commit=%v preparation: %v", commit, err)
			}
			var stored bool
			if err = db.QueryRowContext(ctx, `SELECT preparation_request IS NOT NULL FROM checkpoint_ordinary_disposal_repairs WHERE repair_id=$1`, first.Repair.OperationID).Scan(&stored); err != nil || stored != commit {
				t.Fatal("preparation", stored, err)
			}
		}
	}
	firstQ, _, err := s.PrepareOrdinaryDisposalRepair(ctx, cert, first.Repair.OperationID, d.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	firstP := dp
	firstP.Repair = firstQ.Repair
	firstP.RequestSHA256 = firstQ.SHA256()
	firstP.PreparedAt = firstQ.IssuedAt
	firstP.Executor.ObservedAt = firstP.PreparedAt
	firstP.ExpiresAt = firstQ.ExpiresAt
	firstE := hostruntime.OrdinaryResumeDisposalExecution{Command: d.Command, Preparation: firstP}
	var issued executiongrant.Grant
	if !priorWins {
		for _, commit := range []bool{false, true, true} {
			g, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeOrdinaryDisposalRepair(ctx, cert, firstE)
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(g).IsZero() {
				t.Errorf("commit=%v authorization: %v", commit, err)
			}
			var count int
			var raw []byte
			err = db.QueryRowContext(ctx, `SELECT count(*),(SELECT grant_body FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1 AND sequence=2) FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1 AND execution_sha256=$2`, d.Command.OperationID, firstE.SHA256()).Scan(&count, &raw)
			if err != nil || count > 1 || (count == 1) != commit {
				t.Errorf("commit=%v grant count=%d err=%v", commit, count, err)
			}
			if commit && json.Unmarshal(raw, &issued) != nil {
				t.Fatal("missing recorded grant")
			}
		}
	}
	firstGrant, err := s.AuthorizeOrdinaryDisposalRepair(ctx, cert, firstE)
	if !priorWins && firstGrant.Signature != issued.Signature {
		t.Errorf("confirmed retry replaced grant")
	}
	if err != nil || firstGrant.Payload.OperationID != first.Repair.OperationID {
		t.Fatal("first repair grant", err)
	}
	// Generation one was issued but never delivered. Generation two explicitly
	// refers to the initial execution that the helper may actually have retained.
	second, _, err := s.RepairOrdinaryResumeDisposal(ctx, "admin", execProject, current.MachineID, "repair-two", repairInput)
	if err != nil || second.Repair.Generation != 2 {
		t.Fatal("skipped undelivered generation", err)
	}
	if _, _, err = s.PrepareOrdinaryDisposalRepair(ctx, cert, first.Repair.OperationID, d.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("superseded repair reauthorized", err)
	}
	rq, rg, err := s.PrepareOrdinaryDisposalRepair(ctx, cert, second.Repair.OperationID, d.Command.SHA256())
	if err != nil || rg.Payload.OperationID != second.Repair.OperationID {
		t.Fatal("repair grant identity", err)
	}
	dp.Repair = rq.Repair
	dp.RequestSHA256 = rq.SHA256()
	dp.PreparedAt = rq.IssuedAt
	dp.Executor.ObservedAt = dp.PreparedAt
	dp.ExpiresAt = rq.ExpiresAt
	de = hostruntime.OrdinaryResumeDisposalExecution{Command: d.Command, Preparation: dp}
	grant, err = s.AuthorizeOrdinaryDisposalRepair(ctx, cert, de)
	if err != nil || grant.Payload.OperationID != second.Repair.OperationID {
		t.Fatal("repair execution grant", err)
	}

	// Helper retained generation one; generation two was only issued. The third
	// explicit generation pins the protected first generation rather than the
	// latest CP-issued second generation, and fences further second grants.
	thirdInput := repairInput
	thirdInput.PriorExecutionSHA256 = firstE.SHA256()
	third, _, err := s.RepairOrdinaryResumeDisposal(ctx, "admin", execProject, current.MachineID, "repair-three", thirdInput)
	if err != nil || third.Repair.Generation != 3 {
		t.Fatal("protected earlier repair anchor refused", err)
	}
	if _, err = s.AuthorizeOrdinaryDisposalRepair(ctx, cert, de); !errors.Is(err, ErrConflict) {
		t.Fatal("late second repair authorization", err)
	}
	thirdQ, _, err := s.PrepareOrdinaryDisposalRepair(ctx, cert, third.Repair.OperationID, d.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	dp.Repair = thirdQ.Repair
	dp.RequestSHA256 = thirdQ.SHA256()
	dp.PreparedAt = thirdQ.IssuedAt
	dp.Executor.ObservedAt = dp.PreparedAt
	dp.ExpiresAt = thirdQ.ExpiresAt
	de = hostruntime.OrdinaryResumeDisposalExecution{Command: d.Command, Preparation: dp}
	grant, err = s.AuthorizeOrdinaryDisposalRepair(ctx, cert, de)
	if err != nil || grant.Payload.OperationID != third.Repair.OperationID {
		t.Fatal("third repair grant", err)
	}
	var total int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1`, d.Command.OperationID).Scan(&total); err != nil || total != 4 {
		t.Fatal("grant history", total, err)
	}
	// Repair intentionally permits overlapping issued authority. The protected
	// helper serializes sessions; CP admission is not an old-grant drain.
	if !initialGrant.Payload.ExpiresAt.After(time.Now().UTC()) || !initialExecution.Preparation.ExpiresAt.After(time.Now().UTC()) {
		t.Fatal("fixture did not exercise still-valid earlier disposal authority")
	}
	dr.Preparation = dp
	dr.ExecutionSHA256 = de.SHA256()
	if priorWins {
		dr.Preparation = initialExecution.Preparation
		dr.ExecutionSHA256 = initialExecution.SHA256()
		grant = initialGrant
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
	if _, err = s.AuthorizeOrdinaryDisposalRepair(ctx, cert, de); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked new work", err)
	}
	dr.CompletedAt = time.Now().UTC()
	if _, replay, err = s.CompleteOrdinaryResumeDisposal(ctx, cert, dr); err != nil || replay {
		t.Fatal("terminal disposal after revocation", err)
	}
	if _, replay, err = s.CompleteOrdinaryResumeDisposal(ctx, cert, dr); err != nil || !replay {
		t.Fatal("lost disposal ack", err)
	}
	if snapshot() != before {
		t.Fatal("disposal changed predecessor/machine/original state")
	}
	var firstOutcome, secondOutcome string
	if err = db.QueryRowContext(ctx, `SELECT outcome FROM checkpoint_ordinary_disposal_repairs WHERE repair_id=$1`, first.Repair.OperationID).Scan(&firstOutcome); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRowContext(ctx, `SELECT outcome FROM checkpoint_ordinary_disposal_repairs WHERE repair_id=$1`, second.Repair.OperationID).Scan(&secondOutcome); err != nil {
		t.Fatal(err)
	}
	if firstOutcome != "superseded" || secondOutcome != "superseded" {
		t.Fatal("repair outcomes", firstOutcome, secondOutcome)
	}
	var thirdOutcome string
	wantThird := "completed"
	if priorWins {
		wantThird = "superseded"
	}
	if err = db.QueryRowContext(ctx, `SELECT outcome FROM checkpoint_ordinary_disposal_repairs WHERE repair_id=$1`, third.Repair.OperationID).Scan(&thirdOutcome); err != nil || thirdOutcome != wantThird {
		t.Fatal("third completion", thirdOutcome, err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM checkpoint_ordinary_disposal_repairs WHERE repair_id=$1`, second.Repair.OperationID); err == nil {
		t.Fatal("repair history erased")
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
}
