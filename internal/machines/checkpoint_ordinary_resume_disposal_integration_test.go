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

func TestOrdinaryResumeDisposalReleasesOnlyFailedCopy(t *testing.T) {
	testOrdinaryResumeDisposal(t, false)
}

func TestOrdinaryResumeDisposalCommitFailure(t *testing.T) {
	testOrdinaryResumeDisposal(t, true)
}

func testOrdinaryResumeDisposal(t *testing.T, inject bool) {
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
	now := time.Now().UTC()
	p := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: o.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: o.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: o.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
	e := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: p}
	if _, err = s.AuthorizeOrdinaryResumeRecovery(ctx, cert, e); err != nil {
		t.Fatal(err)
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
	admit := func(store *Store) (OrdinaryResumeDisposalOperation, bool, error) {
		return store.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "dispose", o.Command.OperationID, in.RecoveryHelperSHA256)
	}
	if inject {
		ordinaryAdmissionConfirmation(t, ctx, s, db, "machine.checkpoint.ordinary-resume-dispose", admit)
	}
	d, replay, err := admit(s)
	if err != nil || replay != inject {
		t.Fatal("dispose", err)
	}
	again, replay, err := s.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "dispose", o.Command.OperationID, in.RecoveryHelperSHA256)
	if err != nil || !replay || again.Command.SHA256() != d.Command.SHA256() {
		t.Fatal("admission replay", err)
	}
	if _, _, err = s.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "dispose", o.Command.OperationID, strings.Repeat("a", 64)); !errors.Is(err, ErrConflict) {
		t.Fatal("changed helper reused key", err)
	}
	checkSelection := func(completed bool) {
		t.Helper()
		for _, commit := range []bool{false, true} {
			got, err := unconfirmedRelease(t, ctx, s, commit).NextOrdinaryResumeDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256())
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
				t.Errorf("commit=%v completed=%v unconfirmed selection: %v", commit, completed, err)
			}
		}
		got, err := s.NextOrdinaryResumeDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256())
		if err != nil || got.Command.SHA256() != d.Command.SHA256() || (got.Result != nil) != completed {
			t.Fatal("selection retry", err)
		}
	}
	if inject {
		checkSelection(false)
		for _, commit := range []bool{false, true, true} {
			req, g, err := unconfirmedRelease(t, ctx, s, commit).PrepareOrdinaryResumeDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256())
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(req).IsZero() || !reflect.ValueOf(g).IsZero() {
				t.Errorf("commit=%v unconfirmed preparation: %v", commit, err)
			}
			var stored bool
			if err = db.QueryRowContext(ctx, `SELECT preparation_request IS NOT NULL FROM checkpoint_ordinary_resume_disposals WHERE operation_id=$1`, d.Command.OperationID).Scan(&stored); err != nil || stored != commit {
				t.Fatal("stored preparation", stored, err)
			}
		}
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
	at := time.Now().UTC()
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
	var issued executiongrant.Grant
	if inject {
		for _, commit := range []bool{false, true, true} {
			g, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeOrdinaryResumeDisposal(ctx, cert, de)
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(g).IsZero() {
				t.Errorf("commit=%v unconfirmed authorization: %v", commit, err)
			}
			var count int
			var raw []byte
			err = db.QueryRowContext(ctx, `SELECT count(*),(SELECT grant_body FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1 AND sequence=1) FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1`, d.Command.OperationID).Scan(&count, &raw)
			if err != nil || count > 1 || (count == 1) != commit {
				t.Fatalf("commit=%v grant count=%d err=%v", commit, count, err)
			}
			if commit && json.Unmarshal(raw, &issued) != nil {
				t.Fatal("missing recorded grant")
			}
		}
	}
	grant, err := s.AuthorizeOrdinaryResumeDisposal(ctx, cert, de)
	if err != nil {
		t.Fatal("authorize disposal", err)
	}
	if inject && grant.Signature != issued.Signature {
		t.Fatal("confirmed retry replaced grant")
	}
	if err = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), grant, executiongrant.OrdinaryResumeDisposalScope, de.SHA256(), current.NodeID, current.NodeGeneration, d.Command.OperationID, time.Now()); err != nil {
		t.Fatal(err)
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
	dr.CompletedAt = time.Now().UTC()
	confirmed := checkpointReleaseCommit(t, ctx, s, inject, dr.Command.OperationID, func(store *Store) (hostruntime.OrdinaryResumeDisposalResult, bool, error) {
		return store.CompleteOrdinaryResumeDisposal(ctx, cert, dr)
	})
	if inject {
		checkSelection(true)
	}
	if !sameCheckpointJSON(confirmed, dr) {
		t.Fatal("confirmed disposal receipt changed")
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
}
