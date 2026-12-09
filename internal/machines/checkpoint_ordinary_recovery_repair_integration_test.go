//go:build integration

package machines

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func ordinaryRepairCPPreparation(q hostruntime.OrdinaryResumeRecoveryPreparationRequest) hostruntime.OrdinaryResumeRecoveryPreparation {
	now := time.Now().UTC()
	if now.Before(q.IssuedAt) {
		now = q.IssuedAt
	}
	return hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: q.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: q.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
}
func TestOrdinaryRepairExplicitAuthorityAndTerminalReplay(t *testing.T) {
	s, db, _, cert, current, _, input := ordinaryRecoveryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, query := range []string{`INSERT INTO project_memberships(project_id,user_id,role) VALUES('` + execProject + `','admin','owner')`, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('repair-admin','repair@example.test','unused',true)`, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('` + execProject + `','repair-admin','owner')`} {
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	o, _, err := s.RequestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "base-recovery", input)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(o.Command.NotBefore) + 10*time.Millisecond)
	q, _, err := s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	original := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: ordinaryRepairCPPreparation(q)}
	if _, err = s.AuthorizeOrdinaryResumeRecovery(ctx, cert, original); err != nil {
		t.Fatal(err)
	}
	before := ordinaryRecoverySnapshot(t, db, ctx, current.OperationID)
	if _, err = db.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id='admin'`, execProject); err != nil {
		t.Fatal(err)
	}
	in := OrdinaryResumeRecoveryRepairAdmission{RecoveryOperationID: o.Command.OperationID, RecoveryCommandSHA256: o.Command.SHA256(), PriorExecutionSHA256: original.SHA256()}
	wrong := in
	wrong.PriorExecutionSHA256 = strings.Repeat("f", 64)
	if _, _, err = s.RequestOrdinaryResumeRecoveryRepair(ctx, "repair-admin", execProject, current.MachineID, "wrong", wrong); !errors.Is(err, ErrConflict) {
		t.Fatal("unissued prior admitted", err)
	}
	repair, _, err := s.RequestOrdinaryResumeRecoveryRepair(ctx, "repair-admin", execProject, current.MachineID, "repair", in)
	if err != nil {
		t.Fatal("new authorized operator repair", err)
	}
	replay, replayed, err := s.RequestOrdinaryResumeRecoveryRepair(ctx, "repair-admin", execProject, current.MachineID, "repair", in)
	if err != nil || !replayed || replay.Command.SHA256() != repair.Command.SHA256() {
		t.Fatal("admission replay", err)
	}
	if _, _, err = s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("normal authority crossed repair fence", err)
	}
	if _, _, err = s.PrepareOrdinaryResumeRecoveryRepair(ctx, cert, repair.Command.RepairID, repair.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("repair skipped grant drain", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_ordinary_recovery_repairs SET issuer_id='admin' WHERE repair_id=$1`, repair.Command.RepairID); err == nil {
		t.Fatal("mutable repair authority")
	}
	time.Sleep(time.Until(repair.Command.NotBefore) + 10*time.Millisecond)
	request, _, err := s.PrepareOrdinaryResumeRecoveryRepair(ctx, cert, repair.Command.RepairID, repair.Command.SHA256())
	if err != nil {
		t.Fatal("prepare repair", err)
	}
	prep := hostruntime.OrdinaryResumeRecoveryRepairPreparation{Version: 1, RepairSHA256: repair.Command.SHA256(), RequestSHA256: request.SHA256(), Preparation: ordinaryRepairCPPreparation(request.Request)}
	e := hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: repair.Command, Preparation: prep}
	grant, err := s.AuthorizeOrdinaryResumeRecoveryRepair(ctx, cert, e)
	if err != nil {
		t.Fatal("repair authorize", err)
	}
	if grant.Payload.Scope != executiongrant.OrdinaryResumeRecoveryRepairScope || grant.Payload.OperationID != repair.Command.RepairID || grant.Payload.CommandSHA256 != e.SHA256() {
		t.Fatal("repair grant binding")
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM checkpoint_ordinary_repair_grants WHERE repair_id=$1`, repair.Command.RepairID); err == nil {
		t.Fatal("repair grant deleted")
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id='repair-admin'`, execProject); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.PrepareOrdinaryResumeRecoveryRepair(ctx, cert, repair.Command.RepairID, repair.Command.SHA256()); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked repair issuer granted prepare", err)
	}
	if _, err = s.AuthorizeOrdinaryResumeRecoveryRepair(ctx, cert, e); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked repair issuer granted mutation", err)
	}
	if _, err = s.NextOrdinaryResumeRecoveryRepair(ctx, cert, repair.Command.RepairID, repair.Command.SHA256()); err != nil {
		t.Fatal("terminal reporting blocked after revocation", err)
	}
	// Generation two receives real signed authority but is never delivered.
	// Generation three must still be admitted, and generation two loses fresh
	// authority without rewriting generation one's historical execution.
	if _, err = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'repair-admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	nextInput := in
	nextInput.PriorRepairID, nextInput.PriorExecutionSHA256 = repair.Command.RepairID, e.SHA256()
	second, _, err := s.RequestOrdinaryResumeRecoveryRepair(ctx, "repair-admin", execProject, current.MachineID, "repair-two", nextInput)
	if err != nil || second.Command.Sequence != 2 {
		t.Fatal("second generation", err)
	}
	time.Sleep(time.Until(second.Command.NotBefore) + 10*time.Millisecond)
	q2, _, err := s.PrepareOrdinaryResumeRecoveryRepair(ctx, cert, second.Command.RepairID, second.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	e2 := hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: second.Command, Preparation: hostruntime.OrdinaryResumeRecoveryRepairPreparation{Version: 1, RepairSHA256: second.Command.SHA256(), RequestSHA256: q2.SHA256(), Preparation: ordinaryRepairCPPreparation(q2.Request)}}
	if _, err = s.AuthorizeOrdinaryResumeRecoveryRepair(ctx, cert, e2); err != nil {
		t.Fatal("undelivered second authority", err)
	}
	nextInput.PriorRepairID, nextInput.PriorExecutionSHA256 = second.Command.RepairID, e2.SHA256()
	third, _, err := s.RequestOrdinaryResumeRecoveryRepair(ctx, "repair-admin", execProject, current.MachineID, "repair-three", nextInput)
	if err != nil || third.Command.Sequence != 3 {
		t.Fatal("third after undelivered second", err)
	}
	if _, err = s.AuthorizeOrdinaryResumeRecoveryRepair(ctx, cert, e2); !errors.Is(err, ErrConflict) {
		t.Fatal("late second generation authorized", err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id='repair-admin'`, execProject); err != nil {
		t.Fatal(err)
	}
	ordinary := e.OrdinaryExecution()
	result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: ordinary.Preparation, ExecutionSHA256: ordinary.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: grant.Payload.IssuedAt.Add(time.Millisecond)}
	receipt := hostruntime.OrdinaryResumeRecoveryRepairResult{Version: 1, Execution: e, Recovery: result}
	accepted, replayed, err := s.CompleteOrdinaryResumeRecoveryRepair(ctx, cert, receipt)
	if err != nil || replayed || accepted.SHA256() != receipt.SHA256() {
		t.Fatal("complete repair", err)
	}
	if _, replayed, err = s.CompleteOrdinaryResumeRecoveryRepair(ctx, cert, receipt); err != nil || !replayed {
		t.Fatal("repair lost ack replay", err)
	}
	for _, id := range []string{second.Command.RepairID, third.Command.RepairID} {
		var status, disposition, hash string
		var resultAbsent bool
		if err = db.QueryRowContext(ctx, `SELECT o.status,o.observed_state->>'disposition',o.observed_state->>'terminal_sha256',p.result IS NULL FROM operations o JOIN checkpoint_ordinary_recovery_repairs p ON p.repair_id=o.id WHERE o.id=$1`, id).Scan(&status, &disposition, &hash, &resultAbsent); err != nil || status != "canceled" || disposition != "superseded_by_terminal" || hash != result.SHA256() || !resultAbsent {
			t.Fatal("unexecuted generation supersession", status, disposition, resultAbsent, err)
		}
	}
	known, err := s.NextOrdinaryResumeRecoveryRepair(ctx, cert, third.Command.RepairID, third.Command.SHA256())
	if err != nil || known.Terminal == nil || known.Terminal.SHA256() != result.SHA256() {
		t.Fatal("prior terminal did not win latest generation", err)
	}
	if _, _, err = s.PrepareOrdinaryResumeRecoveryRepair(ctx, cert, third.Command.RepairID, third.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("known terminal allowed fresh repair", err)
	}
	if _, replayed, err = s.CompleteOrdinaryResumeRecovery(ctx, cert, result); err != nil || !replayed {
		t.Fatal("ordinary terminal precedence", err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'repair-admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	in.PriorRepairID = repair.Command.RepairID
	in.PriorExecutionSHA256 = e.SHA256()
	if _, _, err = s.RequestOrdinaryResumeRecoveryRepair(ctx, "repair-admin", execProject, current.MachineID, "after-terminal", in); !errors.Is(err, ErrConflict) {
		t.Fatal("terminal repair reauthorized", err)
	}
	if after := ordinaryRecoverySnapshot(t, db, ctx, current.OperationID); after != before {
		t.Fatal("repair changed original history or holds")
	}
	raw, _ := json.Marshal(receipt)
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_ordinary_recovery_repairs SET result=NULL WHERE repair_id=$1`, repair.Command.RepairID); err == nil {
		t.Fatal("terminal repair result mutable", len(raw))
	}
}
