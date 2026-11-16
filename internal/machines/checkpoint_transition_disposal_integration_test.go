//go:build integration

package machines

import (
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestTransitionDisposalReleasesOnlyVerifiedTargetCopy(t *testing.T) {
	s, db, ctx, cert, admitted := terminalTransitionFixture(t)
	terminal, _, err := s.requestTransitionTerminal(ctx, "admin", execProject, admitted.Command.MachineID, "terminal", "never_launched", transitionExpectedOwner(admitted))
	if err != nil {
		t.Fatal("terminal request", err)
	}
	tq, _, err := s.prepareTransitionTerminal(ctx, cert, terminal.Command.OperationID, terminal.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	tp := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: terminal.Command.SHA256(), RequestSHA256: tq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: tq.IssuedAt, ExpiresAt: tq.ExpiresAt}
	if _, err = s.authorizeTransitionTerminal(ctx, cert, hostruntime.TransitionTerminalExecution{Command: terminal.Command, Preparation: tp}); err != nil {
		t.Fatal(err)
	}
	tr := hostruntime.TransitionTerminalResult{Version: 1, Command: terminal.Command, Preparation: tp, QuarantineSHA256: strings.Repeat("9", 64), CompletedAt: time.Now().UTC()}
	if _, _, err = s.completeTransitionTerminal(ctx, cert, tr); err != nil {
		t.Fatal(err)
	}
	op, replay, err := s.requestTransitionDisposal(ctx, "admin", execProject, admitted.Command.MachineID, "dispose", terminal.Command.OperationID)
	if err != nil || replay {
		t.Fatal("disposal request", err)
	}
	again, replay, err := s.requestTransitionDisposal(ctx, "admin", execProject, admitted.Command.MachineID, "dispose", terminal.Command.OperationID)
	if err != nil || !replay || again.Command.SHA256() != op.Command.SHA256() {
		t.Fatal("request replay", err)
	}
	q, pg, err := s.prepareTransitionDisposal(ctx, cert, op.Command.OperationID, op.Command.SHA256())
	if err != nil {
		t.Fatal("prepare", err)
	}
	if pg.Payload.Scope != executiongrant.CheckpointTransitionDisposalPrepareScope {
		t.Fatal("prepare scope")
	}
	p := hostruntime.TransitionDisposalPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("6", 32), InventorySHA256: strings.Repeat("5", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	e := hostruntime.TransitionDisposalExecution{Command: op.Command, Preparation: p}
	result := hostruntime.TransitionDisposalResult{Version: 1, Command: op.Command, Preparation: p, QuarantineSHA256: tr.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: op.Command.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
	if _, _, err = s.completeTransitionDisposal(ctx, cert, result); err == nil {
		t.Fatal("unissued disposal released holds")
	}
	g, err := s.authorizeTransitionDisposal(ctx, cert, e)
	if err != nil {
		t.Fatal("authorize", err)
	}
	if g.Payload.Scope != executiongrant.CheckpointTransitionDisposalScope {
		t.Fatal("execution scope")
	}
	g2, err := s.authorizeTransitionDisposal(ctx, cert, e)
	if err != nil || g2.Signature != g.Signature {
		t.Fatal("grant replay", err)
	}
	result.CompletedAt = time.Now().UTC()
	for _, kind := range []string{"no-removal", "wrong-budget", "wrong-quarantine"} {
		bad := result
		switch kind {
		case "no-removal":
			bad.ObjectsRemoved = false
		case "wrong-budget":
			bad.ReleasedCopyDiskMiB++
		case "wrong-quarantine":
			bad.QuarantineSHA256 = strings.Repeat("a", 64)
		}
		if _, _, err = s.completeTransitionDisposal(ctx, cert, bad); err == nil {
			t.Fatal("accepted", kind)
		}
	}
	var before int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$1`, admitted.Command.OperationID).Scan(&before); err != nil || before != 0 {
		t.Fatal("refusal released copy", err, before)
	}
	if err = s.RevokeCheckpointTransitionPolicy(ctx, "admin", admitted.Command.CheckpointTransition.Policy.PolicyID); err != nil {
		t.Fatal(err)
	}
	done, replay, err := s.completeTransitionDisposal(ctx, cert, result)
	if err != nil || replay || done.Result == nil {
		t.Fatal("complete historical receipt", err)
	}
	_, replay, err = s.completeTransitionDisposal(ctx, cert, result)
	if err != nil || !replay {
		t.Fatal("complete replay", err)
	}
	var valid bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NOT NULL AND disk_released_at IS NULL AND released_at IS NULL) AND (SELECT count(*) FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$2 AND copy_disk_mib=$3)=1`, admitted.Command.MachineID, admitted.Command.OperationID, op.Command.CopyBudgetMiB()).Scan(&valid); err != nil || !valid {
		t.Fatal("allocation boundary", err)
	}
	changed := result
	changed.CompletedAt = changed.CompletedAt.Add(time.Microsecond)
	if _, _, err = s.completeTransitionDisposal(ctx, cert, changed); err == nil {
		t.Fatal("rewrote immutable release receipt")
	}
}
