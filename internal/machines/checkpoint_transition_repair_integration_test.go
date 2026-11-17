//go:build integration

package machines

import (
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestTransitionRepairRequiresExactExpiredRecordedAuthority(t *testing.T) {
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
	if _, _, err = s.requestTransitionRepair(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority); err == nil {
		t.Fatal("live grant authorizes terminal-only claim fence")
	}
	time.Sleep(time.Until(grant.Payload.ExpiresAt) + time.Millisecond)
	bad := authority
	bad.Grant.Signature = strings.Repeat("a", len(bad.Grant.Signature))
	if _, _, err = s.requestTransitionRepair(ctx, "admin", execProject, c.MachineID, "bad", transitionExpectedOwner(r), bad); err == nil {
		t.Fatal("forged authority repairs claim")
	}
	op, replay, err := s.requestTransitionRepair(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority)
	if err != nil || replay || op.Command.RepairAuthorization == nil {
		t.Fatal("explicit repair request", err)
	}
	_, replay, err = s.requestTransitionRepair(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority)
	if err != nil || !replay {
		t.Fatal("repair replay", err)
	}
	if _, _, err = s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "repair", "never_launched", transitionExpectedOwner(r)); err == nil {
		t.Fatal("repair authority omitted from idempotency")
	}
	tq, _, err := s.prepareTransitionTerminal(ctx, cert, op.Command.OperationID, op.Command.SHA256())
	if err != nil {
		t.Fatal("repair prepare", err)
	}
	tp := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: tq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: tq.IssuedAt, ExpiresAt: tq.ExpiresAt}
	if _, err = s.authorizeTransitionTerminal(ctx, cert, hostruntime.TransitionTerminalExecution{Command: op.Command, Preparation: tp}); err != nil {
		t.Fatal("repair terminal authority", err)
	}
	var held bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL AND disk_released_at IS NULL AND released_at IS NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$2)`, c.MachineID, c.OperationID).Scan(&held); err != nil || !held {
		t.Fatal("repair authorization released debt", err)
	}
}

func TestTransitionNoDeliveryRequiresExactExpiredRecordedAuthority(t *testing.T) {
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
	if _, _, err = s.requestTransitionNoDelivery(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority); err == nil {
		t.Fatal("live grant authorizes terminal-only claim fence")
	}
	time.Sleep(time.Until(grant.Payload.ExpiresAt) + time.Millisecond)
	bad := authority
	bad.Grant.Signature = strings.Repeat("a", len(bad.Grant.Signature))
	if _, _, err = s.requestTransitionNoDelivery(ctx, "admin", execProject, c.MachineID, "bad", transitionExpectedOwner(r), bad); err == nil {
		t.Fatal("forged authority repairs claim")
	}
	op, replay, err := s.requestTransitionNoDelivery(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority)
	if err != nil || replay || op.Command.RepairAuthorization == nil || !op.Command.NoDelivery {
		t.Fatal("explicit repair request", err)
	}
	_, replay, err = s.requestTransitionNoDelivery(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority)
	if err != nil || !replay {
		t.Fatal("repair replay", err)
	}
	if _, _, err = s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "repair", "never_launched", transitionExpectedOwner(r)); err == nil {
		t.Fatal("repair authority omitted from idempotency")
	}
	if _, _, err = s.requestTransitionRepair(ctx, "admin", execProject, c.MachineID, "repair", transitionExpectedOwner(r), authority); err == nil {
		t.Fatal("no-delivery mode omitted from idempotency")
	}
	tq, _, err := s.prepareTransitionTerminal(ctx, cert, op.Command.OperationID, op.Command.SHA256())
	if err != nil {
		t.Fatal("repair prepare", err)
	}
	tp := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: tq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: tq.IssuedAt, ExpiresAt: tq.ExpiresAt}
	if _, err = s.authorizeTransitionTerminal(ctx, cert, hostruntime.TransitionTerminalExecution{Command: op.Command, Preparation: tp}); err != nil {
		t.Fatal("repair terminal authority", err)
	}
	var held bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL AND disk_released_at IS NULL AND released_at IS NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$2)`, c.MachineID, c.OperationID).Scan(&held); err != nil || !held {
		t.Fatal("repair authorization released debt", err)
	}
}
