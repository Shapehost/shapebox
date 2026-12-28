//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func bindCandidateJournal(t *testing.T, ctx context.Context, db *sql.DB, d *checkpoint.DamageDiagnosis) {
	t.Helper()
	r, err := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, d.CheckpointID))
	if err != nil || r.SuspendReceipt == nil {
		t.Fatal("suspend receipt", err)
	}
	o := checkpoint.Ownership{Version: 1, CheckpointID: d.CheckpointID, ManifestSHA256: d.ManifestSHA256, Revision: 1, Phase: "source_exited", SourceExit: &r.SuspendReceipt.SourceExit}
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	sum := sha256.Sum256(raw)
	j := d.Objects[6].Observed
	j.Bytes, j.SHA256, j.UID = int64(len(raw)), hex.EncodeToString(sum[:]), 0
}

func checkDamageCandidate(t *testing.T, s *Store, ctx context.Context, db *sql.DB, current Command, receipt hostruntime.CheckpointDamageFenceResult, source string) {
	t.Helper()
	list, err := s.List(ctx, "operator", execProject)
	if err != nil || len(list) != 1 || list[0].ID != current.MachineID {
		t.Fatal("tenant machine", err)
	}
	view := list[0]
	if view.CheckpointDamage == nil || view.CheckpointDamage.State != "fenced" || view.CheckpointDamage.FenceOperationID != receipt.Command.OperationID {
		t.Fatal("tenant fence reference")
	}
	onCheckpointBoot(t, ctx, db, current.NodeID, current.CheckpointResume.Manifest.Compatibility)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	propose := func(operation, pair string, ack bool) (hostruntime.CheckpointDamageCandidate, error) {
		return checkpointDamageCandidate(ctx, tx, "operator", execProject, damageRecoveryRequest{MachineID: current.MachineID, FenceOperationID: operation, Source: pair, AcknowledgeProcessLoss: ack})
	}
	pin := view.CheckpointDamage.FenceOperationID
	if _, err = propose(pin, source, true); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("fence alone allowed recovery", err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities||'{"checkpoint_damage_recovery":1}'::jsonb WHERE id=$1`, current.NodeID); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(view.CheckpointDamage)
	if err != nil || strings.Contains(string(raw), receipt.SHA256()) || strings.Contains(string(raw), receipt.Diagnosis.ManifestSHA256) {
		t.Fatal("host receipt exposed in tenant view", err)
	}
	request := damageRecoveryRequest{MachineID: current.MachineID, FenceOperationID: pin, Source: source, AcknowledgeProcessLoss: true}
	for _, actor := range []string{"viewer", "admin", "foreign"} {
		if _, err = checkpointDamageCandidate(ctx, tx, actor, execProject, request); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("writer required", actor, err)
		}
	}
	missing := request
	missing.MachineID = strings.Repeat("cf", 16)
	if _, err = checkpointDamageCandidate(ctx, tx, "operator", execProject, missing); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("foreign machine", err)
	}
	if _, err = propose(receipt.SHA256(), source, true); !errors.Is(err, ErrInvalid) {
		t.Fatal("receipt digest used as operation ID", err)
	}
	if _, err = propose(pin, "automatic", true); !errors.Is(err, ErrInvalid) {
		t.Fatal("automatic disk selection", err)
	}
	if _, err = propose(pin, source, false); !errors.Is(err, ErrInvalid) {
		t.Fatal("missing acknowledgement", err)
	}
	if _, err = propose(current.OperationID, source, true); !errors.Is(err, ErrConflict) {
		t.Fatal("other operation", err)
	}
	other := checkpoint.DamageSourceOwnerDisks
	if source == other {
		other = checkpoint.DamageSourceCheckpointDisks
	}
	if _, err = propose(pin, other, true); !errors.Is(err, ErrConflict) {
		t.Fatal("other pair", err)
	}
	c, err := propose(pin, source, true)
	if err != nil || !c.Valid() || c.Identity.MachineGeneration != current.Generation+1 || c.FenceSHA256 != receipt.SHA256() || c.Source != source {
		t.Fatal("proposal", err)
	}
	checkDamageRecoveryEnvelope(t, current, c)
	pu, err := usage(ctx, tx, "project_id", execProject)
	if err != nil {
		t.Fatal(err)
	}
	nu, err := usage(ctx, tx, "node_id", current.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, query string
		args        []any
		want        error
	}{
		{"project disk short", `UPDATE project_quotas SET disk_mib=$2 WHERE project_id=$1`, []any{execProject, pu.DiskMiB + current.ReservedDiskMiB - 1}, ErrQuotaExceeded},
		{"node disk short", `UPDATE node_capacities SET disk_mib=$2 WHERE node_id=$1`, []any{current.NodeID, nu.DiskMiB + current.ReservedDiskMiB - 1}, ErrNoCapacity},
		{"node memory short", `UPDATE node_capacities SET memory_mib=$2 WHERE node_id=$1`, []any{current.NodeID, nu.MemoryMiB + current.ReservedMemoryMiB - 1}, ErrNoCapacity},
		{"stale heartbeat", `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 day' WHERE id=$1`, []any{current.NodeID}, ErrNoCapacity},
		{"exact disk", `UPDATE node_capacities SET disk_mib=$2 WHERE node_id=$1`, []any{current.NodeID, nu.DiskMiB + current.ReservedDiskMiB}, nil},
	} {
		if _, err = tx.ExecContext(ctx, "SAVEPOINT capacity_case"); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, tc.query, tc.args...); err != nil {
			t.Fatal(tc.name, err)
		}
		if _, err = propose(pin, source, true); !errors.Is(err, tc.want) {
			t.Fatal(tc.name, err)
		}
		if _, err = tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT capacity_case"); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, "RELEASE SAVEPOINT capacity_case"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	checkDamageProposalLocks(t, ctx, db, request, receipt)
	if got := damageMachineState(t, ctx, db, current.MachineID); got != "suspended/checkpoint_damaged/damage_fenced/true/true/1" {
		t.Fatal("changed holds", got)
	}
}

func TestCheckpointDamageCandidateIncident(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	q, _, err := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	o := damageObservationFor(q)
	o.Diagnosis = damageDiagnosisKind(t, q.Resume.Manifest, q.Trigger, q.IssuedAt, "d4")
	bindCandidateJournal(t, ctx, db, &o.Diagnosis)
	if _, _, err = s.ObserveCheckpointDamage(ctx, cert, o); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "incident"); err != nil {
		t.Fatal(err)
	}
	_, receipt := completeDamageFence(t, s, ctx, cert, false)
	checkDamageCandidate(t, s, ctx, db, current, receipt, checkpoint.DamageSourceOwnerDisks)
	var state interface{ SQLState() string }
	_, err = db.ExecContext(ctx, `UPDATE checkpoint_damage_fences SET incident_sequence=NULL WHERE machine_id=$1`, current.MachineID)
	if !errors.As(err, &state) || state.SQLState() != "23514" {
		t.Fatal("changed completed incident binding", err)
	}
	for _, mode := range []NodeMaintenanceTransition{{From: NodeModeCordoned, To: NodeModeDraining}, {From: NodeModeDraining, To: NodeModeCordoned}} {
		if _, err = s.SetNodeMaintenanceMode(ctx, "admin", current.NodeID, mode); err != nil {
			t.Fatal(err)
		}
		probe, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		_, e = checkpointDamageCandidate(ctx, probe, "operator", execProject, damageRecoveryRequest{MachineID: current.MachineID, FenceOperationID: receipt.Command.OperationID, Source: checkpoint.DamageSourceOwnerDisks, AcknowledgeProcessLoss: true})
		probe.Rollback()
		if !errors.Is(e, ErrNoCapacity) {
			t.Fatal("inherited maintenance", mode.To, e)
		}
	}
	if _, _, err = s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "delete"); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = checkpointDamageCandidate(ctx, tx, "operator", execProject, damageRecoveryRequest{MachineID: current.MachineID, FenceOperationID: receipt.Command.OperationID, Source: checkpoint.DamageSourceOwnerDisks, AcknowledgeProcessLoss: true}); !errors.Is(err, ErrConflict) {
		t.Fatal("after deletion request", err)
	}
}

func checkDamageRecoveryEnvelope(t *testing.T, old Command, c hostruntime.CheckpointDamageCandidate) {
	t.Helper()
	e, err := damageRecoveryFor(old, c)
	if err != nil || !e.validFor(old) || e.Machine.Valid() || e.Recovery.SHA256() == "" {
		t.Fatal("damage command", err)
	}
	raw, err := json.Marshal(e)
	var decoded damageRecoveryEnvelope
	if err != nil || json.Unmarshal(raw, &decoded) != nil || !decoded.validFor(old) || decoded.Recovery.SHA256() != e.Recovery.SHA256() {
		t.Fatal("changed envelope round trip")
	}
	for name, mutate := range map[string]func(*Command){
		"template":    func(m *Command) { m.Template.Name += "x" },
		"budget":      func(m *Command) { m.ReservedDiskMiB++ },
		"predecessor": func(m *Command) { m.PreviousCommandSHA256 = c.FenceSHA256 },
		"resume":      func(m *Command) { m.CheckpointResume = old.CheckpointResume },
		"start":       func(m *Command) { m.Version, m.Action = 2, "machine.start" },
		"cold":        func(m *Command) { m.Version, m.Action = 6, "machine.checkpoint.cold-recover" },
	} {
		bad := e
		mutate(&bad.Machine)
		bad.Recovery.MachineCommandSHA256 = bad.Machine.MachineCommandPreimageSHA256()
		if bad.validFor(old) {
			t.Fatal("accepted rebound", name)
		}
	}
}

// Check one successful proposal in a fresh transaction. Earlier refusal
// probes must not supply any of the locks under test.
func checkDamageProposalLocks(t *testing.T, parent context.Context, db *sql.DB, request damageRecoveryRequest, receipt hostruntime.CheckpointDamageFenceResult) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = checkpointDamageCandidate(ctx, tx, "operator", execProject, request); err != nil {
		t.Fatal(err)
	}
	probe := func(held bool) {
		t.Helper()
		for _, row := range []struct{ query, id string }{
			{`SELECT 1 FROM project_memberships WHERE project_id=$1 AND user_id='operator' FOR NO KEY UPDATE NOWAIT`, execProject},
			{`SELECT 1 FROM machine_reservations WHERE machine_id=$1 FOR NO KEY UPDATE NOWAIT`, request.MachineID},
			{`SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 FOR NO KEY UPDATE NOWAIT`, receipt.Command.Resume().Manifest.CheckpointID},
			{`SELECT 1 FROM checkpoint_damage_fences WHERE operation_id=$1 FOR NO KEY UPDATE NOWAIT`, request.FenceOperationID},
			{`SELECT 1 FROM node_capacities WHERE node_id=$1 FOR NO KEY UPDATE NOWAIT`, receipt.Command.Resume().Manifest.Source.NodeID},
		} {
			var n int
			e := db.QueryRowContext(ctx, row.query, row.id).Scan(&n)
			var state interface{ SQLState() string }
			if held {
				if !errors.As(e, &state) || state.SQLState() != "55P03" {
					t.Fatal("proposal did not hold row", row.query, e)
				}
			} else if e != nil || n != 1 {
				t.Fatal("row unavailable after rollback", row.query, e)
			}
		}
	}
	probe(true)
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	probe(false)
}
