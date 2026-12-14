package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"math"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func sameCheckpointJSON(a, b any) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && bytes.Equal(x, y)
}

// Caller holds checkpointNode's quota/node/machine/checkpoint locks. This is
// historical authority: fresh qualification is not required to report loss.
func checkpointRecoveryCurrent(ctx context.Context, tx *sql.Tx, r CheckpointOperation) (Machine, error) {
	var empty Machine
	c := r.ResumeCommand
	if r.State != "running" || c == nil || !c.Valid() || c.Version != 5 || c.CheckpointResume == nil || r.ResumeReceipt == nil || !r.ResumeReceipt.ValidFor(*c.CheckpointResume) || r.CleanupCommand != nil || r.CleanupReceipt != nil {
		return empty, ErrConflict
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 AND node_id=$3`, r.MachineID, r.ProjectID, r.NodeID))
	if e != nil {
		return empty, e
	}
	if m.CurrentOperationID != c.OperationID || m.AssignmentID != c.AssignmentID || m.AssignmentEpoch != c.Epoch || m.Generation != c.Generation || m.NodeGenerationSHA256 != c.NodeGeneration || m.DesiredState != "running" || (m.ObservedState != "running" && m.ObservedState != "recovery_required") {
		return empty, ErrConflict
	}
	var stop, held bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2),EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL)`, m.ID, c.OperationID).Scan(&stop, &held); e != nil {
		return empty, e
	}
	if stop || !held {
		return empty, ErrConflict
	}
	return m, nil
}

func (s *Store) CheckpointRecoveryProbe(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.CheckpointRecoveryProbe, executiongrant.Grant, error) {
	var probe hostruntime.CheckpointRecoveryProbe
	var grant executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return probe, grant, ErrInvalid
	}
	if s.signer == nil {
		return probe, grant, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return probe, grant, e
	}
	defer tx.Rollback()
	var checkpointID string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machine_checkpoints WHERE resume_operation_id=$1`, operation).Scan(&checkpointID); e != nil {
		return probe, grant, ErrUnauthorized
	}
	r, e := checkpointNode(ctx, tx, leaf, checkpointID)
	if e != nil {
		return probe, grant, e
	}
	m, e := checkpointRecoveryCurrent(ctx, tx, r)
	if e != nil {
		return probe, grant, e
	}
	if r.ResumeCommand.SHA256() != hash || r.RecoveryObservation != nil || m.ObservedState != "running" {
		return probe, grant, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return probe, grant, e
	}
	now = now.UTC()
	if r.RecoveryProbe != nil && r.RecoveryProbe.ValidAt(now) {
		probe = *r.RecoveryProbe
		if !sameCheckpointJSON(probe.Resume, r.ResumeReceipt) {
			return hostruntime.CheckpointRecoveryProbe{}, executiongrant.Grant{}, ErrConflict
		}
	} else {
		challenge, e := id()
		if e != nil {
			return hostruntime.CheckpointRecoveryProbe{}, executiongrant.Grant{}, e
		}
		probe = hostruntime.CheckpointRecoveryProbe{Version: 1, ChallengeID: challenge, Resume: *r.ResumeReceipt, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
		if !probe.Valid() {
			return hostruntime.CheckpointRecoveryProbe{}, executiongrant.Grant{}, ErrConflict
		}
		raw, _ := json.Marshal(probe)
		if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET recovery_probe=$2 WHERE id=$1`, checkpointID, string(raw)); e != nil {
			return hostruntime.CheckpointRecoveryProbe{}, executiongrant.Grant{}, e
		}
	}
	grant, e = s.signer.SignCheckpoint(executiongrant.CheckpointRecoveryProbeScope, probe.SHA256(), r.NodeID, r.ResumeCommand.NodeGeneration, operation, now, probe.ExpiresAt)
	if e != nil {
		return hostruntime.CheckpointRecoveryProbe{}, executiongrant.Grant{}, e
	}
	if e = tx.Commit(); e != nil {
		return hostruntime.CheckpointRecoveryProbe{}, executiongrant.Grant{}, e
	}
	return probe, grant, nil
}

// ObserveCheckpointRecovery preserves desired intent and every reservation. A
// helper report is not a graceful stopped receipt or permission to relaunch.
func (s *Store) ObserveCheckpointRecovery(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointRecoveryProbeResult) (hostruntime.CheckpointRecoveryProbeResult, bool, error) {
	var zero hostruntime.CheckpointRecoveryProbeResult
	if !input.ValidFor(input.Probe) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Probe.Resume.Command.Manifest.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	if r.RecoveryObservation != nil {
		if !sameCheckpointJSON(*r.RecoveryObservation, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(*r.RecoveryObservation, true, tx.Commit())
	}
	m, e := checkpointRecoveryCurrent(ctx, tx, r)
	if e != nil {
		return zero, false, e
	}
	if r.RecoveryProbe == nil || r.RecoveryProbe.SHA256() != input.Probe.SHA256() || !sameCheckpointJSON(input.Probe.Resume, r.ResumeReceipt) || m.ObservedState != "running" {
		return zero, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if !input.Probe.ValidAt(now) || input.ObservedAt.After(now.Add(5*time.Second)) || m.ObservedRevision == math.MaxInt64 {
		return zero, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET recovery_observation=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET observed_state='recovery_required',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, now); e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, m.CurrentOperationID, "machine.runtime_observed", m.ObservedRevision+1, raw); e != nil {
		return zero, false, e
	}
	return confirmedRelease(input, false, tx.Commit())
}
