package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"math"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// SuspendRecoveryCapability is the heartbeat capability a node advertises
// when its agent delivers the suspend recovery probe (CKP-105 follow-up,
// slice S2 of docs/design/checkpoint-post-pause-recovery.md). The control
// plane issues a probe only to such a node.
const SuspendRecoveryCapability = "checkpoint_suspend_recovery"

// SuspendRecoveryReprobeAfter is how long an abortable observation (R0, R1)
// stands before the control plane issues another probe of the same suspend.
// A held class is final and never re-probed.
const SuspendRecoveryReprobeAfter = 5 * time.Minute

// suspendRecoveryReprobeAfter is SuspendRecoveryReprobeAfter; tests shorten it.
var suspendRecoveryReprobeAfter = SuspendRecoveryReprobeAfter

// CheckpointSuspendObservationSummary is the tenant-visible part of a
// recorded suspend recovery observation: the fixed class and its time. The
// residue, store trace and runtime identity stay in the record for operators.
type CheckpointSuspendObservationSummary struct {
	Class      string    `json:"class"`
	ObservedAt time.Time `json:"observed_at"`
}

func suspendObservationSummary(raw []byte) *CheckpointSuspendObservationSummary {
	if len(raw) == 0 {
		return nil
	}
	var o hostruntime.SuspendRecoveryObservation
	if json.Unmarshal(raw, &o) != nil || !o.ValidFor(o.Probe) {
		return nil
	}
	return &CheckpointSuspendObservationSummary{Class: string(o.Class), ObservedAt: o.ObservedAt.UTC()}
}

// suspendRecoveryRecord is the probe and observation of one checkpoint.
type suspendRecoveryRecord struct {
	failure     bool
	probe       *hostruntime.SuspendRecoveryProbe
	observation *hostruntime.SuspendRecoveryObservation
}

func readSuspendRecovery(ctx context.Context, tx *sql.Tx, id string) (suspendRecoveryRecord, error) {
	var out suspendRecoveryRecord
	var probe, observation []byte
	if e := tx.QueryRowContext(ctx, `SELECT suspend_failure IS NOT NULL,suspend_probe,suspend_observation FROM machine_checkpoints WHERE id=$1`, id).Scan(&out.failure, &probe, &observation); e != nil {
		return out, e
	}
	if len(probe) > 0 {
		var q hostruntime.SuspendRecoveryProbe
		if json.Unmarshal(probe, &q) != nil || !q.Valid() {
			return out, ErrConflict
		}
		out.probe = &q
	}
	if len(observation) > 0 {
		var o hostruntime.SuspendRecoveryObservation
		if json.Unmarshal(observation, &o) != nil || !o.ValidFor(o.Probe) {
			return out, ErrConflict
		}
		out.observation = &o
	}
	return out, nil
}

// checkpointSuspendRecoveryCurrent is the historical authority of a suspend
// recovery probe (design §3.2). The caller holds checkpointNode's locks. It
// does not require fresh qualification, runtime_current or observed_at: the
// probe exists exactly when those have lapsed. It also does not require the
// node's reported generation to equal the suspend's: a helper restart changes
// it, and the owner that restart lost (R4) must still be observable. The
// machine must still be the suspend's source with every hold in place.
func checkpointSuspendRecoveryCurrent(ctx context.Context, tx *sql.Tx, r CheckpointOperation) (Machine, error) {
	var empty Machine
	c := r.SuspendCommand
	if r.State != "suspending" || c == nil || !c.Valid() || c.CheckpointID != r.ID || r.SuspendReceipt != nil || r.SuspendFailure == nil {
		return empty, ErrConflict
	}
	s := c.Source
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 AND node_id=$3`, r.MachineID, r.ProjectID, r.NodeID))
	if e != nil {
		return empty, e
	}
	if s.MachineID != m.ID || s.ProjectID != m.ProjectID || s.NodeID != r.NodeID || m.CurrentOperationID != s.StartOperationID || m.AssignmentID != s.AssignmentID || m.AssignmentEpoch != s.AssignmentEpoch || m.Generation != s.Generation || m.DesiredState != "suspended" || (m.ObservedState != "running" && m.ObservedState != "recovery_required") {
		return empty, ErrConflict
	}
	var stop, held, checkpointHeld bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2),EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL),EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$3 AND released_at IS NULL)`, m.ID, s.StartOperationID, r.ID).Scan(&stop, &held, &checkpointHeld); e != nil {
		return empty, e
	}
	if stop || !held || !checkpointHeld {
		return empty, ErrConflict
	}
	return m, nil
}

// CheckpointSuspendRecoveryProbe issues the read-only probe challenge of the
// node's own suspend whose typed failure is recorded (slice S2), with a grant
// of scope linux_checkpoint_suspend_recovery_probe bound to the challenge
// digest, the node, the suspend's node generation and the suspend operation.
// An unexpired probe is returned again. A recorded abortable observation is
// probed again only after SuspendRecoveryReprobeAfter; a held one never is
// (the checkpoint has left 'suspending'). The node must advertise
// SuspendRecoveryCapability. It changes no state but the stored probe.
func (s *Store) CheckpointSuspendRecoveryProbe(ctx context.Context, leaf *x509.Certificate, checkpointID, hash string) (hostruntime.SuspendRecoveryProbe, executiongrant.Grant, error) {
	var probe hostruntime.SuspendRecoveryProbe
	var grant executiongrant.Grant
	if !commandID.MatchString(checkpointID) || !commandHash.MatchString(hash) {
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
	r, e := checkpointNode(ctx, tx, leaf, checkpointID)
	if e != nil {
		return probe, grant, e
	}
	if r.SuspendCommand == nil || r.SuspendCommand.SHA256() != hash {
		return probe, grant, ErrConflict
	}
	if _, e = checkpointSuspendRecoveryCurrent(ctx, tx, r); e != nil {
		return probe, grant, e
	}
	var capable bool
	if e = tx.QueryRowContext(ctx, `SELECT COALESCE(capabilities->$2 = '1'::jsonb,false) FROM nodes WHERE id=$1`, r.NodeID, SuspendRecoveryCapability).Scan(&capable); e != nil {
		return probe, grant, e
	}
	if !capable {
		return probe, grant, ErrConflict
	}
	rec, e := readSuspendRecovery(ctx, tx, r.ID)
	if e != nil {
		return probe, grant, e
	}
	if rec.observation != nil && !hostruntime.SuspendResidueAbortable(rec.observation.Class) {
		return probe, grant, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return probe, grant, e
	}
	now = now.UTC()
	observed := rec.observation != nil && rec.probe != nil && rec.observation.Probe.SHA256() == rec.probe.SHA256()
	switch {
	case rec.probe != nil && rec.probe.ValidAt(now) && !observed:
		probe = *rec.probe
		if !sameCheckpointJSON(probe.Suspend, r.SuspendCommand) {
			return hostruntime.SuspendRecoveryProbe{}, executiongrant.Grant{}, ErrConflict
		}
	case rec.observation != nil && now.Before(rec.observation.ObservedAt.Add(suspendRecoveryReprobeAfter)):
		// An abortable observation stands; it is not due for another probe.
		return hostruntime.SuspendRecoveryProbe{}, executiongrant.Grant{}, ErrConflict
	default:
		challenge, e := id()
		if e != nil {
			return hostruntime.SuspendRecoveryProbe{}, executiongrant.Grant{}, e
		}
		probe = hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: challenge, Suspend: *r.SuspendCommand, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
		if !probe.Valid() {
			return hostruntime.SuspendRecoveryProbe{}, executiongrant.Grant{}, ErrConflict
		}
		raw, _ := json.Marshal(probe)
		if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_probe=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
			return hostruntime.SuspendRecoveryProbe{}, executiongrant.Grant{}, e
		}
	}
	src := r.SuspendCommand.Source
	grant, e = s.signer.SignCheckpoint(executiongrant.CheckpointSuspendRecoveryProbeScope, probe.SHA256(), r.NodeID, src.NodeGenerationSHA256, src.SuspendOperationID, now, probe.ExpiresAt)
	if e != nil {
		return hostruntime.SuspendRecoveryProbe{}, executiongrant.Grant{}, e
	}
	// Never deliver a challenge or its grant until the stored probe is confirmed.
	if e = tx.Commit(); e != nil {
		return hostruntime.SuspendRecoveryProbe{}, executiongrant.Grant{}, e
	}
	return probe, grant, nil
}

// ObserveCheckpointSuspendRecovery records the helper's observation of the
// current probe. An identical observation is a replay. A held class
// (publication_traced, source_exited, owner_lost, unclassifiable) moves the
// checkpoint to suspend_recovery_required and the machine to observed
// recovery_required, in one transaction; every hold, reservation and the
// suspend operation stay as they are. An abortable class (running_unpublished,
// paused_unpublished) is recorded and changes nothing else. The observation
// authorizes nothing: an abort (S4) re-checks and re-classifies.
func (s *Store) ObserveCheckpointSuspendRecovery(ctx context.Context, leaf *x509.Certificate, input hostruntime.SuspendRecoveryObservation) (hostruntime.SuspendRecoveryObservation, bool, error) {
	var zero hostruntime.SuspendRecoveryObservation
	if !input.ValidFor(input.Probe) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Probe.Suspend.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	rec, e := readSuspendRecovery(ctx, tx, r.ID)
	if e != nil {
		return zero, false, e
	}
	if rec.observation != nil && sameCheckpointJSON(*rec.observation, input) {
		return confirmedRelease(*rec.observation, true, tx.Commit())
	}
	m, e := checkpointSuspendRecoveryCurrent(ctx, tx, r)
	if e != nil {
		return zero, false, e
	}
	if rec.probe == nil || rec.probe.SHA256() != input.Probe.SHA256() || !sameCheckpointJSON(input.Probe.Suspend, r.SuspendCommand) {
		return zero, false, ErrConflict
	}
	if rec.observation != nil && (!hostruntime.SuspendResidueAbortable(rec.observation.Class) || rec.observation.Probe.SHA256() == input.Probe.SHA256()) {
		// A held observation is final, and one probe has one observation.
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
	held := !hostruntime.SuspendResidueAbortable(input.Class)
	if !held {
		if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_observation=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
			return zero, false, e
		}
		return confirmedRelease(input, false, tx.Commit())
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_observation=$2,state='suspend_recovery_required' WHERE id=$1`, r.ID, string(raw)); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET observed_state='recovery_required',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, now); e != nil {
		return zero, false, e
	}
	// The event carries only the tenant-visible summary: the residue, store
	// trace and runtime identity are host detail kept in the record.
	summary, _ := json.Marshal(struct {
		CheckpointID string `json:"checkpoint_id"`
		CheckpointSuspendObservationSummary
	}{r.ID, CheckpointSuspendObservationSummary{Class: string(input.Class), ObservedAt: input.ObservedAt.UTC()}})
	if e = observationEvent(ctx, tx, m.CurrentOperationID, "machine.runtime_observed", m.ObservedRevision+1, summary); e != nil {
		return zero, false, e
	}
	return confirmedRelease(input, false, tx.Commit())
}

// CheckpointSuspendRecoveryRecord reads the full recorded probe and
// observation of one checkpoint for operator diagnosis (the residue and
// store trace are not in the tenant view). found is false when none exists.
func (s *Store) CheckpointSuspendRecoveryRecord(ctx context.Context, checkpointID string) (_ hostruntime.SuspendRecoveryObservation, found bool, _ error) {
	var out hostruntime.SuspendRecoveryObservation
	if !commandID.MatchString(checkpointID) {
		return out, false, ErrInvalid
	}
	var raw []byte
	e := s.db.QueryRowContext(ctx, `SELECT suspend_observation FROM machine_checkpoints WHERE id=$1`, checkpointID).Scan(&raw)
	if e == sql.ErrNoRows || (e == nil && len(raw) == 0) {
		return out, false, nil
	}
	if e != nil {
		return out, false, e
	}
	if json.Unmarshal(raw, &out) != nil || !out.ValidFor(out.Probe) || out.Probe.Suspend.CheckpointID != checkpointID {
		return out, false, ErrConflict
	}
	return out, true, nil
}
