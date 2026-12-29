package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CKP-10 slice S2 (docs/design/checkpoint-damaged-recovery.md §2.2, §4;
// migration 0096): the control plane's half of the damage fence and the
// tenant states it leads to.
//
//   - A project writer fences a pre-claim resume whose latest accepted
//     diagnosis (S1) found damage. A D5 read failure is fenced only once it
//     is persistent (owner decision Q4e). The fence is delivered on its own
//     node queue and executed by the helper, which re-runs the diagnosis
//     under the lifecycle lock.
//   - The completed fence cancels the resume, releases its compute (as an
//     abort does), keeps every disk and checkpoint hold, and shows the
//     machine checkpoint_damaged (an authentic disk pair exists) or
//     checkpoint_lost (none does) with the class-level reason (Q1). A
//     machine.checkpoint_damaged event carries the same notice.
//   - A tenant delete of a fenced checkpoint whose bytes only a platform
//     operator may remove moves the machine to awaiting_operator_disposal;
//     its checkpoint holds are then charged to the platform account, not
//     the project's quota (Q7, usageWhere), and stay unreleased until the
//     operator's disposal receipt (S5). No reset route exists (Q2).

// CheckpointDamageFenceCapability is the heartbeat capability a node
// advertises when it delivers damage fences (its helper has the fence and
// lookup routes). The CP admits a fence, and offers one to the tenant, only
// for a node that advertises it, so a fence is never left pending on a node
// that cannot deliver it.
const CheckpointDamageFenceCapability = "checkpoint_damage_fence"

// checkpointDamageFenceCapable reports whether node advertises the fence.
func checkpointDamageFenceCapable(ctx context.Context, tx *sql.Tx, node string) (bool, error) {
	var capable bool
	e := tx.QueryRowContext(ctx, `SELECT COALESCE(capabilities->$2 = '1'::jsonb,false) FROM nodes WHERE id=$1`, node, CheckpointDamageFenceCapability).Scan(&capable)
	return capable, e
}

// MachineCheckpointDamage is the tenant's view of a damaged checkpoint: the
// class-level reason, never a class, path, inode, errno or CKP-12 text.
type MachineCheckpointDamage struct {
	// State is diagnosed (a resume is held on a damage diagnosis), fencing,
	// fenced or awaiting_operator_disposal.
	State             string `json:"state"`
	Reason            string `json:"reason"`
	DiskDataPreserved bool   `json:"disk_data_preserved"`
	// FenceAvailable: a project writer may fence the held resume now.
	FenceAvailable bool `json:"fence_available,omitempty"`
	// OperatorDisposal: the held bytes wait for a platform operator.
	OperatorDisposal bool `json:"operator_disposal"`
	// DeleteAvailable: a project writer may delete the fenced machine now
	// (only when OperatorDisposal; typed collection is slice S4).
	DeleteAvailable bool `json:"delete_available,omitempty"`
	// QuotaAttribution is "platform" once the holds are charged to the
	// platform account (Q7), otherwise "project".
	QuotaAttribution string `json:"quota_attribution"`
	FenceOperationID string `json:"fence_operation_id,omitempty"`
}

// CheckpointDamageFenceOperation is one fence as the node sees it.
type CheckpointDamageFenceOperation struct {
	CheckpointID  string                                   `json:"checkpoint_id"`
	MachineID     string                                   `json:"machine_id"`
	NodeID        string                                   `json:"node_id"`
	OperationID   string                                   `json:"operation_id"`
	CommandSHA256 string                                   `json:"command_sha256"`
	Command       hostruntime.CheckpointDamageFenceCommand `json:"command"`
	Result        *hostruntime.CheckpointDamageFenceResult `json:"result,omitempty"`
	Notice        checkpoint.DamageTenantNotice            `json:"notice"`
	// OperatorDisposal: the held bytes wait for a platform operator (S5).
	OperatorDisposal  bool   `json:"operator_disposal"`
	Deletion          string `json:"deletion_operation_id,omitempty"`
	recoveryOperation string
}

const checkpointDamageFenceColumns = "checkpoint_id,machine_id,node_id,project_id,resume_operation_id,challenge_id,class,operation_id,command_sha256,command,receipt,reason,disk_data_preserved,operator_disposal,COALESCE(deletion_operation_id,''),COALESCE(recovery_operation_id,'')"

func scanCheckpointDamageFence(row scanner, extra ...any) (CheckpointDamageFenceOperation, error) {
	var f CheckpointDamageFenceOperation
	var project, resumeID, challenge, class string
	var command []byte
	var receipt []byte
	dest := []any{&f.CheckpointID, &f.MachineID, &f.NodeID, &project, &resumeID, &challenge, &class, &f.OperationID, &f.CommandSHA256, &command, &receipt, &f.Notice.Reason, &f.Notice.DiskDataPreserved, &f.OperatorDisposal, &f.Deletion, &f.recoveryOperation}
	if e := row.Scan(append(dest, extra...)...); e != nil {
		return f, e
	}
	if json.Unmarshal(command, &f.Command) != nil || f.CommandSHA256 == "" || f.Command.SHA256() != f.CommandSHA256 {
		return f, ErrConflict
	}
	// Do not trust denormalized policy or routing columns independently
	// of the command. These fields drive tenant notices and quota attribution.
	resume := f.Command.Resume()
	source := resume.Manifest.Source
	d := f.Command.Observation.Diagnosis
	notice, ok := checkpoint.DamageTenantNoticeFor(d)
	if !ok || !validDamageReport(f.Command.Observation) || notice != f.Notice || checkpoint.DamageOperatorDisposal(d) != f.OperatorDisposal ||
		f.CheckpointID != resume.Manifest.CheckpointID || f.MachineID != source.MachineID || f.NodeID != source.NodeID || project != source.ProjectID ||
		f.OperationID != f.Command.OperationID || resumeID != resume.Identity.OperationID || challenge != f.Command.Observation.Probe.ChallengeID || class != d.Class {
		return f, ErrConflict
	}
	if receipt != nil {
		var r hostruntime.CheckpointDamageFenceResult
		if json.Unmarshal(receipt, &r) != nil || !r.ValidFor(f.Command) {
			return f, ErrConflict
		}
		f.Result = &r
	}
	return f, nil
}

// checkpointDamageEligible returns the latest accepted diagnosis of r when it
// may be fenced: r is the machine's current pre-claim resume with no
// refusal observation, the diagnosis names exactly r's resume, its class is
// a damage class, and a D5 read failure is persistent under the policy.
// held is true when a damage diagnosis exists but is not yet fenceable (a
// D5 that is not persistent or an observation outside pre-claim ownership).
func checkpointDamageEligible(ctx context.Context, tx *sql.Tx, r CheckpointOperation, p checkpoint.DamagePolicy) (o hostruntime.CheckpointDamageObservation, ok, held bool, err error) {
	if r.State != "resuming" || r.RefusalObservation != nil || r.ResumeCommand == nil || r.ResumeCommand.CheckpointResume == nil {
		return o, false, false, nil
	}
	rows, e := tx.QueryContext(ctx, `SELECT observation FROM checkpoint_damage_diagnoses WHERE checkpoint_id=$1 ORDER BY recorded_at DESC,challenge_id LIMIT $2`, r.ID, checkpointDamageDiagnosisLimit+1)
	if e != nil {
		return o, false, false, e
	}
	defer rows.Close()
	var all []checkpoint.DamageDiagnosis
	first := true
	for rows.Next() {
		var raw []byte
		if e = rows.Scan(&raw); e != nil {
			return o, false, false, e
		}
		var x hostruntime.CheckpointDamageObservation
		if json.Unmarshal(raw, &x) != nil || !validDamageReport(x) {
			return o, false, false, ErrConflict
		}
		// Q10 survives later diagnoses, including an apparently repaired
		// journal. Never decide from a truncated checkpoint history.
		if len(all) >= checkpointDamageDiagnosisLimit {
			return o, false, false, ErrConflict
		}
		if checkpoint.DamageJournalHold(x.Diagnosis) {
			return o, false, false, nil
		}
		if first {
			o, first = x, false
		}
		all = append(all, x.Diagnosis)
	}
	if e = rows.Err(); e != nil {
		return o, false, false, e
	}
	if first || !sameCheckpointJSON(o.Probe.Resume, r.ResumeCommand.CheckpointResume) || !checkpoint.DamageFenceable(o.Diagnosis) {
		return o, false, false, nil
	}
	if !checkpoint.DamagePreclaimOwnership(o.Diagnosis) {
		return o, false, true, nil
	}
	if o.Diagnosis.Class == checkpoint.DamageD5 && !checkpoint.DamageD5Persistent(all, p) {
		return o, false, true, nil
	}
	return o, true, false, nil
}

// The checkpoint row is locked before a grant, first completion or
// transfer of quota attribution. A matching operation ID alone does not
// prove that the fence was issued for this assignment.
func checkpointDamageFenceBound(ctx context.Context, tx *sql.Tx, r CheckpointOperation, f CheckpointDamageFenceOperation) error {
	c := r.ResumeCommand
	if c == nil || !c.Valid() || c.Version != 5 || c.CheckpointResume == nil ||
		f.CheckpointID != r.ID || f.MachineID != r.MachineID || f.NodeID != r.NodeID ||
		f.Command.Resume().Manifest.Source.ProjectID != r.ProjectID || !sameCheckpointJSON(f.Command.Resume(), c.CheckpointResume) {
		return ErrConflict
	}
	return checkpointJournalClear(ctx, tx, r.ID)
}

func damageResumeAssigned(m Machine, c *Command) bool {
	return c != nil && m.CurrentOperationID == c.OperationID && m.AssignmentID == c.AssignmentID && m.Generation == c.Generation && m.AssignmentEpoch == c.Epoch && m.NodeGenerationSHA256 == c.NodeGeneration
}

// checkpointDamageFenceCurrent is checkpointPrelaunchCurrent for a fencing
// row: the machine still runs nothing and holds its pre-claim compute.
func checkpointDamageFenceCurrent(ctx context.Context, tx *sql.Tx, r CheckpointOperation, f CheckpointDamageFenceOperation) (Machine, error) {
	var zero Machine
	c := r.ResumeCommand
	if r.ResumeReceipt != nil || r.SuspendReceipt == nil || r.CleanupCommand != nil || r.AbortCommand != nil || r.RefusalObservation != nil || r.State != "damage_fencing" {
		return zero, ErrConflict
	}
	if err := checkpointDamageFenceBound(ctx, tx, r, f); err != nil {
		return zero, err
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1`, r.MachineID))
	if e != nil {
		return zero, e
	}
	if !damageResumeAssigned(m, c) || m.DesiredState != "running" || m.ObservedState != "resuming" {
		return zero, ErrConflict
	}
	var held, stop bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL),EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2)`, m.ID, c.OperationID).Scan(&held, &stop); e != nil {
		return zero, e
	}
	if !held || stop {
		return zero, ErrConflict
	}
	return m, nil
}

// FenceCheckpointDamage admits a project writer's damage fence of the
// machine's held pre-claim resume (§4.1 checkpoint-damage-fence). It is
// idempotent by key. Nothing changes on the host until the node delivers it.
func (s *Store) FenceCheckpointDamage(ctx context.Context, actor, project, machine, key string) (_ CheckpointDamageFenceOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero CheckpointDamageFenceOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return zero, false, e
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-damage-fence:"+project+":"+key); e != nil {
		return zero, false, e
	}
	var op string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.damage-fence' AND idempotency_key=$2`, project, key).Scan(&op, &old)
	if e == nil {
		if !bytes.Equal(old, hash[:]) {
			return zero, false, ErrConflict
		}
		f, e := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE operation_id=$1`, op))
		if e != nil {
			return zero, false, e
		}
		return confirmedRelease(f, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return zero, false, e
	}
	var node, pool string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); e != nil {
		return zero, false, ErrUnauthorized
	}
	if e = lockAdmissionNode(ctx, tx, node); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); e != nil {
		return zero, false, e
	}
	if e = rebootUnfenced(ctx, tx, machine); e != nil {
		return zero, false, e
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='resuming' FOR UPDATE`, machine))
	if errors.Is(e, sql.ErrNoRows) {
		return zero, false, ErrConflict
	}
	if e != nil {
		return zero, false, e
	}
	if _, e = checkpointPrelaunchCurrent(ctx, tx, r); e != nil {
		return zero, false, e
	}
	if r.AbortCommand != nil {
		return zero, false, ErrConflict
	}
	var fenced bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_damage_fences WHERE checkpoint_id=$1 OR resume_operation_id=$2)`, r.ID, r.ResumeCommand.OperationID).Scan(&fenced); e != nil || fenced {
		if e == nil {
			e = ErrConflict
		}
		return zero, false, e
	}
	o, ok, _, e := checkpointDamageEligible(ctx, tx, r, s.checkpointDamagePolicy())
	if e != nil {
		return zero, false, e
	}
	if !ok {
		return zero, false, ErrConflict
	}
	if capable, e := checkpointDamageFenceCapable(ctx, tx, r.NodeID); e != nil || !capable {
		if e == nil {
			e = ErrConflict
		}
		return zero, false, e
	}
	notice, ok := checkpoint.DamageTenantNoticeFor(o.Diagnosis)
	if !ok {
		return zero, false, ErrConflict
	}
	op, e = id()
	if e != nil {
		return zero, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	command := hostruntime.CheckpointDamageFenceCommand{Version: 1, OperationID: op, Observation: o, IssuedAt: now}
	if !command.Valid() {
		return zero, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.damage-fence',$3,$4,$5)`, op, project, key, hash[:], string(raw)); e != nil {
		return zero, false, e
	}
	body, _ := json.Marshal(command)
	operator := checkpoint.DamageOperatorDisposal(o.Diagnosis)
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_damage_fences(checkpoint_id,machine_id,project_id,node_id,resume_operation_id,requested_by,operation_id,challenge_id,class,reason,disk_data_preserved,operator_disposal,command,command_sha256) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, r.ID, machine, project, r.NodeID, r.ResumeCommand.OperationID, actor, op, o.Probe.ChallengeID, o.Diagnosis.Class, notice.Reason, notice.DiskDataPreserved, operator, string(body), command.SHA256()); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='damage_fencing' WHERE id=$1`, r.ID); e != nil {
		return zero, false, e
	}
	// The requested event carries the command digest only: the command
	// embeds host identities a tenant never sees.
	requested, _ := json.Marshal(map[string]string{"machine_id": machine, "checkpoint_id": r.ID, "command_sha256": command.SHA256()})
	if e = observationEvent(ctx, tx, op, "operation.requested", 0, requested); e != nil {
		return zero, false, e
	}
	out := CheckpointDamageFenceOperation{CheckpointID: r.ID, MachineID: machine, NodeID: r.NodeID, OperationID: op, CommandSHA256: command.SHA256(), Command: command, Notice: notice, OperatorDisposal: operator}
	event := audit.User(actor, "checkpoint.damage.fence", audit.OutcomeAccepted).Target(project, machine).Operation(op).With("checkpoint_id", r.ID).With("reason", notice.Reason)
	return confirmedRelease(out, false, audit.RecordAndCommit(ctx, tx, event))
}

// NextCheckpointDamageFence returns the oldest pending fence of the node.
func (s *Store) NextCheckpointDamageFence(ctx context.Context, leaf *x509.Certificate) (*CheckpointDamageFenceOperation, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return nil, e
	}
	f, e := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE node_id=$1 AND receipt IS NULL ORDER BY requested_at,checkpoint_id LIMIT 1`, node))
	if errors.Is(e, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &f, nil
}

// AuthorizeCheckpointDamageFence grants one fence execution to the node of
// the checkpoint while the fence is pending and the machine still holds the
// pre-claim resume.
func (s *Store) AuthorizeCheckpointDamageFence(ctx context.Context, leaf *x509.Certificate, id, hash string) (executiongrant.Grant, error) {
	var zero executiongrant.Grant
	if s.signer == nil {
		return zero, ErrNoCapacity
	}
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) {
		return zero, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return zero, e
	}
	f, e := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE checkpoint_id=$1 FOR UPDATE`, r.ID))
	if errors.Is(e, sql.ErrNoRows) {
		// The node owns the checkpoint (checkpointNode); no fence is
		// admitted for it.
		return zero, ErrConflict
	}
	if e != nil {
		return zero, e
	}
	if f.Result != nil || f.CommandSHA256 != hash || !checkpoint.DamagePreclaimOwnership(f.Command.Observation.Diagnosis) {
		return zero, ErrConflict
	}
	if _, e = checkpointDamageFenceCurrent(ctx, tx, r, f); e != nil {
		return zero, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, e
	}
	now = now.UTC()
	resume := f.Command.Resume()
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointDamageFenceScope, hash, r.NodeID, resume.Identity.NodeGenerationSHA256, f.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		return zero, e
	}
	if e = tx.Commit(); e != nil {
		return zero, e
	}
	return g, nil
}

// CompleteCheckpointDamageFence records the helper's fence receipt, once. A
// replay of the same receipt answers replay=true.
func (s *Store) CompleteCheckpointDamageFence(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointDamageFenceResult) (CheckpointDamageFenceOperation, bool, error) {
	var zero CheckpointDamageFenceOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Command.Resume().Manifest.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	f, e := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE checkpoint_id=$1 FOR UPDATE`, r.ID))
	if errors.Is(e, sql.ErrNoRows) {
		return zero, false, ErrConflict
	}
	if e != nil {
		return zero, false, e
	}
	if !input.ValidFor(f.Command) {
		return zero, false, ErrConflict
	}
	if f.Result != nil {
		if !sameCheckpointJSON(f.Result, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(f, true, tx.Commit())
	}
	m, e := checkpointDamageFenceCurrent(ctx, tx, r, f)
	if e != nil {
		return zero, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	class := f.Command.Observation.Diagnosis.Class
	var before string
	var sequence sql.NullInt64
	if class == checkpoint.DamageD4 || class == checkpoint.DamageD7 {
		// Q5 (decided 2026-12-06): a substituted inode or directory, changed
		// metadata, or invalid provenance is a security incident. The node is
		// cordoned when it was active (no new placement or runtime state; stop
		// and delete stay allowed) until an administrator reviews it and
		// re-enables it through the capacity configuration, and the incident is
		// recorded in the audit log. A cold restart from the source owner's
		// pair stays allowed for this machine (S3).
		var requester string
		if e = tx.QueryRowContext(ctx, `SELECT requested_by FROM checkpoint_damage_fences WHERE checkpoint_id=$1`, r.ID).Scan(&requester); e != nil {
			return zero, false, e
		}
		before, sequence, e = checkpointDamageIncidentCordon(ctx, tx, r.NodeID, requester)
		if e != nil {
			return zero, false, e
		}
	}
	receipt, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_damage_fences SET receipt=$2,completed_at=$3,incident_sequence=$4 WHERE checkpoint_id=$1 AND receipt IS NULL`, r.ID, string(receipt), now, sequence); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='damage_fenced' WHERE id=$1 AND state='damage_fencing'`, r.ID); e != nil {
		return zero, false, e
	}
	observed := "checkpoint_lost"
	if f.Notice.DiskDataPreserved {
		observed = "checkpoint_damaged"
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='suspended',desired_revision=desired_revision+1,observed_state=$2,observed_at=$3,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, observed, now); e != nil {
		return zero, false, e
	}
	// The pre-claim resume's compute is released, as an abort releases it;
	// every disk and checkpoint hold stays.
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=$2 WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL`, m.ID, now); e != nil {
		return zero, false, e
	}
	notice, _ := json.Marshal(map[string]any{"machine_id": m.ID, "checkpoint_id": r.ID, "reason": f.Notice.Reason, "disk_data_preserved": f.Notice.DiskDataPreserved, "state": observed})
	var fenceRevision int64
	for _, transition := range []struct{ id, state string }{{r.ResumeCommand.OperationID, "canceled"}, {f.OperationID, "succeeded"}} {
		var revision int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status=$2,revision=revision+1,observed_state=$3 WHERE id=$1 RETURNING revision`, transition.id, transition.state, string(notice)).Scan(&revision); e != nil {
			return zero, false, e
		}
		if e = observationEvent(ctx, tx, transition.id, "operation.transitioned", revision, notice); e != nil {
			return zero, false, e
		}
		fenceRevision = revision
	}
	// §4.3: the tenant event, with the class-level reason only.
	if e = observationEvent(ctx, tx, f.OperationID, "machine.checkpoint_damaged", fenceRevision, notice); e != nil {
		return zero, false, e
	}
	f.Result = &input
	if class != checkpoint.DamageD4 && class != checkpoint.DamageD7 {
		return confirmedRelease(f, false, tx.Commit())
	}
	return confirmedRelease(f, false, audit.RecordAndCommit(ctx, tx, audit.System("control-plane", "checkpoint.damage.incident", audit.OutcomeSucceeded).Target(r.ProjectID, m.ID).Operation(f.OperationID).With("checkpoint_id", r.ID, "class", class, "node_id", r.NodeID, "node_mode", before)))
}

// checkpointDamageIncidentCordon puts node into the cordoned maintenance mode
// when it is active, recorded as a transition of source checkpoint_damage by
// the user who requested the fence, and returns the prior mode and new sequence. A node in
// a maintenance mode already admits no new placement and is left as it is.
// The caller holds the node's identity row lock (checkpointNode), the order
// SetNodeMaintenanceMode uses.
func checkpointDamageIncidentCordon(ctx context.Context, tx *sql.Tx, node, actor string) (string, sql.NullInt64, error) {
	var none sql.NullInt64
	var maintenance, drain bool
	e := tx.QueryRowContext(ctx, `SELECT maintenance,drain_only FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&maintenance, &drain)
	if errors.Is(e, sql.ErrNoRows) {
		return nodeModeUnconfigured, none, nil
	}
	if e != nil {
		return "", none, e
	}
	from := nodeMode(maintenance, drain)
	if from != NodeModeActive {
		return from, none, nil
	}
	if _, e = tx.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true,drain_only=false WHERE node_id=$1`, node); e != nil {
		return "", none, e
	}
	seq, _, e := recordMaintenanceTransition(ctx, tx, node, from, NodeModeCordoned, maintenanceSourceCheckpointDamage, actor)
	if e != nil {
		return "", none, e
	}
	return from, sql.NullInt64{Int64: seq, Valid: true}, nil
}

// deleteDamagedCheckpointMachine is the tenant delete of a fenced checkpoint
// (§4.1 checkpoint-delete after the fence). Only a class whose bytes wait for
// a platform operator is admitted in S2: the machine moves to
// awaiting_operator_disposal and its checkpoint holds are charged to the
// platform account (Q7). Every hold stays unreleased (§4.2), and the
// machine's desired state stays suspended so no node action follows. A
// typed class waits for the typed damaged collection (S4).
func (s *Store) deleteDamagedCheckpointMachine(ctx context.Context, tx *sql.Tx, project, key string, hash []byte, raw []byte, m Machine) (CheckpointOperation, string, error) {
	var zero CheckpointOperation
	f, e := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE machine_id=$1 AND resume_operation_id=$2 FOR UPDATE`, m.ID, m.CurrentOperationID))
	if errors.Is(e, sql.ErrNoRows) {
		return zero, "", ErrConflict
	}
	if e != nil {
		return zero, "", e
	}
	if f.Result == nil || f.Deletion != "" || f.recoveryOperation != "" || !f.OperatorDisposal || m.DesiredState != "suspended" || (m.ObservedState != "checkpoint_damaged" && m.ObservedState != "checkpoint_lost") {
		return zero, "", ErrConflict
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, f.CheckpointID))
	if e != nil {
		return zero, "", e
	}
	if err := checkpointDamageFenceBound(ctx, tx, r, f); err != nil {
		return zero, "", err
	}
	if _, err := checkpointDamageHistory(ctx, tx, f); err != nil {
		return zero, "", err
	}
	if !damageResumeAssigned(m, r.ResumeCommand) || r.State != "damage_fenced" || r.MachineID != m.ID || r.ProjectID != project || f.Notice.DiskDataPreserved != (m.ObservedState == "checkpoint_damaged") {
		return zero, "", ErrConflict
	}
	op, e := id()
	if e != nil {
		return zero, "", e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, "", e
	}
	now = now.UTC()
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.delete',$3,$4,$5)`, op, project, key, hash, string(raw)); e != nil {
		return zero, "", e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_damage_fences SET deletion_operation_id=$2,deletion_requested_at=$3 WHERE checkpoint_id=$1 AND deletion_operation_id IS NULL`, f.CheckpointID, op, now); e != nil {
		return zero, "", e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET observed_state='awaiting_operator_disposal',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, now); e != nil {
		return zero, "", e
	}
	requested, _ := json.Marshal(map[string]any{"machine_id": m.ID, "checkpoint_id": f.CheckpointID, "state": "awaiting_operator_disposal", "quota_attribution": "platform"})
	if e = observationEvent(ctx, tx, op, "operation.requested", 0, requested); e != nil {
		return zero, "", e
	}
	return r, op, nil
}

// checkpointDamageView fills m.CheckpointDamage for a machine whose current
// resume is held on a damage diagnosis or fenced. It changes nothing.
func (s *Store) checkpointDamageView(ctx context.Context, tx *sql.Tx, m *Machine) error {
	switch m.ObservedState {
	case "resuming", "checkpoint_damaged", "checkpoint_lost", "awaiting_operator_disposal":
	default:
		return nil
	}
	f, e := scanCheckpointDamageFence(tx.QueryRowContext(ctx, `SELECT `+checkpointDamageFenceColumns+` FROM checkpoint_damage_fences WHERE machine_id=$1 AND resume_operation_id=$2`, m.ID, m.CurrentOperationID))
	if e == nil {
		if _, err := checkpointDamageHistory(ctx, tx, f); err != nil {
			if errors.Is(err, ErrConflict) {
				m.CheckpointDamage = nil
				return nil
			}
			return err
		}
		operator := f.OperatorDisposal
		v := &MachineCheckpointDamage{State: "fencing", Reason: f.Notice.Reason, DiskDataPreserved: f.Notice.DiskDataPreserved, OperatorDisposal: operator, QuotaAttribution: "project", FenceOperationID: f.OperationID}
		switch {
		case f.recoveryOperation != "":
			v.State = "recovery_pending"
			m.LifecycleOperationID = f.recoveryOperation
		case f.Deletion != "":
			v.State, v.QuotaAttribution = "awaiting_operator_disposal", "platform"
			m.LifecycleOperationID = f.Deletion
		case f.Result != nil:
			v.State = "fenced"
			v.DeleteAvailable = operator && m.DesiredState == "suspended"
			m.LifecycleOperationID = f.OperationID
		default:
			m.LifecycleOperationID = f.OperationID
		}
		m.CheckpointDamage = v
		return nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	if m.ObservedState != "resuming" {
		return nil
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='resuming' AND resume_operation_id=$2`, m.ID, m.CurrentOperationID))
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	o, ok, held, e := checkpointDamageEligible(ctx, tx, r, s.checkpointDamagePolicy())
	if e != nil || !ok && !held {
		return e
	}
	notice, has := checkpoint.DamageTenantNoticeFor(o.Diagnosis)
	if !has {
		return nil
	}
	if ok {
		if _, e = checkpointPrelaunchCurrent(ctx, tx, r); e != nil {
			ok = false
		}
	}
	if ok {
		if ok, e = checkpointDamageFenceCapable(ctx, tx, r.NodeID); e != nil {
			return e
		}
	}
	m.CheckpointDamage = &MachineCheckpointDamage{State: "diagnosed", Reason: notice.Reason, DiskDataPreserved: notice.DiskDataPreserved, FenceAvailable: ok, OperatorDisposal: checkpoint.DamageOperatorDisposal(o.Diagnosis), QuotaAttribution: "project"}
	return nil
}
