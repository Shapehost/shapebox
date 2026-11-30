package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"time"
)

// checkpointResumeEligible admits and delivers an ordinary same-host resume.
// A draining node permits it: the checkpoint is already bound to this host.
// The CKP-22 host-stack guard comes first, so an out-of-band host change is
// refused with its typed reason rather than the generation mismatch it also
// causes.
func checkpointResumeEligible(ctx context.Context, tx *sql.Tx, c Command) error {
	if e := hostStackResumeAdmissible(ctx, tx, c.NodeID); e != nil {
		return e
	}
	return checkpointLaunchEligible(ctx, tx, c, true)
}

// checkpointLaunchEligible applies the strict qualification policy. Only an
// ordinary resume may pass drainPermitted; cold recovery boots a fresh runtime
// and stays refused in every maintenance mode.
func checkpointLaunchEligible(ctx context.Context, tx *sql.Tx, c Command, drainPermitted bool) error {
	var generation string
	e := tx.QueryRowContext(ctx, `SELECT n.reported_generation FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id JOIN node_artifact_policies p ON p.id=$2 JOIN node_capacities cap ON cap.node_id=n.id JOIN project_quotas quota ON quota.project_id=$5 WHERE n.id=$1 AND n.pool=$3 AND quota.pool=$3 AND (NOT cap.maintenance OR ($6 AND cap.drain_only)) AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND p.revoked_at IS NULL AND p.manifest=$4::jsonb AND q.receipt->'host_generation'->'artifacts'=p.manifest FOR SHARE OF p`, c.NodeID, c.Template.ArtifactPolicyID, c.Template.Pool, string(c.Artifacts), c.CheckpointResume.Manifest.Source.ProjectID, drainPermitted).Scan(&generation)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	if generation != c.NodeGeneration {
		return ErrNoCapacity
	}
	if e = qualifiedRuntimeProfile(ctx, tx, c.NodeID, c.Template); e != nil {
		return e
	}
	if e = qualifiedNetwork(ctx, tx, c.NodeID, c.Template.NetworkMode); e != nil {
		return e
	}
	return checkpointNetworkQualified(ctx, tx, c)
}

// checkpointGenerationChangeProbeAdmissible decides whether a resume refused
// only because the node now reports another host generation may still be
// admitted, for its refusal probe alone. It requires, from the node's current
// accepted qualification:
//   - every other launch condition, checked against the current generation;
//   - the checkpoint's host boot, host identity and architecture, which the
//     helper's refusal probe and abort require (a reboot strands the checkpoint
//     through the boot binding instead, CKP-06);
//   - a CPU identity (CPU model, flags and every microcode revision) other than
//     the checkpoint's, so the helper necessarily observes an incompatibility.
//
// Such an attempt can never restore RAM state on the new generation: its
// command names the source generation, which AuthorizeResume compares with
// the node's reported one, and the helper checks exact compatibility. It
// returns ErrNoCapacity, the refusal the resume already had, otherwise.
func checkpointGenerationChangeProbeAdmissible(ctx context.Context, tx *sql.Tx, c Command) error {
	if c.CheckpointResume == nil {
		return ErrNoCapacity
	}
	var reported string
	var raw []byte
	e := tx.QueryRowContext(ctx, `SELECT n.reported_generation,q.receipt->'host_generation' FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1 AND q.node_id=n.id AND q.generation_sha256=n.reported_generation AND q.accepted_at IS NOT NULL`, c.NodeID).Scan(&reported, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	var host hostruntime.HostGeneration
	if reported == c.NodeGeneration || json.Unmarshal(raw, &host) != nil {
		return ErrNoCapacity
	}
	source := c.CheckpointResume.Manifest.Compatibility
	if host.BootID != source.HostBootID || host.MachineIDHash != source.HostID || host.Architecture != source.Architecture || host.CPUIdentitySHA256 == source.CPUFingerprintSHA256 {
		return ErrNoCapacity
	}
	current := c
	current.NodeGeneration = reported
	return checkpointLaunchEligible(ctx, tx, current, true)
}

// Resume creates a new assignment and generation from an exact local checkpoint.
// It never converts an incompatible or unavailable checkpoint into a cold start.
func (s *Store) Resume(ctx context.Context, actor, project, machine, key string) (_ CheckpointOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return CheckpointOperation{}, false, e
	}
	defer tx.Rollback()
	r, replayed, e := s.resumeTx(ctx, tx, actor, project, machine, key, true)
	if e != nil {
		return r, replayed, e
	}
	return r, replayed, tx.Commit()
}
// probeChangedGeneration admits a probe-only attempt after a same-boot host
// generation change (checkpointGenerationChangeProbeAdmissible). Only an
// explicit resume passes true; an idle wake keeps the plain refusal.
func (s *Store) resumeTx(ctx context.Context, tx *sql.Tx, actor, project, machine, key string, probeChangedGeneration bool) (CheckpointOperation, bool, error) {
	var empty CheckpointOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	var e error
	if e = idleLock(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-resume:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var op string
	var previous []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.resume' AND idempotency_key=$2`, project, key).Scan(&op, &previous)
	if e == nil {
		if !bytes.Equal(hash[:], previous) {
			return empty, false, ErrConflict
		}
		r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=(SELECT checkpoint_id FROM checkpoint_resume_attempts WHERE operation_id=$1)`, op))
		if e != nil {
			return empty, false, e
		}
		var historicalCommand, historicalReceipt []byte
		if e = tx.QueryRowContext(ctx, `SELECT command,resume_receipt FROM checkpoint_resume_attempts WHERE operation_id=$1`, op).Scan(&historicalCommand, &historicalReceipt); e != nil {
			return empty, false, e
		}
		r.ResumeCommand = nil
		r.ResumeReceipt = nil
		r.ResumeRetirementCommand = nil
		r.ResumeRetirementReceipt = nil
		r.RetryOwnership = nil
		if json.Unmarshal(historicalCommand, &r.ResumeCommand) != nil || r.ResumeCommand == nil || !r.ResumeCommand.Valid() {
			return empty, false, ErrConflict
		}
		if len(historicalReceipt) > 0 && json.Unmarshal(historicalReceipt, &r.ResumeReceipt) != nil {
			return empty, false, ErrConflict
		}
		var retirementID string
		err := tx.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_resume_retirements WHERE resume_operation_id=$1 AND refusal IS NULL`, op).Scan(&retirementID)
		if err == nil {
			r, e = retirementOperation(ctx, tx, retirementID)
			if e != nil {
				return empty, false, e
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return empty, false, err
		}
		return r, true, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	var q Quota
	if e = tx.QueryRowContext(ctx, `SELECT machines,vcpus,memory_mib,disk_mib,pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&q.Machines, &q.VCPUs, &q.MemoryMiB, &q.DiskMiB, &q.Pool); e != nil {
		return empty, false, e
	}
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); e != nil {
		return empty, false, e
	}
	var cap Capacity
	var draining bool
	if e = tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,maintenance,drain_only FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&cap.VCPUs, &cap.MemoryMiB, &cap.DiskMiB, &cap.Maintenance, &draining); e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR UPDATE`, machine))
	if e != nil {
		return empty, false, e
	}
	if e = checkpointCollectionPending(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	if m.DesiredState != "suspended" || m.ObservedState != "suspended" || m.Generation >= 1024 {
		return empty, false, ErrConflict
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state IN ('suspended','resume_retryable') FOR UPDATE`, machine))
	if e != nil {
		return empty, false, e
	}
	if r.SuspendReceipt == nil || r.SuspendCommand == nil || !r.SuspendReceipt.ValidFor(*r.SuspendCommand) {
		return empty, false, ErrConflict
	}
	retry := r.State == "resume_retryable"
	if !retry && r.Discovery.Source.StartOperationID != m.CurrentOperationID {
		return empty, false, ErrConflict
	}
	if retry && (r.RetryOwnership == nil || r.ResumeRetirementReceipt == nil || r.ResumeCommand == nil || r.ResumeCommand.OperationID != m.CurrentOperationID || !r.RetryOwnership.ValidFor(r.SuspendReceipt.Manifest) || r.RetryOwnership.Phase != "resume_retryable") {
		return empty, false, ErrConflict
	}
	old, e := loadCommand(ctx, tx, node, m.CurrentOperationID)
	if e != nil {
		return empty, false, e
	}
	var held bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NOT NULL)`, machine).Scan(&held); e != nil {
		return empty, false, e
	}
	if !held {
		return empty, false, ErrConflict
	}
	pu, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return empty, false, e
	}
	nu, e := usage(ctx, tx, "node_id", node)
	if e != nil {
		return empty, false, e
	}
	if old.ReservedVCPUs > q.VCPUs-pu.VCPUs || old.ReservedMemoryMiB > q.MemoryMiB-pu.MemoryMiB {
		return empty, false, ErrQuotaExceeded
	}
	// Draining refuses new placement but keeps this machine's same-host resume.
	if cap.Maintenance && !draining || old.ReservedVCPUs > cap.VCPUs-nu.VCPUs || old.ReservedMemoryMiB > cap.MemoryMiB-nu.MemoryMiB {
		return empty, false, ErrNoCapacity
	}
	additionalDisk := int64(0)
	if retry {
		additionalDisk = old.Template.MemoryMiB + old.Template.DiskMiB + 64
		if additionalDisk > q.DiskMiB-pu.DiskMiB {
			return empty, false, ErrQuotaExceeded
		}
		if additionalDisk > cap.DiskMiB-nu.DiskMiB {
			return empty, false, ErrNoCapacity
		}
	}
	operation, e := id()
	if e != nil {
		return empty, false, e
	}
	assignment, e := id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	c := old
	c.CheckpointColdRecovery = nil
	c.CheckpointTransition = nil
	c.ColdOrigin = r.Discovery.ColdOrigin
	c.Version = 5
	c.Action = "machine.resume"
	c.OperationID = operation
	c.AssignmentID = assignment
	c.Generation = m.Generation + 1
	c.PreviousOperationID = old.OperationID
	c.PreviousCommandSHA256 = old.SHA256()
	c.DiskOwnerOperationID = r.Discovery.Source.DiskOwnerOperationID
	manifest := r.SuspendReceipt.Manifest
	resume := hostruntime.ResumeCommand{Version: 1, ProfileSHA256: r.Discovery.Source.ProfileSHA256, Manifest: manifest, ManifestSHA256: manifest.SHA256(), Identity: checkpoint.ResumeIdentity{OperationID: operation, AssignmentID: assignment, AssignmentEpoch: 1, MachineGeneration: c.Generation, NodeGenerationSHA256: c.NodeGeneration}, CurrentCompatibility: manifest.Compatibility, IssuedAt: now}
	if retry {
		resume.Version = 2
		resume.RetryOwnership = r.RetryOwnership
		history := r.RetryOwnership.RetiredAttempts
		if len(history) == 0 {
			return empty, false, ErrConflict
		}
		resume.Identity.PreviousRetirementSHA256 = history[len(history)-1].SHA256()
	}
	c.CheckpointResume = &resume
	resume.MachineCommandSHA256 = c.MachineCommandPreimageSHA256()
	if !c.Valid() {
		return empty, false, ErrConflict
	}
	if e = checkpointResumeEligible(ctx, tx, c); e != nil {
		// CKP-22 follow-up (rv847): after a same-boot host generation change
		// the attempt is admitted unchanged (it still names the source
		// generation) so that the helper's refusal probe can record
		// resume_refused, where abort and cold recovery start. Its warm
		// authorization keeps failing the generation check above.
		if !probeChangedGeneration || retry || !errors.Is(e, ErrNoCapacity) {
			return empty, false, e
		}
		if e = checkpointGenerationChangeProbeAdmissible(ctx, tx, c); e != nil {
			return empty, false, e
		}
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.resume',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,previous_operation_id) VALUES($1,$2,$3,$4,$5,1,$6,$7)`, operation, machine, node, assignment, c.Generation, c.NodeGeneration, old.OperationID); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET current_operation_id=$2,assignment_id=$3,generation=$4,desired_state='running',desired_revision=desired_revision+1,observed_state='resuming',observed_at=NULL,runtime_started_at=NULL,runtime_stopped_at=NULL WHERE id=$1`, machine, operation, assignment, c.Generation); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1 AND released_at IS NULL`, machine); e != nil {
		return empty, false, e
	}
	command, _ := json.Marshal(c)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='resuming',resume_operation_id=$2,resume_command=$3,resume_issuer_id=$4,resume_receipt=NULL,refusal_probe=NULL,refusal_observation=NULL WHERE id=$1`, r.ID, operation, string(command), actor); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,additional_disk_mib) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, operation, r.ID, project, machine, node, actor, string(command), additionalDisk); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, operation, "operation.requested", 0, command); e != nil {
		return empty, false, e
	}
	r.ResumeRetirementCommand = nil
	r.ResumeRetirementReceipt = nil
	r.RetryOwnership = nil
	r.ResumeReceipt = nil
	r.State = "resuming"
	r.ResumeCommand = &c
	return r, false, nil
}
