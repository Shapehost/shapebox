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

// TransitionOperation preserves the distinct mixed-generation command and receipt.
type TransitionOperation struct {
	CheckpointID string                              `json:"checkpoint_id"`
	Command      Command                             `json:"command"`
	Result       *hostruntime.TransitionResumeResult `json:"result,omitempty"`
}

// admitCheckpointTransitionTx remains unexported until the entire signed host
// lifecycle is installed. Admission reserves full target-copy debt atomically.
func (s *Store) admitCheckpointTransitionTx(ctx context.Context, tx *sql.Tx, actor, project, machine, key, preparation string) (TransitionOperation, bool, error) {
	var empty TransitionOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) || !commandID.MatchString(preparation) {
		return empty, false, ErrInvalid
	}
	if e := idleLock(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	if e := member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine, "preparation_id": preparation})
	hash := sha256.Sum256(raw)
	if e := machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if _, e := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-checkpoint-transition:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var op string
	var previous []byte
	e := tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint-transition' AND idempotency_key=$2`, project, key).Scan(&op, &previous)
	if e == nil {
		if !bytes.Equal(hash[:], previous) {
			return empty, false, ErrConflict
		}
		r, e := readTransitionOperation(ctx, tx, op)
		return r, true, e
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
	// CKP-22: a transition resume restores a RAM checkpoint too.
	if e = hostStackResumeAdmissible(ctx, tx, node); e != nil {
		return empty, false, e
	}
	var cap Capacity
	if e = tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,maintenance FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&cap.VCPUs, &cap.MemoryMiB, &cap.DiskMiB, &cap.Maintenance); e != nil {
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
	if e = bodyRecordOwned(ctx, tx, ownedTransitionPreparation, preparation, machine, project); e != nil {
		return empty, false, e
	}
	prep, e := readTransitionPreparation(ctx, tx, preparation)
	if e != nil {
		return empty, false, e
	}
	if prep.ProjectID != project || prep.MachineID != machine || prep.AcceptedAt == nil || prep.Evidence.NodeID != node {
		return empty, false, ErrConflict
	}
	if e = transitionPreparationFresh(ctx, tx, prep); e != nil {
		return empty, false, e
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND state='resume_retryable' FOR UPDATE`, prep.Evidence.CheckpointID, machine))
	if e != nil {
		return empty, false, e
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
	if cap.Maintenance || old.ReservedVCPUs > cap.VCPUs-nu.VCPUs || old.ReservedMemoryMiB > cap.MemoryMiB-nu.MemoryMiB {
		return empty, false, ErrNoCapacity
	}
	additionalDisk := int64(0)
	{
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
	var policyRaw []byte
	if e = tx.QueryRowContext(ctx, `SELECT policy FROM checkpoint_transition_policies WHERE id=$1`, prep.PolicyID).Scan(&policyRaw); e != nil {
		return empty, false, e
	}
	var policy hostruntime.CheckpointTransitionPolicy
	if json.Unmarshal(policyRaw, &policy) != nil {
		return empty, false, ErrConflict
	}
	transitionID, e := id()
	if e != nil {
		return empty, false, e
	}
	c, e := buildTransitionCommand(old, r, prep, policy, operation, assignment, transitionID, now)
	if e != nil {
		return empty, false, e
	}
	if e = qualifiedRuntimeProfile(ctx, tx, node, c.Template); e != nil {
		return empty, false, e
	}
	if e = qualifiedNetwork(ctx, tx, node, c.Template.NetworkMode); e != nil {
		return empty, false, e
	}
	// The exact values this admission replaces, for a later cancellation of an
	// admission that never obtained launch authority (G18). Read under the
	// machine and checkpoint locks, before the first write.
	var admittedFrom []byte
	if e = tx.QueryRowContext(ctx, transitionAdmittedFromQuery, machine, r.ID).Scan(&admittedFrom); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,previous_operation_id) VALUES($1,$2,$3,$4,$5,1,$6,$7)`, operation, machine, node, assignment, c.Generation, c.NodeGeneration, old.OperationID); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET current_operation_id=$2,assignment_id=$3,generation=$4,node_generation_sha256=$5,desired_state='running',desired_revision=desired_revision+1,observed_state='resuming',observed_at=NULL,runtime_started_at=NULL,runtime_stopped_at=NULL WHERE id=$1`, machine, operation, assignment, c.Generation, c.NodeGeneration); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1 AND released_at IS NULL`, machine); e != nil {
		return empty, false, e
	}
	command, _ := json.Marshal(c)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='transitioning',resume_operation_id=$2,resume_command=$3,resume_issuer_id=$4,resume_receipt=NULL,refusal_probe=NULL,refusal_observation=NULL WHERE id=$1`, r.ID, operation, string(command), actor); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,additional_disk_mib) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, operation, r.ID, project, machine, node, actor, string(command), additionalDisk); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_attempts(operation_id,preparation_id,policy_id,transition_id,admitted_from) VALUES($1,$2,$3,$4,$5)`, operation, prep.ID, prep.PolicyID, transitionID, string(admittedFrom)); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, operation, "operation.requested", 0, command); e != nil {
		return empty, false, e
	}
	return TransitionOperation{CheckpointID: r.ID, Command: c}, false, nil
}
func readTransitionOperation(ctx context.Context, tx *sql.Tx, operation string) (TransitionOperation, error) {
	var r TransitionOperation
	var raw, result []byte
	e := tx.QueryRowContext(ctx, `SELECT a.checkpoint_id,a.command,t.result FROM checkpoint_resume_attempts a JOIN checkpoint_transition_attempts t ON t.operation_id=a.operation_id WHERE a.operation_id=$1`, operation).Scan(&r.CheckpointID, &raw, &result)
	if e != nil {
		return r, e
	}
	if json.Unmarshal(raw, &r.Command) != nil || r.Command.Version != 7 || !r.Command.Valid() {
		return TransitionOperation{}, ErrConflict
	}
	if len(result) > 0 && (json.Unmarshal(result, &r.Result) != nil || r.Result == nil || !r.Result.ValidFor(*r.Command.CheckpointTransition)) {
		return TransitionOperation{}, ErrConflict
	}
	return r, nil
}
func buildTransitionCommand(old Command, r CheckpointOperation, prep TransitionPreparation, policy hostruntime.CheckpointTransitionPolicy, operation, assignment, transitionID string, now time.Time) (Command, error) {
	if r.SuspendReceipt == nil || r.RetryOwnership == nil || len(r.RetryOwnership.RetiredAttempts) == 0 {
		return Command{}, ErrConflict
	}
	manifest := r.SuspendReceipt.Manifest
	prior := *r.RetryOwnership
	c := old
	c.Version = 7
	c.Action = "machine.checkpoint-transition"
	c.CheckpointResume = nil
	c.CheckpointColdRecovery = nil
	c.ColdOrigin = nil
	c.PublicationRestore = nil
	c.RestoreIdentity = nil
	c.RestoreProjectID = ""
	c.SnapshotID = ""
	c.SnapshotManifestSHA256 = ""
	c.OperationID = operation
	c.AssignmentID = assignment
	c.Epoch = 1
	c.Generation = old.Generation + 1
	c.PreviousOperationID = old.OperationID
	c.PreviousCommandSHA256 = old.SHA256()
	c.DiskOwnerOperationID = manifest.Source.DiskOwnerOperationID
	c.NodeGeneration = prep.Evidence.TargetNodeGenerationSHA256
	c.Template.ArtifactPolicyID = prep.ArtifactPolicyID
	c.Artifacts, _ = json.Marshal(prep.Evidence.Target.Qualification.Artifacts)
	identity := checkpoint.ResumeIdentity{OperationID: operation, AssignmentID: assignment, AssignmentEpoch: 1, MachineGeneration: c.Generation, NodeGenerationSHA256: c.NodeGeneration, PreviousRetirementSHA256: prior.RetiredAttempts[len(prior.RetiredAttempts)-1].SHA256()}
	proof := checkpoint.ResumeTransitionProof{Version: 1, TransitionID: transitionID, ManifestSHA256: manifest.SHA256(), PriorOwnershipSHA256: checkpoint.OwnershipSHA256(prior), PriorRevision: prior.Revision, SourceNodeGenerationSHA256: manifest.Source.NodeGenerationSHA256, TargetNodeGenerationSHA256: c.NodeGeneration, PolicySHA256: policy.SHA256(), EvidenceSHA256: prep.Evidence.SHA256(), OperationID: operation, AssignmentID: assignment, AssignmentEpoch: 1, MachineGeneration: c.Generation}
	resume := hostruntime.TransitionResumeCommand{Version: 1, TargetArtifactPolicyID: prep.ArtifactPolicyID, PreparationID: prep.ID, ProfileSHA256: manifest.Source.ProfileSHA256, Manifest: manifest, ManifestSHA256: manifest.SHA256(), Identity: identity, PriorOwnership: prior, Proof: proof, Policy: policy, Evidence: prep.Evidence, CurrentCompatibility: prep.Evidence.Target.Compatibility, IssuedAt: now.UTC()}
	c.CheckpointTransition = &resume
	resume.MachineCommandSHA256 = c.MachineCommandPreimageSHA256()
	if !c.Valid() {
		return Command{}, ErrConflict
	}
	return c, nil
}
