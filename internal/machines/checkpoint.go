package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CheckpointOperation is durable control-plane state, not a claim that guest
// memory has been saved. Only SuspendReceipt establishes verified source exit.
type CheckpointOperation struct {
	// AdmissionOperationID identifies a cancellation or deletion for request
	// correlation only. These operations need not issue a helper command.
	AdmissionOperationID    string                                         `json:"-"`
	ResumeRetirementCommand *hostruntime.CheckpointResumeRetirementCommand `json:"resume_retirement_command,omitempty"`
	ResumeRetirementReceipt *hostruntime.CheckpointResumeRetirementResult  `json:"resume_retirement_receipt,omitempty"`
	// ResumeRetirementRefusal is set only on the historical view of a refused
	// retirement operation (CKP-103); the current view never carries one.
	ResumeRetirementRefusal *hostruntime.CheckpointResumeRetirementRefusal `json:"resume_retirement_refusal,omitempty"`
	RetryOwnership          *checkpoint.Ownership                          `json:"retry_ownership,omitempty"`
	CollectCommand          *hostruntime.CheckpointCollectCommand          `json:"collect_command,omitempty"`
	CollectReceipt          *hostruntime.CheckpointCollectResult           `json:"collect_receipt,omitempty"`
	RefusalProbe            *hostruntime.CheckpointResumeRefusalProbe      `json:"refusal_probe,omitempty"`
	RefusalObservation      *hostruntime.CheckpointResumeRefusalResult     `json:"refusal_observation,omitempty"`
	AbortCommand            *hostruntime.CheckpointAbortCommand            `json:"abort_command,omitempty"`
	AbortReceipt            *hostruntime.CheckpointAbortResult             `json:"abort_receipt,omitempty"`
	RecoveryProbe           *hostruntime.CheckpointRecoveryProbe           `json:"recovery_probe,omitempty"`
	RecoveryObservation     *hostruntime.CheckpointRecoveryProbeResult     `json:"recovery_observation,omitempty"`
	CleanupCommand          *hostruntime.CheckpointCleanupCommand          `json:"cleanup_command,omitempty"`
	CleanupReceipt          *hostruntime.CheckpointCleanupResult           `json:"cleanup_receipt,omitempty"`
	ID                      string                                         `json:"id"`
	ProjectID               string                                         `json:"project_id"`
	MachineID               string                                         `json:"machine_id"`
	NodeID                  string                                         `json:"node_id"`
	IssuerID                string                                         `json:"-"`
	State                   string                                         `json:"state"`
	Discovery               hostruntime.CheckpointDiscovery                `json:"discovery"`
	SuspendCommand          *hostruntime.SuspendCommand                    `json:"suspend_command,omitempty"`
	SuspendReceipt          *hostruntime.SuspendResult                     `json:"suspend_receipt,omitempty"`
	ResumeCommand           *Command                                       `json:"resume_command,omitempty"`
	ResumeReceipt           *hostruntime.ResumeResult                      `json:"resume_receipt,omitempty"`
	CreatedAt               time.Time                                      `json:"created_at"`

	// SuspendFailure is the stage and class of a suspend that failed after
	// its intent or was refused because the intent is retained (CKP-105
	// follow-up S1). Optional; omitted when none was reported.
	SuspendFailure *CheckpointSuspendFailureSummary `json:"suspend_failure,omitempty"`
	// SuspendObservation is the class of the last recorded suspend recovery
	// observation (CKP-105 follow-up S2). Optional; omitted when none.
	SuspendObservation *CheckpointSuspendObservationSummary `json:"suspend_observation,omitempty"`
	// SuspendAbortCommand and SuspendAbortReceipt are the suspend abort
	// (CKP-105 follow-up S4) as the node delivers it. They carry host detail
	// (the observation's residue and runtime identity), so the tenant view
	// (TenantView) drops them and keeps only SuspendAbort.
	SuspendAbortCommand *hostruntime.SuspendAbortCommand `json:"suspend_abort_command,omitempty"`
	SuspendAbortReceipt *hostruntime.SuspendAbortResult  `json:"suspend_abort_receipt,omitempty"`
	// SuspendAbortRefusal is the helper's typed refusal of the abort, if any.
	SuspendAbortRefusal string `json:"-"`
	// SuspendAbort is the tenant-visible summary of the abort: its
	// operation, outcome and, once aborted, the reason the suspend failed.
	SuspendAbort *CheckpointSuspendAbortSummary `json:"suspend_abort,omitempty"`
}

const checkpointColumns = `id,project_id,machine_id,node_id,issuer_id,state,discovery,suspend_command,suspend_receipt,resume_command,resume_receipt,cleanup_command,cleanup_receipt,created_at,recovery_probe,recovery_observation,refusal_probe,refusal_observation,abort_command,abort_receipt,collect_command,collect_receipt,(SELECT command FROM checkpoint_resume_retirements WHERE resume_operation_id=machine_checkpoints.resume_operation_id AND refusal IS NULL),(SELECT result FROM checkpoint_resume_retirements WHERE resume_operation_id=machine_checkpoints.resume_operation_id AND refusal IS NULL),(SELECT retry_ownership FROM checkpoint_resume_retirements WHERE resume_operation_id=machine_checkpoints.resume_operation_id AND refusal IS NULL),suspend_failure,suspend_failure_recorded_at,suspend_observation,suspend_abort_command,suspend_abort_receipt,COALESCE(suspend_abort_refusal,'')`

func scanCheckpoint(row scanner) (CheckpointOperation, error) {
	var r CheckpointOperation
	var d, sc, sr, rc, rr, cc, cr, rp, ro, fp, fo, ac, ar, gc, gr, rtc, rtr, rto, sf, so, sac, sar []byte
	var sfAt sql.NullTime
	e := row.Scan(&r.ID, &r.ProjectID, &r.MachineID, &r.NodeID, &r.IssuerID, &r.State, &d, &sc, &sr, &rc, &rr, &cc, &cr, &r.CreatedAt, &rp, &ro, &fp, &fo, &ac, &ar, &gc, &gr, &rtc, &rtr, &rto, &sf, &sfAt, &so, &sac, &sar, &r.SuspendAbortRefusal)
	if e != nil {
		return r, e
	}
	r.SuspendFailure = suspendFailureSummary(sf, sfAt)
	r.SuspendObservation = suspendObservationSummary(so)
	if json.Unmarshal(d, &r.Discovery) != nil || !r.Discovery.Valid() {
		return r, ErrConflict
	}
	for _, v := range []struct {
		raw []byte
		dst any
	}{{sc, &r.SuspendCommand}, {sr, &r.SuspendReceipt}, {rc, &r.ResumeCommand}, {rr, &r.ResumeReceipt}, {cc, &r.CleanupCommand}, {cr, &r.CleanupReceipt}, {rp, &r.RecoveryProbe}, {ro, &r.RecoveryObservation}, {fp, &r.RefusalProbe}, {fo, &r.RefusalObservation}, {ac, &r.AbortCommand}, {ar, &r.AbortReceipt}, {gc, &r.CollectCommand}, {gr, &r.CollectReceipt}, {rtc, &r.ResumeRetirementCommand}, {rtr, &r.ResumeRetirementReceipt}, {rto, &r.RetryOwnership}, {sac, &r.SuspendAbortCommand}, {sar, &r.SuspendAbortReceipt}} {
		if len(v.raw) > 0 && json.Unmarshal(v.raw, v.dst) != nil {
			return r, ErrConflict
		}
	}
	if (r.SuspendAbortCommand != nil && !r.SuspendAbortCommand.Valid()) || (r.SuspendAbortReceipt != nil && (r.SuspendAbortCommand == nil || !r.SuspendAbortReceipt.ValidFor(*r.SuspendAbortCommand))) {
		return r, ErrConflict
	}
	r.SuspendAbort = suspendAbortSummary(r)
	return r, nil
}

// Suspend reserves the full conservative local checkpoint peak before requesting
// helper discovery. Compute remains charged until an exact source-exit receipt.
func (s *Store) Suspend(ctx context.Context, actor, project, machine, key string) (result CheckpointOperation, replay bool, admissionErr error) {
	defer unknownIsUnauthorized(&admissionErr)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return CheckpointOperation{}, false, e
	}
	defer func() { admissionErr = rollbackAdmission(tx, admissionErr) }()
	r, replayed, e := s.suspendTx(ctx, tx, actor, project, machine, key)
	if e != nil {
		return r, replayed, e
	}
	// An explicit replay can take over the current idle suspension. A
	// canceled discovery or aborted suspend leaves the source operation
	// unchanged, so matching the start operation alone is insufficient.
	if replayed {
		if r.State != "retired" && r.State != "suspend_aborted" {
			if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies p SET suspension_reason='user' FROM machines m WHERE p.machine_id=m.id AND m.id=$1 AND m.current_operation_id=$2 AND m.desired_state='suspended'`, machine, r.Discovery.Source.StartOperationID); e != nil {
				return CheckpointOperation{}, false, e
			}
		}
		// SEC-07: an exact replay records nothing; the admission's event stands.
		return confirmedRelease(r, true, tx.Commit())
	}
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, suspendEvent(audit.User(actor, "machine.suspend", audit.OutcomeAccepted), project, machine, r)))
}

// suspendEvent completes the admission event e of a suspend of machine:
// the target, the suspend operation and the checkpoint it created.
func suspendEvent(e audit.Event, project, machine string, r CheckpointOperation) audit.Event {
	return e.Target(project, machine).Operation(r.Discovery.Source.SuspendOperationID).With("checkpoint_id", r.ID)
}
func (s *Store) suspendTx(ctx context.Context, tx *sql.Tx, actor, project, machine, key string) (CheckpointOperation, bool, error) {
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
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-suspend:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var op string
	var previous []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.suspend' AND idempotency_key=$2`, project, key).Scan(&op, &previous)
	if e == nil {
		if !bytes.Equal(previous, hash[:]) {
			return empty, false, ErrConflict
		}
		r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE suspend_operation_id=$1`, op))
		if e != nil {
			return empty, false, e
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
	// CKP-104: refused as a conflict before execRuntime's readiness check
	// would refuse it as no_capacity. Same lock order: quota, node, machine.
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); e != nil {
		return empty, false, e
	}
	if e = lockAdmissionNode(ctx, tx, node); e != nil {
		return empty, false, e
	}
	c, e := execRuntime(ctx, tx, project, machine, "")
	if e != nil {
		return empty, false, e
	}
	// CKP-22: no new RAM checkpoint on an unsanctioned host stack. It would
	// be held by the guard at resume, and it would also block the drain that
	// re-qualifying the stack requires, so only a restore of the old stack
	// (where it is incompatible) or a cold restart could follow. Stop stays
	// available.
	if e = hostStackResumeAdmissible(ctx, tx, c.NodeID); e != nil {
		return empty, false, e
	}
	if e = checkpointNetworkSource(ctx, tx, c); e != nil {
		return empty, false, e
	}
	origin, e := coldOriginForCommand(ctx, tx, c)
	if e != nil {
		return empty, false, e
	}
	if c.Generation >= 1024 {
		return empty, false, ErrConflict
	}
	if e = snapshotCaptureAbsent(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	if e = execJobsAbsent(ctx, tx, machine, c.OperationID); e != nil {
		return empty, false, e
	}
	var active bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoints WHERE machine_id=$1 AND state IN ('discovering','suspending','suspend_recovery_required','suspend_disposed','suspend_aborting','damage_fencing','damage_fenced','suspended','resuming','collecting'))`, machine).Scan(&active); e != nil {
		return empty, false, e
	}
	if active {
		return empty, false, ErrConflict
	}
	var cap Capacity
	if e = tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,maintenance FROM node_capacities WHERE node_id=$1 FOR UPDATE`, c.NodeID).Scan(&cap.VCPUs, &cap.MemoryMiB, &cap.DiskMiB, &cap.Maintenance); e != nil {
		return empty, false, e
	}
	// The checkpoint peak is additional to the running command's full
	// reservation. Lock that charge through admission so an undercount
	// cannot turn insufficient disk headroom into an apparent fit.
	var held bool
	e = tx.QueryRowContext(ctx, `SELECT true FROM machine_reservations
 WHERE machine_id=$1 AND project_id=$2 AND node_id=$3
 AND released_at IS NULL AND compute_released_at IS NULL AND disk_released_at IS NULL
 AND vcpus=$4 AND memory_mib=$5 AND disk_mib=$6 FOR UPDATE`,
		machine, project, c.NodeID, c.ReservedVCPUs, c.ReservedMemoryMiB, c.ReservedDiskMiB).Scan(&held)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	}
	if e != nil {
		return empty, false, e
	}
	// Capture, immutable store, and private resume copies may coexist. Do not
	// count reflink sharing as released capacity or infer cleanup from process exit.
	disk := 3 * (c.Template.MemoryMiB + c.Template.DiskMiB + 64)
	pu, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return empty, false, e
	}
	nu, e := usage(ctx, tx, "node_id", c.NodeID)
	if e != nil {
		return empty, false, e
	}
	if disk > q.DiskMiB-pu.DiskMiB {
		return empty, false, ErrQuotaExceeded
	}
	if cap.Maintenance || disk > cap.DiskMiB-nu.DiskMiB {
		return empty, false, ErrNoCapacity
	}
	var profile, boot string
	if e = tx.QueryRowContext(ctx, `SELECT report->'status'->>'profile_sha256',report->'status'->>'guest_boot_id' FROM machine_runtime_observations WHERE operation_id=$1 AND report->'status'->>'state'='running' ORDER BY received_at DESC,report_key DESC LIMIT 1`, c.OperationID).Scan(&profile, &boot); e != nil {
		return empty, false, e
	}
	checkpointID, e := id()
	if e != nil {
		return empty, false, e
	}
	op, e = id()
	if e != nil {
		return empty, false, e
	}
	challenge, e := id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	var a hostruntime.RuntimeArtifacts
	if json.Unmarshal(c.Artifacts, &a) != nil {
		return empty, false, ErrConflict
	}
	owner := c.DiskOwnerOperationID
	if owner == "" {
		owner = c.OperationID
	}
	src := checkpoint.Source{ProjectID: project, MachineID: machine, Generation: c.Generation, AssignmentID: c.AssignmentID, AssignmentEpoch: c.Epoch, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), SuspendOperationID: op, DiskOwnerOperationID: owner, ArtifactPolicyID: c.Template.ArtifactPolicyID, NetworkMode: c.Template.EffectiveNetworkMode(), ProfileSHA256: profile, RuntimeProfileSHA256: c.Template.EffectiveRuntimeProfile().SHA256(), KernelSHA256: a.Kernel, RootFSSHA256: a.RootFS, DataDiskSHA256: a.DataDisk, InitrdSHA256: a.Initrd, FirecrackerSHA256: a.Firecracker, JailerSHA256: a.Jailer, GuestBootID: boot}
	d := hostruntime.CheckpointDiscovery{ColdOrigin: origin, Version: 1, CheckpointID: checkpointID, ChallengeID: challenge, Source: src, Resources: c.Template.EffectiveRuntimeProfile(), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	if !d.Valid() {
		return empty, false, ErrConflict
	}
	discovery, _ := json.Marshal(d)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.suspend',$3,$4,$5)`, op, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,'discovering',$8,$9) RETURNING `+checkpointColumns, checkpointID, project, machine, c.NodeID, actor, c.OperationID, op, string(discovery), d.ExpiresAt))
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES($1,$2,$3,$4)`, checkpointID, project, c.NodeID, disk); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='suspended',desired_revision=desired_revision+1 WHERE id=$1`, machine); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_idle_policies(machine_id,issuer_id,activity_generation,suspension_reason) VALUES($1,$2,$3,'user') ON CONFLICT(machine_id) DO UPDATE SET suspension_reason='user',wake_checkpoint_id=NULL,wake_operation_id=NULL`, machine, actor, c.Generation); e != nil {
		return empty, false, e
	}
	payload, _ := json.Marshal(r)
	if e = observationEvent(ctx, tx, op, "operation.requested", 0, payload); e != nil {
		return empty, false, e
	}
	return r, false, nil
}
