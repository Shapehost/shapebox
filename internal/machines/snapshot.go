package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

type Snapshot struct {
	ID                string                        `json:"id"`
	ProjectID         string                        `json:"project_id"`
	SourceMachineID   string                        `json:"source_machine_id"`
	NodeID            string                        `json:"node_id"`
	TemplateID        string                        `json:"template_id"`
	CreateOperationID string                        `json:"create_operation_id"`
	State             string                        `json:"state"`
	Command           hostruntime.SnapshotCommand   `json:"command"`
	Manifest          *hostruntime.SnapshotManifest `json:"manifest,omitempty"`
	ManifestSHA256    string                        `json:"manifest_sha256,omitempty"`
	CreatedAt         time.Time                     `json:"created_at"`
	ReadyAt           *time.Time                    `json:"ready_at,omitempty"`
	DeletedAt         *time.Time                    `json:"deleted_at,omitempty"`
}

const snapshotColumns = `id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,COALESCE(manifest_sha256,'') AS manifest_sha256,created_at,ready_at,deleted_at`

func scanSnapshotIdentity(row scanner) (Snapshot, []byte, error) {
	var r Snapshot
	var command, manifest []byte
	err := row.Scan(&r.ID, &r.ProjectID, &r.SourceMachineID, &r.NodeID, &r.TemplateID, &r.CreateOperationID, &r.State, &command, &manifest, &r.ManifestSHA256, &r.CreatedAt, &r.ReadyAt, &r.DeletedAt)
	if err != nil {
		return r, nil, err
	}
	if len(command) > 65536 || json.Unmarshal(command, &r.Command) != nil || !r.Command.Valid() || r.Command.Action != "create" || r.Command.SnapshotID != r.ID || r.Command.ProjectID != r.ProjectID || r.Command.SourceMachineID != r.SourceMachineID || r.Command.SourceNodeID != r.NodeID || r.Command.OperationID != r.CreateOperationID {
		return r, nil, ErrConflict
	}
	return r, manifest, nil
}

// decodeManifest attaches only a complete, validated disk pair. Only the
// recovery projection can display the identity after this validation fails.
func (r *Snapshot) decodeManifest(raw []byte) bool {
	if len(raw) == 0 {
		return r.State == "capturing" && r.ManifestSHA256 == ""
	}
	var m hostruntime.SnapshotManifest
	if len(raw) > 65536 || json.Unmarshal(raw, &m) != nil || !m.Valid() || m.SHA256() != r.ManifestSHA256 || m.Command.SHA256() != r.Command.SHA256() {
		return false
	}
	r.Manifest = &m
	return true
}

func scanSnapshot(row scanner) (Snapshot, error) {
	r, manifest, err := scanSnapshotIdentity(row)
	if err != nil {
		return r, err
	}
	if !r.decodeManifest(manifest) {
		return r, ErrConflict
	}
	return r, nil
}
func snapshotCaptureAbsent(ctx context.Context, tx *sql.Tx, machine string) error {
	var busy bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM disk_snapshots WHERE source_machine_id=$1 AND state='capturing')`, machine).Scan(&busy); e != nil {
		return e
	}
	if busy {
		return ErrConflict
	}
	return nil
}
func (s *Store) GetSnapshot(ctx context.Context, actor, project, snapshot string) (Snapshot, error) {
	var empty Snapshot
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 AND project_id=$2`, snapshot, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return r, nil
}
func (s *Store) ListSnapshots(ctx context.Context, actor, project string) ([]Snapshot, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE project_id=$1 ORDER BY created_at,id LIMIT 1025`, project)
	if e != nil {
		return nil, e
	}
	out := []Snapshot{}
	for rows.Next() {
		r, e := scanSnapshot(rows)
		if e != nil {
			rows.Close()
			return nil, e
		}
		out = append(out, r)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	if len(out) > 1024 {
		return nil, ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return out, nil
}
func snapshotRequest(ctx context.Context, tx *sql.Tx, project, action, key, target string) (string, []byte, []byte, error) {
	raw, _ := json.Marshal(map[string]string{"target": target})
	h := sha256.Sum256(raw)
	if _, e := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, action+":"+project+":"+key); e != nil {
		return "", nil, nil, e
	}
	var op string
	var old []byte
	e := tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action=$2 AND idempotency_key=$3`, project, action, key).Scan(&op, &old)
	if e == nil {
		if !bytes.Equal(old, h[:]) {
			return "", nil, nil, ErrConflict
		}
		return op, raw, h[:], nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", nil, nil, e
	}
	return "", raw, h[:], nil
}
func snapshotStopped(ctx context.Context, tx *sql.Tx, m Machine, c Command) (StopResult, error) {
	var result StopResult
	if c.MachineID != m.ID || c.OperationID != m.CurrentOperationID || c.NodeID != m.NodeID ||
		c.NodeGeneration != m.NodeGenerationSHA256 || c.Generation != m.Generation ||
		c.AssignmentID != m.AssignmentID || c.Epoch != m.AssignmentEpoch {
		return result, ErrConflict
	}
	// The caller holds the machine lock. Rebuild the same stop binding as
	// CompleteStop against the current applied observation on each admission,
	// dispatch and completion. A clean-looking receipt alone cannot authorize
	// a capture or reserve the pair. Require the exact acknowledged source
	// incarnation as well. Loading its command only verifies the outbox
	// payload, not that this assignment actually started successfully.
	// Keep the source disk charge locked separately from the capture's
	// own reservation. Storage can be released before the machine row.
	var raw, digest, completion, report, reportDigest, receipt []byte
	var stopID string
	var completed time.Time
	var received sql.NullTime
	command := c.SHA256()
	stopRequest := sha256.Sum256(stopRequestBytes(m.ID))
	e := tx.QueryRowContext(ctx, `
 SELECT s.operation_id,s.runtime_receipt,s.receipt_sha256,s.completion,s.completed_at,
        v.report,v.request_sha256,v.receipt,v.received_at
 FROM machine_stops s
 JOIN machine_incarnations i ON i.operation_id=s.create_operation_id AND i.machine_id=s.machine_id
   AND i.node_id=s.node_id AND i.assignment_id=$8 AND i.assignment_epoch=$9
   AND i.generation=$10 AND i.node_generation_sha256=$11 AND i.transition_canceled_at IS NULL
 JOIN machine_command_receipts a ON a.operation_id=i.operation_id AND a.assignment_id=i.assignment_id
   AND a.machine_id=i.machine_id AND a.node_id=i.node_id AND a.command_sha256=s.command_sha256
 JOIN operations start ON start.id=i.operation_id AND start.project_id=$3 AND start.action=$12 AND start.status='succeeded'
 JOIN operations o ON o.id=s.operation_id AND o.project_id=$3 AND o.action='machine.stop'
   AND o.status='succeeded' AND o.created_at<=s.requested_at AND o.desired_state=jsonb_build_object('machine_id',s.machine_id)
   AND o.observed_state=s.runtime_receipt AND o.request_sha256=$7
 JOIN machine_reservations r ON r.machine_id=s.machine_id AND r.node_id=s.node_id
   AND r.project_id=$3 AND r.compute_released_at IS NOT NULL AND r.released_at IS NULL
   AND r.disk_released_at IS NULL AND r.disk_mib=$13
 JOIN machine_runtime_observations v ON v.machine_id=s.machine_id AND v.node_id=s.node_id
   AND v.operation_id=s.create_operation_id AND v.applied_revision=$4
   AND s.requested_at<=v.received_at AND v.received_at<=s.completed_at
   AND v.report_key=v.report->>'report_key' AND v.report->'status'=s.runtime_receipt->'status'
 WHERE s.machine_id=$1 AND s.create_operation_id=$2 AND s.node_id=$5
   AND s.command_sha256=$6 AND s.completed_at IS NOT NULL
 FOR SHARE OF r`,
		m.ID, c.OperationID, m.ProjectID, m.ObservedRevision, m.NodeID, command, stopRequest[:],
		c.AssignmentID, c.Epoch, c.Generation, c.NodeGeneration, c.Action, c.ReservedDiskMiB).Scan(
		&stopID, &raw, &digest, &completion, &completed, &report, &reportDigest, &receipt, &received)
	if errors.Is(e, sql.ErrNoRows) {
		return result, ErrConflict
	}
	if e != nil {
		return result, e
	}
	var observation RuntimeObservation
	var done StopCompletion
	if !teardownHashedJSON(raw, digest, &result) || result.StopOperationID != stopID ||
		!result.Status.ValidObservation() || result.Status.State != "stopped" || !result.Status.StartedSuccessfully() ||
		!commandRuntimeProfileMatches(c, result.Status) || result.Status.NetworkMode != c.Template.EffectiveNetworkMode() || !c.MatchesCheckpointRuntime(result.Status) ||
		result.CommandSHA256 != command || result.Status.OperationID != c.OperationID || result.Status.CommandSHA256 != command ||
		!teardownHashedJSON(report, reportDigest, &observation) || observation.OperationID != c.OperationID || observation.CommandSHA256 != command ||
		!teardownAppliedReceipt(receipt, received, m.ID, m.NodeID, observation) {
		return StopResult{}, ErrConflict
	}
	want := StopCompletion{ComputeReleased: true, MachineID: m.ID, OperationID: stopID, CreateOperationID: c.OperationID,
		NodeID: m.NodeID, CommandSHA256: command, ObservedState: "stopped", ReservationsHeld: true, CompletedAt: completed.UTC()}
	if len(completion) > 65536 || decodeStrictJSON(completion, &done) != nil || done != want {
		return StopResult{}, ErrConflict
	}
	proof := result.Status.Shutdown
	if proof == nil || proof.StopOperationID != result.StopOperationID || proof.Outcome != "guest_shutdown_observed" || proof.Forced || proof.RootFilesystem == nil || proof.DataFilesystem == nil || !proof.RootFilesystem.Valid() || !proof.DataFilesystem.Valid() {
		return result, ErrConflict
	}
	return result, nil
}
func (s *Store) CreateSnapshot(ctx context.Context, actor, project, machine, key string) (_ Snapshot, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty Snapshot
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	old, raw, h, e := snapshotRequest(ctx, tx, project, "snapshot.create", key, machine)
	if e != nil {
		return empty, false, e
	}
	if old != "" {
		r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE create_operation_id=$1`, old))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	var quota int64
	if e = tx.QueryRowContext(ctx, `SELECT disk_mib FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&quota); e != nil {
		return empty, false, e
	}
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	} else if e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); e != nil {
		return empty, false, e
	}
	var capacity int64
	var maintenance, draining bool
	if e = tx.QueryRowContext(ctx, `SELECT disk_mib,maintenance,drain_only FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&capacity, &maintenance, &draining); e != nil {
		return empty, false, e
	}
	// Draining lets a stopped machine's disks be captured so they can leave
	// the host by publication; a full cordon refuses it.
	if maintenance && !draining {
		return empty, false, ErrNoCapacity
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project))
	if e != nil {
		return empty, false, e
	}
	if m.DesiredState != "stopped" || m.ObservedState != "stopped" {
		return empty, false, ErrConflict
	}
	if e = snapshotCaptureAbsent(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	c, e := loadCommand(ctx, tx, node, m.CurrentOperationID)
	if e != nil {
		return empty, false, e
	}
	stop, e := snapshotStopped(ctx, tx, m, c)
	if e != nil {
		return empty, false, e
	}
	// Admission and execution both require the original exact qualified generation.
	if e = snapshotNodeReady(ctx, tx, c); e != nil {
		return empty, false, e
	}
	// Fleet status carries its per-owner profile (UID, workspace and shape).
	// Execution authority instead pins the qualified base host profile.
	qualifiedProfile, e := snapshotQualifiedProfile(ctx, tx, c)
	if e != nil {
		return empty, false, e
	}
	bytes := stop.Status.Shutdown.RootFilesystem.FilesystemBytes + stop.Status.Shutdown.DataFilesystem.FilesystemBytes
	if bytes <= 0 || bytes > c.Template.DiskMiB<<20 {
		return empty, false, ErrConflict
	}
	disk := (bytes + (1 << 20) - 1) >> 20
	u, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return empty, false, e
	}
	if disk > quota-u.DiskMiB {
		return empty, false, ErrQuotaExceeded
	}
	u, e = usage(ctx, tx, "node_id", node)
	if e != nil {
		return empty, false, e
	}
	if disk > capacity-u.DiskMiB {
		return empty, false, ErrNoCapacity
	}
	var count int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM disk_snapshots WHERE project_id=$1`, project).Scan(&count); e != nil {
		return empty, false, e
	}
	if count >= 1024 {
		return empty, false, ErrQuotaExceeded
	}
	// The host retains 512 immutable snapshot identities for this node's
	// lifetime; each consumes at most two of the node inbox's 1024 entries.
	// Count deleted tombstones and every project under the existing node lock.
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM disk_snapshots WHERE node_id=$1`, node).Scan(&count); e != nil {
		return empty, false, e
	}
	if count >= 512 {
		return empty, false, ErrNoCapacity
	}
	snapshot, e := id()
	if e != nil {
		return empty, false, e
	}
	op, e := id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	var a hostruntime.RuntimeArtifacts
	if json.Unmarshal(c.Artifacts, &a) != nil {
		return empty, false, ErrConflict
	}
	owner := c.DiskOwnerOperationID
	if owner == "" {
		owner = c.OperationID
	}
	cmd := hostruntime.SnapshotCommand{Version: 1, Action: "create", OperationID: op, SnapshotID: snapshot, ProjectID: project, SourceMachineID: machine, SourceGeneration: m.Generation, SourceAssignmentID: m.AssignmentID, SourceAssignmentEpoch: m.AssignmentEpoch, SourceStartOperationID: c.OperationID, SourceStartCommandSHA256: c.SHA256(), DiskOwnerOperationID: owner, SourceNodeID: node, SourceNodeGenerationSHA256: c.NodeGeneration, StopOperationID: stop.StopOperationID, ShutdownEvidenceSHA256: hostruntime.ShutdownEvidenceSHA256(*stop.Status.Shutdown), QualifiedProfileSHA256: qualifiedProfile, ArtifactPolicyID: c.Template.ArtifactPolicyID, InitrdSHA256: a.Initrd, KernelSHA256: a.Kernel, RootFSSHA256: a.RootFS, DataDiskSHA256: a.DataDisk, RuntimeProfile: c.Template.RuntimeProfile, RuntimeProfileSHA256: c.Template.RuntimeProfileSHA256, IssuedAt: now.UTC()}
	if !cmd.Valid() {
		return empty, false, ErrConflict
	}
	encoded, _ := json.Marshal(cmd)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'snapshot.create',$3,$4,$5)`, op, project, key, h, string(raw)); e != nil {
		return empty, false, e
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command) VALUES($1,$2,$3,$4,$5,$6,'capturing',$7) RETURNING `+snapshotColumns, snapshot, project, machine, node, m.TemplateID, op, string(encoded)))
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_reservations(snapshot_id,project_id,node_id,disk_mib) VALUES($1,$2,$3,$4)`, snapshot, project, node, disk); e != nil {
		return empty, false, e
	}
	if e = insertSnapshotOperation(ctx, tx, cmd); e != nil {
		return empty, false, e
	}
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "snapshot.create", audit.OutcomeAccepted).Target(project, snapshot).Operation(op).With("machine_id", machine)))
}
func snapshotNodeReady(ctx context.Context, tx *sql.Tx, c Command) error {
	var ready bool
	e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id JOIN node_artifact_policies p ON p.id=$2 WHERE n.id=$1 AND n.reported_generation=$3 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND p.revoked_at IS NULL AND p.manifest=$4::jsonb AND q.receipt->'host_generation'->'artifacts'=p.manifest)`, c.NodeID, c.Template.ArtifactPolicyID, c.NodeGeneration, string(c.Artifacts)).Scan(&ready)
	if e != nil {
		return e
	}
	if !ready {
		return ErrNoCapacity
	}
	return qualifiedRuntimeProfile(ctx, tx, c.NodeID, c.Template)
}
func snapshotQualifiedProfile(ctx context.Context, tx *sql.Tx, c Command) (string, error) {
	var profile string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(q.receipt->'host_generation'->>'profile_sha256','') FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id AND q.node_id=n.id WHERE n.id=$1 AND n.reported_generation=$2 AND q.generation_sha256=$2`, c.NodeID, c.NodeGeneration).Scan(&profile)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoCapacity
	}
	if err != nil {
		return "", err
	}
	if !commandHash.MatchString(profile) {
		return "", ErrConflict
	}
	return profile, nil
}

func insertSnapshotOperation(ctx context.Context, tx *sql.Tx, c hostruntime.SnapshotCommand) error {
	raw, _ := json.Marshal(c)
	if _, e := tx.ExecContext(ctx, `INSERT INTO snapshot_operations(operation_id,snapshot_id,node_id,action,command,command_sha256) VALUES($1,$2,$3,$4,$5,$6)`, c.OperationID, c.SnapshotID, c.SourceNodeID, c.Action, string(raw), c.SHA256()); e != nil {
		return e
	}
	event, e := id()
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, event, c.OperationID, string(raw))
	return e
}
