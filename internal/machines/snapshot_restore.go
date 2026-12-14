package machines

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradeevents"
)

// ErrSnapshotInitramfsRequired keeps the existing capacity classification for
// clients that do not distinguish missing boot prerequisites from placement.
var ErrSnapshotInitramfsRequired = fmt.Errorf("%w: snapshot requires an immutable initramfs", ErrNoCapacity)

// RestoreSnapshot admits a new writable machine on the snapshot's node. It
// neither rewinds the source nor releases the snapshot's independent charge.
func (s *Store) RestoreSnapshot(ctx context.Context, actor, project, snapshot, key string) (_ Machine, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty Machine
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(snapshot) || !text(key, 256) {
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
	if e = snapshotInProject(ctx, tx, project, snapshot); e != nil {
		return empty, false, e
	}
	old, raw, h, e := snapshotRequest(ctx, tx, project, "machine.restore", key, snapshot)
	if e != nil {
		return empty, false, e
	}
	if old != "" {
		var encoded []byte
		if e = tx.QueryRowContext(ctx, `SELECT admission_result FROM machine_incarnations WHERE operation_id=$1`, old).Scan(&encoded); e != nil {
			return empty, false, e
		}
		if json.Unmarshal(encoded, &empty) != nil {
			return empty, false, ErrConflict
		}
		return confirmedAdmission(empty, true, tx.Commit())
	}
	var quota Quota
	if e = tx.QueryRowContext(ctx, `SELECT machines,vcpus,memory_mib,disk_mib,pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&quota.Machines, &quota.VCPUs, &quota.MemoryMiB, &quota.DiskMiB, &quota.Pool); e != nil {
		return empty, false, e
	}
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM disk_snapshots WHERE id=$1 AND project_id=$2`, snapshot, project).Scan(&node); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	} else if e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); e != nil {
		return empty, false, e
	}
	var cap Capacity
	if e = tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,maintenance FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&cap.VCPUs, &cap.MemoryMiB, &cap.DiskMiB, &cap.Maintenance); e != nil {
		return empty, false, e
	}
	if cap.Maintenance {
		return empty, false, ErrNoCapacity
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 AND project_id=$2 FOR UPDATE`, snapshot, project))
	if e != nil {
		return empty, false, e
	}
	if r.State != "ready" || r.Manifest == nil {
		return empty, false, ErrConflict
	}
	if e = requireSnapshotBacking(ctx, tx, r); e != nil {
		return empty, false, e
	}
	template, e := scanTemplate(tx.QueryRowContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE id=$1 FOR SHARE`, r.TemplateID))
	if e != nil {
		return empty, false, e
	}
	spec := template.Spec
	if !spec.QualifiedRuntimeProfile() || spec.Pool != quota.Pool {
		return empty, false, ErrNoCapacity
	}
	// Restore requires a pinned immutable early-boot gate, never tenant rootfs code.
	var manifest []byte
	e = tx.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1 AND pool=$2 AND revoked_at IS NULL FOR SHARE`, spec.ArtifactPolicyID, spec.Pool).Scan(&manifest)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrNoCapacity
	}
	if e != nil {
		return empty, false, e
	}
	var a hostruntime.RuntimeArtifacts
	if json.Unmarshal(manifest, &a) != nil || !a.Valid() || a.Initrd != r.Command.InitrdSHA256 || a.Kernel != r.Command.KernelSHA256 || a.RootFS != r.Command.RootFSSHA256 || a.DataDisk != r.Command.DataDiskSHA256 || spec.ArtifactPolicyID != r.Command.ArtifactPolicyID {
		return empty, false, ErrNoCapacity
	}
	if a.Initrd == "" {
		return empty, false, ErrSnapshotInitramfsRequired
	}
	source, e := loadCommand(ctx, tx, node, r.Command.SourceStartOperationID)
	if e != nil {
		return empty, false, e
	}
	if !source.Template.Equal(spec) {
		return empty, false, ErrNoCapacity
	}
	var generation string
	e = tx.QueryRowContext(ctx, `SELECT n.reported_generation FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1 AND n.pool=$2 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND q.receipt->'host_generation'->'artifacts'=$3::jsonb`, node, spec.Pool, string(manifest)).Scan(&generation)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrNoCapacity
	}
	if e != nil {
		return empty, false, e
	}
	if e = qualifiedRuntimeProfile(ctx, tx, node, spec); e != nil {
		return empty, false, e
	}
	if e = qualifiedNetwork(ctx, tx, node, spec.NetworkMode); e != nil {
		return empty, false, e
	}
	memory, disk := spec.MemoryMiB+spec.OverheadMiB, spec.DiskMiB+spec.SnapshotMiB
	u, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return empty, false, e
	}
	if u.Machines >= quota.Machines || spec.VCPUs > quota.VCPUs-u.VCPUs || memory > quota.MemoryMiB-u.MemoryMiB || disk > quota.DiskMiB-u.DiskMiB {
		return empty, false, ErrQuotaExceeded
	}
	u, e = usage(ctx, tx, "node_id", node)
	if e != nil {
		return empty, false, e
	}
	if spec.VCPUs > cap.VCPUs-u.VCPUs || memory > cap.MemoryMiB-u.MemoryMiB || disk > cap.DiskMiB-u.DiskMiB {
		return empty, false, ErrNoCapacity
	}
	ids := make([]string, 4)
	for i := range ids {
		ids[i], e = id()
		if e != nil {
			return empty, false, e
		}
	}
	machine, op, assignment, event := ids[0], ids[1], ids[2], ids[3]
	var nonce [32]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return empty, false, e
	}
	identity := &guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: snapshot, MachineID: machine, OperationID: op, Nonce: hex.EncodeToString(nonce[:])}
	command := Command{RestoreProjectID: project, Version: 3, Action: "machine.restore", SnapshotID: snapshot, SnapshotManifestSHA256: r.ManifestSHA256, RestoreIdentity: identity, MachineID: machine, OperationID: op, AssignmentID: assignment, NodeID: node, NodeGeneration: generation, Epoch: 1, Generation: 1, Template: spec, Artifacts: json.RawMessage(manifest), ReservedVCPUs: spec.VCPUs, ReservedMemoryMiB: memory, ReservedDiskMiB: disk}
	if !command.Valid() {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.restore',$3,$4,$5)`, op, project, key, h, string(raw)); e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,'running','pending',$4) RETURNING `+machineColumns, machine, project, r.TemplateID, op, assignment, node, generation))
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES($1,$2,$3,$4,$5,$6)`, machine, node, project, spec.VCPUs, memory, disk); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES($1,$2,$3,$4,1,1,$5)`, op, machine, node, assignment, generation); e != nil {
		return empty, false, e
	}
	encoded, _ := json.Marshal(command)
	if _, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, event, op, string(encoded)); e != nil {
		return empty, false, e
	}
	m, result, e := admissionResult(m)
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_incarnations SET admission_result=$2 WHERE operation_id=$1`, op, result); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_restore_references(operation_id,snapshot_id,machine_id) VALUES($1,$2,$3)`, op, snapshot, machine); e != nil {
		return empty, false, e
	}
	voids, e := upgradeevents.VoidPlacement(ctx, tx, node)
	if e != nil {
		return empty, false, e
	}
	events := append([]audit.Event{audit.User(actor, "snapshot.restore", audit.OutcomeAccepted).Target(project, snapshot).Operation(op).With("machine_id", machine)}, voids...)
	return confirmedAdmission(m, false, audit.RecordAndCommit(ctx, tx, events...))
}
