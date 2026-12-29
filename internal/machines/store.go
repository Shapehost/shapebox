package machines

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/shapehost/shapebox/internal/audit"
)

func text(s string, n int) bool { return len(s) > 0 && len(s) <= n && !strings.ContainsRune(s, 0) }
func id() (string, error) {
	var b [16]byte
	_, e := rand.Read(b[:])
	return hex.EncodeToString(b[:]), e
}
func admin(ctx context.Context, tx *sql.Tx, actor string) error {
	var found string
	e := tx.QueryRowContext(ctx, `SELECT id FROM auth_users WHERE id=$1 AND platform_admin AND disabled_at IS NULL FOR SHARE`, actor).Scan(&found)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	return e
}
func member(ctx context.Context, tx *sql.Tx, actor, project string, write bool) error {
	return checkMember(ctx, tx, actor, project, write, true)
}

func checkMember(ctx context.Context, tx *sql.Tx, actor, project string, write, lock bool) error {
	var role string
	query := `SELECT m.role FROM project_memberships m JOIN auth_users u ON u.id=m.user_id JOIN projects p ON p.id=m.project_id WHERE u.id=$1 AND p.id=$2 AND u.disabled_at IS NULL`
	if lock {
		query += ` FOR SHARE OF m,u,p`
	}
	e := tx.QueryRowContext(ctx, query, actor, project).Scan(&role)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	if e != nil {
		return e
	}
	if write && role != "owner" && role != "admin" && role != "operator" {
		return ErrUnauthorized
	}
	return nil
}
func capacityValid(c Capacity) bool {
	return c.VCPUs > 0 && c.VCPUs <= 1000000 && c.MemoryMiB > 0 && c.MemoryMiB <= 1<<40 && c.DiskMiB > 0 && c.DiskMiB <= 1<<40
}
func usage(ctx context.Context, tx *sql.Tx, column, key string) (Quota, error) {
	if column == "project_id" {
		return projectQuotaUsage(ctx, tx, key)
	}
	return usageWhere(ctx, tx, column+`=$1`, key)
}

// projectQuotaUsage is a project's quota charge: its reserved capacity less the
// holds of machines awaiting an operator's disposal of a damaged checkpoint
// (CKP-10 S2, owner decision Q7). Those are charged to the platform account:
// the rows stay unreleased, so node and fleet accounting (usageWhere by
// node_id or TRUE) keep counting them and no deletion receipt can stand for
// storage an operator still holds (§4.2).
func projectQuotaUsage(ctx context.Context, tx *sql.Tx, project string) (Quota, error) {
	q, e := usageWhere(ctx, tx, `project_id=$1`, project)
	if e != nil {
		return q, e
	}
	platform, e := platformCheckpointDamageUsage(ctx, tx, `f.project_id=$1`, project)
	if e != nil {
		return q, e
	}
	q.Machines -= platform.Machines
	q.VCPUs -= platform.VCPUs
	q.MemoryMiB -= platform.MemoryMiB
	q.DiskMiB -= platform.DiskMiB
	if q.Machines < 0 || q.VCPUs < 0 || q.MemoryMiB < 0 || q.DiskMiB < 0 {
		return q, ErrConflict
	}
	return q, nil
}

// platformCheckpointDamageUsage is the platform account (Q7): the unreleased
// holds of every machine whose tenant deleted a fenced damaged checkpoint
// that waits for a platform operator. It counts exactly the machine-bound
// rows usageWhere counts for those machines: the machine reservation, the
// checkpoint reservations, cold-recovery source disks and resume copy
// holds. Snapshots, publication staging and restore references stay the
// tenant's. where filters checkpoint_damage_fences f.
func platformCheckpointDamageUsage(ctx context.Context, tx *sql.Tx, where string, args ...any) (Quota, error) {
	var q Quota
	machines := `SELECT f.machine_id FROM checkpoint_damage_fences f WHERE f.deletion_operation_id IS NOT NULL AND ` + where
	e := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(vcpus) FILTER (WHERE compute_released_at IS NULL),0),COALESCE(sum(memory_mib) FILTER (WHERE compute_released_at IS NULL),0),COALESCE(sum(disk_mib) FILTER (WHERE disk_released_at IS NULL),0) FROM machine_reservations WHERE released_at IS NULL AND machine_id IN (`+machines+`)`, args...).Scan(&q.Machines, &q.VCPUs, &q.MemoryMiB, &q.DiskMiB)
	if e == nil {
		var held int64
		e = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(r.disk_mib),0) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE r.released_at IS NULL AND c.machine_id IN (`+machines+`)`, args...).Scan(&held)
		q.DiskMiB += held
	}
	if e == nil {
		var held int64
		e = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(source_disk_mib),0) FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL AND machine_id IN (`+machines+`)`, args...).Scan(&held)
		q.DiskMiB += held
	}
	if e == nil {
		var held int64
		e = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(additional_disk_mib),0) FROM checkpoint_resume_attempts a WHERE a.machine_id IN (`+machines+`) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id=a.operation_id AND d.result IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id) AND NOT EXISTS(SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id=a.operation_id)`, args...).Scan(&held)
		q.DiskMiB += held
	}
	return q, e
}

// usageWhere is the single definition of reserved capacity. where is a
// constant SQL predicate supplied by this package, never caller input.
func usageWhere(ctx context.Context, tx *sql.Tx, where string, args ...any) (Quota, error) {
	var q Quota
	e := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(vcpus) FILTER (WHERE compute_released_at IS NULL),0),COALESCE(sum(memory_mib) FILTER (WHERE compute_released_at IS NULL),0),COALESCE(sum(disk_mib) FILTER (WHERE disk_released_at IS NULL),0) FROM machine_reservations WHERE `+where+` AND released_at IS NULL`, args...).Scan(&q.Machines, &q.VCPUs, &q.MemoryMiB, &q.DiskMiB)
	if e == nil {
		var snapshots int64
		e = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(disk_mib),0) FROM snapshot_reservations WHERE `+where+` AND released_at IS NULL`, args...).Scan(&snapshots)
		q.DiskMiB += snapshots
	}
	if e == nil {
		var staging int64
		e = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(staging_mib),0) FROM snapshot_publication_reservations WHERE `+where+` AND staging_released_at IS NULL`, args...).Scan(&staging)
		q.DiskMiB += staging
	}
	if e == nil {
		var staging int64
		e = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(staging_mib),0) FROM publication_restore_references WHERE `+where+` AND released_at IS NULL`, args...).Scan(&staging)
		q.DiskMiB += staging
	}
	if e == nil {
		var held int64
		e = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(disk_mib),0) FROM machine_checkpoint_reservations WHERE `+where+` AND released_at IS NULL`, args...).Scan(&held)
		q.DiskMiB += held
	}
	if e == nil {
		var held int64
		e = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(source_disk_mib),0) FROM (SELECT project_id,node_id,source_disk_mib FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL UNION ALL SELECT project_id,node_id,recovery_source_disk_mib FROM checkpoint_damage_fences WHERE recovery_operation_id IS NOT NULL) cold WHERE `+where+``, args...).Scan(&held)
		q.DiskMiB += held
	}
	if e == nil {
		var held int64
		e = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(additional_disk_mib),0) FROM checkpoint_resume_attempts a WHERE `+where+` AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id=a.operation_id AND d.result IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id) AND NOT EXISTS(SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id=a.operation_id)`, args...).Scan(&held)
		q.DiskMiB += held
	}
	return q, e
}
func (s *Store) ConfigureCapacity(ctx context.Context, actor, node string, c Capacity) error {
	if !text(actor, 128) || !text(node, 128) || !capacityValid(c) || (c.ResourcePolicySHA256 != nil && !commandHash.MatchString(*c.ResourcePolicySHA256)) {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return e
	}
	var n string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&n); errors.Is(e, sql.ErrNoRows) {
		return ErrInvalid
	} else if e != nil {
		return e
	}
	var oldPin sql.NullString
	var oldCapacity Capacity
	var oldDrain bool
	omittedPin := c.ResourcePolicySHA256 == nil
	e = tx.QueryRowContext(ctx, `SELECT resource_policy_sha256,vcpus,memory_mib,disk_mib,maintenance,drain_only FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&oldPin, &oldCapacity.VCPUs, &oldCapacity.MemoryMiB, &oldCapacity.DiskMiB, &oldCapacity.Maintenance, &oldDrain)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	oldMode := nodeModeUnconfigured
	if e == nil {
		oldMode = nodeMode(oldCapacity.Maintenance, oldDrain)
	}
	// A capacity change keeps an existing drain while maintenance stays on;
	// clearing maintenance always ends it.
	drain := oldDrain && c.Maintenance
	// A drifted host can still be disabled without changing its reservation
	// ceiling or policy pin. Re-enabling always requires current evidence.
	maintenanceOnly := e == nil && omittedPin && c.Maintenance && c.VCPUs == oldCapacity.VCPUs && c.MemoryMiB == oldCapacity.MemoryMiB && c.DiskMiB == oldCapacity.DiskMiB
	if c.ResourcePolicySHA256 == nil && oldPin.Valid {
		c.ResourcePolicySHA256 = &oldPin.String
	}
	if !maintenanceOnly {
		if e = resourceCapacityEvidence(ctx, tx, node, c); e != nil {
			return e
		}
	}
	u, e := usage(ctx, tx, "node_id", node)
	if e != nil {
		return e
	}
	if c.VCPUs < u.VCPUs || c.MemoryMiB < u.MemoryMiB || c.DiskMiB < u.DiskMiB {
		return ErrConflict
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO node_capacities(node_id,vcpus,memory_mib,disk_mib,maintenance,resource_policy_sha256,drain_only) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(node_id) DO UPDATE SET vcpus=EXCLUDED.vcpus,memory_mib=EXCLUDED.memory_mib,disk_mib=EXCLUDED.disk_mib,maintenance=EXCLUDED.maintenance,resource_policy_sha256=EXCLUDED.resource_policy_sha256,drain_only=EXCLUDED.drain_only`, node, c.VCPUs, c.MemoryMiB, c.DiskMiB, c.Maintenance, c.ResourcePolicySHA256, drain)
	if e != nil {
		return e
	}
	if newMode := nodeMode(c.Maintenance, drain); newMode != oldMode {
		if _, _, e = recordMaintenanceTransition(ctx, tx, node, oldMode, newMode, maintenanceSourceCapacity, actor); e != nil {
			return e
		}
	}
	// SEC-07: the capacity values had no actor and lost their previous value.
	ev := audit.Admin(actor, "node.capacity.set", audit.OutcomeSucceeded).Target("", node).With("vcpus", c.VCPUs, "memory_mib", c.MemoryMiB, "disk_mib", c.DiskMiB, "maintenance", c.Maintenance)
	if c.ResourcePolicySHA256 != nil {
		ev = ev.With("resource_policy_sha256", *c.ResourcePolicySHA256)
	}
	if oldMode != nodeModeUnconfigured {
		ev = ev.With("previous_vcpus", oldCapacity.VCPUs, "previous_memory_mib", oldCapacity.MemoryMiB, "previous_disk_mib", oldCapacity.DiskMiB, "previous_maintenance", oldCapacity.Maintenance)
		if oldPin.Valid {
			ev = ev.With("previous_resource_policy_sha256", oldPin.String)
		}
	}
	events, e := maintenanceUpgradeEvents(ctx, tx, node, oldMode, nodeMode(c.Maintenance, drain), ev)
	if e != nil {
		return e
	}
	return audit.RecordAndCommit(ctx, tx, events...)
}
func (s *Store) ConfigureQuota(ctx context.Context, actor, project string, q Quota) error {
	if !text(actor, 128) || !text(project, 128) || !text(q.Pool, 128) || q.Machines < 1 || q.Machines > 1000000 || !capacityValid(Capacity{VCPUs: q.VCPUs, MemoryMiB: q.MemoryMiB, DiskMiB: q.DiskMiB}) {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return e
	}
	// Existing row is the admission lock; advisory lock serializes first creation.
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-quota:"+project); e != nil {
		return e
	}
	var existingPool string
	var previous Quota
	e = tx.QueryRowContext(ctx, `SELECT pool,machines,vcpus,memory_mib,disk_mib FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&existingPool, &previous.Machines, &previous.VCPUs, &previous.MemoryMiB, &previous.DiskMiB)
	existed := e == nil
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	u, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return e
	}
	if (u.Machines > 0 || u.DiskMiB > 0) && existingPool != q.Pool {
		return ErrConflict
	}
	if q.Machines < u.Machines || q.VCPUs < u.VCPUs || q.MemoryMiB < u.MemoryMiB || q.DiskMiB < u.DiskMiB {
		return ErrConflict
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO project_quotas(project_id,machines,vcpus,memory_mib,disk_mib,pool) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(project_id) DO UPDATE SET machines=EXCLUDED.machines,vcpus=EXCLUDED.vcpus,memory_mib=EXCLUDED.memory_mib,disk_mib=EXCLUDED.disk_mib,pool=EXCLUDED.pool`, project, q.Machines, q.VCPUs, q.MemoryMiB, q.DiskMiB, q.Pool)
	if e != nil {
		return e
	}
	// SEC-07: no actor and no previous value before. The pool is an
	// operator-chosen name, not a token, so only whether it changed is kept.
	ev := audit.Admin(actor, "quota.machine.set", audit.OutcomeSucceeded).Target(project, project).With("machines", q.Machines, "vcpus", q.VCPUs, "memory_mib", q.MemoryMiB, "disk_mib", q.DiskMiB, "pool_changed", !existed || existingPool != q.Pool)
	if existed {
		ev = ev.With("previous_machines", previous.Machines, "previous_vcpus", previous.VCPUs, "previous_memory_mib", previous.MemoryMiB, "previous_disk_mib", previous.DiskMiB)
	}
	return audit.RecordAndCommit(ctx, tx, ev)
}

const templateColumns = "id,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib,created_at,network_mode,runtime_profile,runtime_profile_sha256"

type scanner interface{ Scan(...any) error }

func scanTemplate(row scanner) (Template, error) {
	var t Template
	var profile []byte
	var digest sql.NullString
	e := row.Scan(&t.ID, &t.Spec.Name, &t.Spec.Pool, &t.Spec.ArtifactPolicyID, &t.Spec.VCPUs, &t.Spec.MemoryMiB, &t.Spec.OverheadMiB, &t.Spec.DiskMiB, &t.Spec.SnapshotMiB, &t.CreatedAt, &t.Spec.NetworkMode, &profile, &digest)
	if e == nil && ((len(profile) > 0) != digest.Valid) {
		return t, ErrInvalid
	}
	if e == nil && len(profile) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(profile))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&t.Spec.RuntimeProfile) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			return t, ErrInvalid
		}
		t.Spec.RuntimeProfileSHA256 = digest.String
	}
	if e == nil && !t.Spec.ValidRuntimeProfile() {
		return t, ErrInvalid
	}
	if e == nil {
		t.EffectiveNetworkLimits = t.Spec.EffectiveNetworkLimits()
	}
	return t, e
}
func (s *Store) RegisterTemplate(ctx context.Context, actor, key string, spec TemplateSpec) (Template, bool, error) {
	var empty Template
	if !spec.ValidRuntimeProfile() || !validNetworkMode(spec.NetworkMode) || !text(actor, 128) || !text(key, 256) || !text(spec.Name, 128) || !text(spec.Pool, 128) || !text(spec.ArtifactPolicyID, 128) || spec.VCPUs < 1 || spec.VCPUs > 1024 || spec.MemoryMiB < 1 || spec.MemoryMiB > 1<<30 || spec.OverheadMiB <= 0 || spec.OverheadMiB > 1<<30 || spec.DiskMiB < 1 || spec.DiskMiB > 1<<40 || spec.SnapshotMiB <= 0 || spec.SnapshotMiB > 1<<40 {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(spec)
	hash := sha256.Sum256(raw)
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-template:"+actor+":"+key); e != nil {
		return empty, false, e
	}
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT request_sha256 FROM machine_templates WHERE issuer_user_id=$1 AND request_key=$2`, actor, key).Scan(&old)
	if e == nil {
		if !bytes.Equal(old, hash[:]) {
			return empty, false, ErrConflict
		}
		t, e := scanTemplate(tx.QueryRowContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE issuer_user_id=$1 AND request_key=$2`, actor, key))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(t, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	var policy string
	e = tx.QueryRowContext(ctx, `SELECT id FROM node_artifact_policies WHERE id=$1 AND pool=$2 AND revoked_at IS NULL FOR SHARE`, spec.ArtifactPolicyID, spec.Pool).Scan(&policy)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrInvalid
	}
	if e != nil {
		return empty, false, e
	}
	identifier, e := id()
	if e != nil {
		return empty, false, e
	}
	t, e := scanTemplate(tx.QueryRowContext(ctx, `INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib,network_mode,runtime_profile,runtime_profile_sha256) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING `+templateColumns, identifier, actor, key, hash[:], spec.Name, spec.Pool, spec.ArtifactPolicyID, spec.VCPUs, spec.MemoryMiB, spec.OverheadMiB, spec.DiskMiB, spec.SnapshotMiB, spec.NetworkMode, profileJSON(spec), profileDigest(spec)))
	if e != nil {
		return empty, false, e
	}
	if e = audit.RecordAndCommit(ctx, tx, templateEvent(actor, t)); e != nil {
		return empty, false, e
	}
	return t, false, nil
}

// templateEvent is the template.register event (SEC-07), recorded once, at
// registration, after the request lock and the artifact policy lock; the
// replay returned above records nothing. It holds the stored sizes, the
// artifact policy, the network mode and the runtime profile digest; the
// template name and pool are free text and are not recorded, and neither is
// the request digest, which covers the name.
func templateEvent(actor string, t Template) audit.Event {
	e := audit.Admin(actor, "template.register", audit.OutcomeSucceeded).Target("", t.ID).With("artifact_policy_id", t.Spec.ArtifactPolicyID, "vcpus", t.Spec.VCPUs, "memory_mib", t.Spec.MemoryMiB, "overhead_mib", t.Spec.OverheadMiB, "disk_mib", t.Spec.DiskMiB, "snapshot_mib", t.Spec.SnapshotMiB)
	if t.Spec.NetworkMode != "" {
		e = e.With("network_mode", t.Spec.NetworkMode)
	}
	if t.Spec.RuntimeProfileSHA256 != "" {
		e = e.With("runtime_profile_sha256", t.Spec.RuntimeProfileSHA256)
	}
	return e
}

func profileJSON(s TemplateSpec) any {
	if s.RuntimeProfile == nil {
		return nil
	}
	b, _ := json.Marshal(s.RuntimeProfile)
	return string(b)
}
func profileDigest(s TemplateSpec) any {
	if s.RuntimeProfile == nil {
		return nil
	}
	return s.RuntimeProfileSHA256
}
