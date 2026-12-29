package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/enrollment"
	"io"
)

func resolveNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate) (string, error) {
	if leaf == nil {
		return "", ErrUnauthorized
	}
	parsed, e := x509.ParseCertificate(leaf.Raw)
	if e != nil {
		return "", ErrUnauthorized
	}
	sum := sha256.Sum256(parsed.Raw)
	var node string
	// The same predicate as enrollment.lockIdentity, without its row lock:
	// a revoked node, a retired or expired certificate and an ended rotation
	// overlap are refused here, before any record is read, so they get the
	// never-enrolled answer instead of a record's state (SEC-62). Callers
	// still call authenticate, which locks and re-checks, before any grant
	// or write.
	e = tx.QueryRowContext(ctx, `SELECT c.node_id FROM node_certificates c JOIN nodes n ON n.id=c.node_id WHERE c.fingerprint=$1 AND c.serial=$2 AND n.state='Validating' AND n.revoked_at IS NULL AND c.not_before<=clock_timestamp() AND c.not_after>clock_timestamp() AND (c.status='active' OR (c.status='overlap' AND c.overlap_until>clock_timestamp()))`, sum[:], parsed.SerialNumber.String()).Scan(&node)
	if errors.Is(e, sql.ErrNoRows) {
		return "", ErrUnauthorized
	}
	return node, e
}

// nodeRecord maps a node-route lookup by identifier that found no row to
// ErrUnauthorized, the answer a record bound to another node gets from
// authenticate. An unknown identifier and another node's identifier are then
// indistinguishable (SEC-61, the SEC-56/57/58 rule on node routes), as
// loadCommand and disposalNode already answer.
func nodeRecord(e error) error {
	if errors.Is(e, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	return e
}
func authenticate(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, node string) error {
	id, e := enrollment.LockIdentity(ctx, tx, leaf)
	if errors.Is(e, enrollment.ErrUnauthorized) {
		return ErrUnauthorized
	}
	if e != nil {
		return e
	}
	if id != node {
		return ErrUnauthorized
	}
	return nil
}
func loadCommand(ctx context.Context, tx *sql.Tx, node, operation string) (Command, error) {
	var c Command
	var raw []byte
	e := tx.QueryRowContext(ctx, `SELECT e.payload FROM machine_incarnations m JOIN outbox_events e ON e.operation_id=m.operation_id AND e.event_type='operation.requested' AND e.operation_revision=0 WHERE m.node_id=$1 AND m.operation_id=$2`, node, operation).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		return c, ErrUnauthorized
	}
	if e != nil {
		return c, e
	}
	if len(raw) > 65536 {
		return c, ErrConflict
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(&struct{}{}) != io.EOF || !c.Valid() || c.NodeID != node || c.OperationID != operation {
		return c, ErrConflict
	}
	return c, nil
}
func deliveryAuthority(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, c Command) error {
	if c.Version == 5 || c.Version == 6 || c.Version == 7 {
		return ErrConflict
	} // Dedicated checkpoint dispatch and grants only.
	// Requester authorization precedes quota/node locks, as at admission.
	if c.Version == 4 {
		if e := publicationRestoreIssuer(ctx, tx, c); e != nil {
			return e
		}
	}

	var project, template string
	var generation, epoch int64
	var assignment, nodeGeneration, desired, observed string
	e := tx.QueryRowContext(ctx, `SELECT project_id,template_id,assignment_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state FROM machines WHERE id=$1 AND node_id=$2 AND current_operation_id=$3`, c.MachineID, c.NodeID, c.OperationID).Scan(&project, &template, &assignment, &nodeGeneration, &generation, &epoch, &desired, &observed)
	if e != nil {
		return ErrConflict
	}
	if assignment != c.AssignmentID || nodeGeneration != c.NodeGeneration || generation != c.Generation || epoch != c.Epoch || desired != "running" || observed != "pending" {
		return ErrConflict
	}
	var pool string
	e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR SHARE`, project).Scan(&pool)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	t, e := scanTemplate(tx.QueryRowContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE id=$1 FOR SHARE`, template))
	if e != nil {
		return e
	}
	if !t.Spec.Equal(c.Template) || pool != c.Template.Pool {
		return ErrNoCapacity
	}
	var policy string
	e = tx.QueryRowContext(ctx, `SELECT id FROM node_artifact_policies WHERE id=$1 AND pool=$2 AND revoked_at IS NULL AND manifest=$3::jsonb FOR SHARE`, c.Template.ArtifactPolicyID, pool, string(c.Artifacts)).Scan(&policy)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	if e = authenticate(ctx, tx, leaf, c.NodeID); e != nil {
		return e
	}
	// The first read determines lock order only. An observation can commit
	// while authentication waits for the node, leaving the reservation intact.
	// Pin the same pending assignment through delivery or grant issuance.
	var current string
	e = tx.QueryRowContext(ctx, `SELECT id FROM machines
 WHERE id=$1 AND node_id=$2 AND current_operation_id=$3 AND project_id=$4 AND template_id=$5
 AND assignment_id=$6 AND node_generation_sha256=$7 AND generation=$8 AND assignment_epoch=$9
 AND desired_state='running' AND observed_state='pending' FOR SHARE`,
		c.MachineID, c.NodeID, c.OperationID, project, template, c.AssignmentID, c.NodeGeneration, c.Generation, c.Epoch).Scan(&current)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrConflict
	}
	if e != nil {
		return e
	}
	var eligible bool
	e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_capacities cap ON cap.node_id=n.id JOIN node_qualifications q ON q.id=n.qualification_id JOIN machine_reservations r ON r.machine_id=$1 WHERE n.id=$2 AND n.pool=$3 AND n.reported_generation=$4 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND NOT cap.maintenance AND q.receipt->'host_generation'->'artifacts'=$5::jsonb AND r.released_at IS NULL AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL AND r.node_id=n.id AND r.project_id=$6 AND r.vcpus=$7 AND r.memory_mib=$8 AND r.disk_mib=$9)`, c.MachineID, c.NodeID, pool, c.NodeGeneration, string(c.Artifacts), project, c.ReservedVCPUs, c.ReservedMemoryMiB, c.ReservedDiskMiB).Scan(&eligible)
	if e != nil {
		return e
	}
	if e = qualifiedRuntimeProfile(ctx, tx, c.NodeID, c.Template); e != nil {
		return e
	}
	if e = qualifiedNetwork(ctx, tx, c.NodeID, c.Template.NetworkMode); e != nil {
		return e
	}
	if !eligible {
		return ErrNoCapacity
	}
	if c.Version == 4 {
		if c.RestoreProjectID != project {
			return ErrConflict
		}
		if e = publicationRestoreAuthority(ctx, tx, c); e != nil {
			return e
		}
	}
	if c.Version == 3 {
		if c.RestoreProjectID != project {
			return ErrConflict
		}
		snapshot, err := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots
 WHERE id=$1 AND project_id=$2 AND node_id=$3 AND state='ready' AND manifest_sha256=$4
 AND EXISTS(SELECT 1 FROM snapshot_restore_references WHERE snapshot_id=$1 AND operation_id=$5 AND machine_id=$6 AND released_at IS NULL)
 FOR SHARE`, c.SnapshotID, project, c.NodeID, c.SnapshotManifestSHA256, c.OperationID, c.MachineID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		return requireSnapshotBacking(ctx, tx, snapshot)
	}
	return nil
}
func (s *Store) NextCommand(ctx context.Context, leaf *x509.Certificate) (*Command, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, e
	}
	networkOK := true
	if e = qualifiedNetwork(ctx, tx, node, "restricted_ipv4_egress"); errors.Is(e, ErrNoCapacity) {
		networkOK = false
	} else if e != nil {
		return nil, e
	}
	var operation string
	e = tx.QueryRowContext(ctx, nextMachineOperationSQL, node, networkOK).Scan(&operation)
	if errors.Is(e, sql.ErrNoRows) {
		if e = authenticate(ctx, tx, leaf, node); e != nil {
			return nil, e
		}
		return nil, tx.Commit()
	}
	if e != nil {
		return nil, e
	}
	c, e := loadCommand(ctx, tx, node, operation)
	if e != nil {
		return nil, e
	}
	if e = deliveryAuthority(ctx, tx, leaf, c); errors.Is(e, ErrNoCapacity) {
		if e = authenticate(ctx, tx, leaf, node); e != nil {
			return nil, e
		}
		return nil, tx.Commit()
	} else if e != nil {
		return nil, e
	}
	// A concurrent acknowledgement may have committed while locks were acquired.
	var received bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_command_receipts WHERE operation_id=$1)`, operation).Scan(&received); e != nil {
		return nil, e
	}
	if received {
		return nil, tx.Commit()
	}
	return confirmedResult(&c, tx.Commit())
}
func scanCommandReceipt(row scanner) (CommandReceipt, error) {
	var r CommandReceipt
	e := row.Scan(&r.OperationID, &r.AssignmentID, &r.NodeID, &r.CommandSHA256, &r.ReceivedAt)
	r.Scope = "assignment_received"
	return r, e
}
func (s *Store) AckCommand(ctx context.Context, leaf *x509.Certificate, operation, hash string) (CommandReceipt, error) {
	var empty CommandReceipt
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, e
	}
	replay := func() (CommandReceipt, error) {
		return scanCommandReceipt(tx.QueryRowContext(ctx, `SELECT operation_id,assignment_id,node_id,command_sha256,received_at FROM machine_command_receipts WHERE operation_id=$1 AND node_id=$2`, operation, node))
	}
	r, e := replay()
	if e == nil {
		if e = authenticate(ctx, tx, leaf, node); e != nil {
			return empty, e
		}
		if r.CommandSHA256 != hash {
			return empty, ErrConflict
		}
		return confirmedResult(r, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, e
	}
	c, e := loadCommand(ctx, tx, node, operation)
	if e != nil {
		if authErr := authenticate(ctx, tx, leaf, node); authErr != nil {
			return empty, authErr
		}
		return empty, e
	}
	if c.SHA256() != hash {
		if e = authenticate(ctx, tx, leaf, node); e != nil {
			return empty, e
		}
		return empty, ErrConflict
	}
	authorityErr := deliveryAuthority(ctx, tx, leaf, c)
	if authorityErr != nil {
		if authErr := authenticate(ctx, tx, leaf, node); authErr != nil {
			return empty, authErr
		}
		if !errors.Is(authorityErr, ErrConflict) {
			return empty, authorityErr
		}
	}
	// An identical ack followed by a running observation may have
	// committed during the lock wait. Only replay an existing receipt.
	r, e = replay()
	if e == nil {
		if r.CommandSHA256 != hash {
			return empty, ErrConflict
		}
		return confirmedResult(r, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, e
	}
	if authorityErr != nil {
		return empty, authorityErr
	}
	r, e = scanCommandReceipt(tx.QueryRowContext(ctx, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5) RETURNING operation_id,assignment_id,node_id,command_sha256,received_at`, operation, c.MachineID, c.AssignmentID, node, hash))
	if e != nil {
		return empty, e
	}
	return confirmedResult(r, tx.Commit())
}

const nextMachineOperationSQL = `SELECT m.current_operation_id FROM machines m JOIN machine_templates t ON t.id=m.template_id JOIN node_artifact_policies p ON p.id=t.artifact_policy_id JOIN project_quotas quota ON quota.project_id=m.project_id JOIN node_inventory v ON v.id=m.node_id JOIN nodes n ON n.id=m.node_id JOIN node_qualifications q ON q.id=n.qualification_id JOIN node_capacities cap ON cap.node_id=n.id WHERE m.node_id=$1 AND (t.network_mode='' OR $2) AND NOT cap.maintenance AND q.receipt->'host_generation'->'artifacts'=p.manifest AND m.desired_state='running' AND m.observed_state='pending' AND NOT EXISTS(SELECT 1 FROM checkpoint_damage_fences f WHERE f.recovery_operation_id=m.current_operation_id) AND NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries cold WHERE cold.operation_id=m.current_operation_id) AND NOT EXISTS(SELECT 1 FROM machine_command_receipts r WHERE r.operation_id=m.current_operation_id) AND p.revoked_at IS NULL AND quota.pool=t.pool AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND n.reported_generation=m.node_generation_sha256 ORDER BY m.created_at,m.id LIMIT 1`
