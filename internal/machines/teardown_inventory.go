package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// An authenticated request must identify the pinned requester, even if
// another active administrator supplied one of the approvals. The recorder
// deliberately omits mismatched request metadata, so check before reading
// either history. Private offline reviews have no attached HTTP request.
func teardownRequesterMatches(ctx context.Context, actor string) bool {
	req, ok := audit.RequestFrom(ctx)
	return !ok || (req.UserID == actor && req.AuthnMethod == audit.AuthnSession && commandID.MatchString(req.AuthSessionID))
}

// teardownEvidenceSnapshot captures terminal projections in the same read-only
// transaction as historical qualification, release, lineage and hold checks.
// No caller receives partial proofs. A successful read does not fence new work.
func (s *Store) teardownEvidenceSnapshot(ctx context.Context, scope teardownReviewScope, expected verifiedAssignmentHead, approved *approvedTeardownExport) (*teardownInventoryEvidence, error) {
	return s.teardownEvidenceAt(ctx, scope, expected.Anchor, approved)
}

// A paired-only handoff has an authenticated audit tip but no ordinary
// assignment head. Check the tip independently of assignment coverage.
func (s *Store) teardownEvidenceAt(ctx context.Context, scope teardownReviewScope, tip teardownAssignmentAnchor, approved *approvedTeardownExport) (*teardownInventoryEvidence, error) {
	return s.teardownEvidenceInSnapshot(ctx, scope, tip, approved, false)
}

// A cold installation observer must compare its independently retained
// head in the issuer snapshot even before an export event exists.
func (s *Store) teardownEvidenceInSnapshot(ctx context.Context, scope teardownReviewScope, tip teardownAssignmentAnchor, approved *approvedTeardownExport, requireTip bool) (*teardownInventoryEvidence, error) {
	expectedSchema, actor, node, generation, qualificationID := scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID
	if !teardownRequesterMatches(ctx, actor) {
		return nil, ErrUnauthorized
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// A filtered projection cannot establish that all owners have settled.
	if _, err := tx.ExecContext(ctx, "SET LOCAL row_security = off"); err != nil {
		return nil, err
	}
	if err := pinTeardownInventory(ctx, tx, expectedSchema); err != nil {
		return nil, err
	}
	// admin uses FOR SHARE, which is invalid in a read-only transaction.
	var ok bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM auth_users WHERE id=$1 AND platform_admin AND disabled_at IS NULL)`, actor).Scan(&ok); err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrUnauthorized
	}
	// A successful restricted read can be stale by the time this issuer
	// snapshot begins. Check both pins here before rebuilding released bytes.
	if approved != nil {
		p := approved.pins
		if !p.valid() || p.Scope != scope || tip.Seq != p.Tip.Seq+1 ||
			tip.NodeID != scope.NodeID || tip.InstallPlanSHA256 != scope.InstallPlanSHA256 || tip.GenerationSHA256 != scope.GenerationSHA256 {
			return nil, ErrConflict
		}
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM auth_users WHERE id=$1 AND platform_admin AND disabled_at IS NULL)`, p.SecondAdmin).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, ErrUnauthorized
		}
		if q := approved.qualified; q != nil {
			// Keep the restricted reader's privileges unchanged. Only the
			// issuer reads the original enrollment in this same snapshot.
			if q.pin.InstallPlanSHA256 != scope.InstallPlanSHA256 || q.client.NodeID != node ||
				q.client.ChallengeID != qualificationID || q.client.GenerationSHA256 != generation ||
				q.client.ReceiptSHA256 != approved.qualification {
				return nil, ErrConflict
			}
			if err := lockTeardownTables(ctx, tx, expectedSchema, []string{"enrollment_tickets", "node_certificates"}); err != nil {
				return nil, err
			}
			if err := checkTeardownQualifiedClient(ctx, tx, q.pin, q.client, p.Scope.Installation.Enrollment); err != nil {
				return nil, err
			}
		}
	}
	if approved != nil || requireTip {
		if err := audit.CheckAssignmentTip(ctx, tx, expectedSchema, tip.Seq, tip.Hash); err != nil {
			return nil, err
		}
	}
	if node == "" || !commandHash.MatchString(generation) {
		return nil, ErrConflict
	}
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM node_capacities WHERE node_id=$1 AND maintenance AND NOT drain_only)
 AND NOT EXISTS (SELECT 1 FROM machine_incarnations i JOIN machines m ON m.id=i.machine_id
                 WHERE i.node_id=$1 AND m.node_id<>$1)`, node).Scan(&ok); err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrConflict
	}

	// Never filter out incomplete machines. Reject canceled transitions so the live
	// (machine_id,generation) uniqueness constraint
	// plus the count and range checks prove that the lineage has no gaps.
	rows, err := tx.QueryContext(ctx, `
 SELECT m.operation_id,m.project_id,m.id,
   m.desired_state='deleted' AND m.observed_state='deleted'
   AND m.node_generation_sha256=$2 AND m.generation BETWEEN 1 AND 1024
   AND r.released_at IS NOT NULL AND r.compute_released_at IS NOT NULL
   AND (SELECT count(*) FROM machine_incarnations i WHERE i.machine_id=m.id)=m.generation
   AND NOT EXISTS (
     SELECT 1 FROM machine_incarnations i
     LEFT JOIN machine_incarnations p ON p.operation_id=i.previous_operation_id
     WHERE i.machine_id=m.id AND (
       i.transition_canceled_at IS NOT NULL OR i.node_id<>m.node_id OR i.node_generation_sha256<>$2
       OR i.operation_id !~ '^[0-9a-f]{32}$' OR i.generation>m.generation
       OR (i.generation=1 AND (i.operation_id<>m.operation_id OR i.previous_operation_id IS NOT NULL))
       OR (i.generation>1 AND (p.machine_id IS DISTINCT FROM m.id OR p.generation<>i.generation-1))
       OR (i.generation=m.generation AND i.operation_id<>m.current_operation_id)))
 FROM machines m LEFT JOIN machine_reservations r
 ON r.machine_id=m.id AND r.node_id=m.node_id AND r.project_id=m.project_id
 WHERE m.node_id=$1 ORDER BY m.operation_id COLLATE "C" LIMIT 1025`, node, generation)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var owners []hostruntime.RecoveryOwnerClaim
	for rows.Next() {
		var c hostruntime.RecoveryOwnerClaim
		if err = rows.Scan(&c.OwnerOperationID, &c.ProjectID, &c.MachineID, &ok); err != nil {
			return nil, err
		}
		if !ok || len(owners) >= 1024 || !commandID.MatchString(c.ProjectID) || !commandID.MatchString(c.MachineID) {
			return nil, ErrConflict
		}
		owners = append(owners, c)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(owners) == 0 {
		return nil, ErrConflict
	}
	g, receiptSHA, err := teardownQualification(ctx, tx, node, generation, qualificationID)
	if err != nil {
		return nil, err
	}
	evidence := &teardownInventoryEvidence{Generation: g, QualificationReceiptSHA256: receiptSHA, qualificationNode: node, qualificationChallenge: qualificationID}
	if err = evidence.teardownDeletedOwners(ctx, tx, node, g, owners); err != nil {
		return nil, err
	}
	if err = teardownStorageHolds(ctx, tx, node); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return evidence, nil
}

// The owner and snapshot walks must cover one another in this transaction.
// A restore is consumed only by the original disk owner, never a restart head.
func (evidence *teardownInventoryEvidence) teardownDeletedOwners(ctx context.Context, tx *sql.Tx, node string, g hostruntime.HostGeneration, owners []hostruntime.RecoveryOwnerClaim) error {
	snapshots, err := teardownSnapshotHistory(ctx, tx, node, g)
	if err != nil {
		return err
	}
	captures := make(map[string][]teardownSnapshotEvidence)
	forks := make(map[string]hostruntime.RecoveryRestoreBinding)
	if len(snapshots) > 0 {
		evidence.Paired = &teardownPairedProofs{Version: 1}
		evidence.snapshotResults = make(map[string]pairedAuditResults)
	}
	for _, snap := range snapshots {
		evidence.snapshotResults[snap.Binding.SnapshotID] = snap.results
		evidence.Paired.Snapshots = append(evidence.Paired.Snapshots, teardownSnapshotProof{Binding: snap.Binding, CaptureSHA256: snap.Capture.SHA256(), DeleteSHA256: snap.Delete.SHA256()})
		id := snap.Capture.DiskOwnerOperationID
		captures[id] = append(captures[id], snap)
		bindings, err := teardownSnapshotRestores(ctx, tx, snap.Source, snap.Manifest)
		if err != nil {
			return err
		}
		for _, binding := range bindings {
			if _, duplicate := forks[binding.OperationID]; duplicate || len(forks) >= len(owners) {
				return ErrConflict
			}
			forks[binding.OperationID] = binding
			evidence.Paired.Restores = append(evidence.Paired.Restores, binding)
		}
	}
	generation := g.SHA256()
	for _, owner := range owners {
		id := owner.OwnerOperationID
		var checkpoint bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM machine_checkpoints WHERE machine_id=$1)`, owner.MachineID).Scan(&checkpoint); err != nil {
			return err
		}
		if checkpoint {
			// A checkpoint owner can be a capture source, never a restored fork.
			if forks[id].OperationID != "" {
				return ErrConflict
			}
			err = evidence.teardownCheckpointDeletion(ctx, tx, owner, node, generation, captures[id])
		} else {
			err = evidence.teardownOwnerDeletion(ctx, tx, owner, node, generation, len(captures[id]), forks[id])
		}
		if err != nil {
			return err
		}
		delete(captures, id)
		delete(forks, id)
	}
	if len(captures) != 0 || len(forks) != 0 || len(evidence.Owners) != len(owners) {
		return ErrConflict
	}
	return nil
}

// teardownQualification recovers historical evidence only. A renewal can
// coexist with older live receipts and compacted anchors for the same hash.
// Require every accepted row to agree with the exact typed generation and
// check every live receipt, even when a valid anchor exists.
func teardownQualification(ctx context.Context, tx *sql.Tx, node, generation, qualificationID string) (hostruntime.HostGeneration, string, error) {
	empty := hostruntime.HostGeneration{}
	if !commandID.MatchString(qualificationID) {
		return empty, "", ErrConflict
	}
	g, err := restartPriorGeneration(ctx, tx, node, generation)
	if errors.Is(err, ErrNoCapacity) {
		return empty, "", ErrConflict
	}
	if err != nil {
		return empty, "", err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return empty, "", err
	}
	rows, err := tx.QueryContext(ctx, `
 SELECT receipt,receipt_sha256,id,receipt->'host_generation' IS NOT DISTINCT FROM $3::jsonb
 FROM node_qualifications WHERE node_id=$1 AND generation_sha256=$2 AND accepted_at IS NOT NULL
 UNION ALL
 SELECT NULL,receipt_sha256,challenge_id,host_generation IS NOT DISTINCT FROM $3::jsonb
 FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2`, node, generation, string(raw))
	if err != nil {
		return empty, "", err
	}
	defer rows.Close()
	// A generation can have multiple accepted renewals. Only the exact
	// independently named challenge can serve as the review witness. A
	// tombstone without a retained pair cannot substitute for that witness.
	var selected string
	for rows.Next() {
		var receipt []byte
		var digest, id string
		var matches bool
		if err := rows.Scan(&receipt, &digest, &id, &matches); err != nil {
			return empty, "", err
		}
		if id == qualificationID {
			if selected != "" || !commandHash.MatchString(digest) {
				return empty, "", ErrConflict
			}
			selected = digest
		}
		if !matches || (receipt != nil && restartReceiptIntegrity(receipt, digest, generation, id) != nil) {
			return empty, "", ErrConflict
		}
	}
	if err := rows.Err(); err != nil {
		return empty, "", err
	}
	if selected == "" {
		return empty, "", ErrConflict
	}
	return g, selected, nil
}

// Inspect the entire node, including assignments whose source is elsewhere.
// This first inventory scope excludes retained publications. It never treats a
// released local transfer as proof that remote storage was collected.
func teardownStorageHolds(ctx context.Context, tx *sql.Tx, node string) error {
	for _, q := range enrollment.CheckpointHoldQueries("n.id=$1") {
		var count, disk int64
		if err := tx.QueryRowContext(ctx, q.Query, node).Scan(&count, &disk); err != nil {
			return err
		}
		if count != 0 || disk != 0 {
			return ErrConflict
		}
	}
	var busy bool
	err := tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT FROM machine_reservations WHERE node_id=$1 AND (released_at IS NULL OR compute_released_at IS NULL))
 OR EXISTS(SELECT FROM snapshot_reservations WHERE node_id=$1 AND released_at IS NULL)
 OR EXISTS(SELECT FROM snapshot_publication_reservations WHERE node_id=$1 AND (remote_released_at IS NULL OR staging_released_at IS NULL))
 OR EXISTS(SELECT FROM snapshot_transfer_references WHERE node_id=$1 AND released_at IS NULL)
 OR EXISTS(SELECT FROM publication_restore_references WHERE node_id=$1 AND released_at IS NULL)
 OR EXISTS(SELECT FROM snapshot_publication_tombstones WHERE collector_node_id=$1 AND revoked_at IS NULL AND collected_at IS NULL)`, node).Scan(&busy)
	if err != nil {
		return err
	}
	if busy {
		return ErrConflict
	}
	return nil
}
