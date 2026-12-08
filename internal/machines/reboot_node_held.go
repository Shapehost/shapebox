package machines

// Control-plane scope rule of the node-held artifact class (CKP-06 slice S1,
// docs/design/reboot-inventory-remaining-families.md §3.1 b). A registration
// binds every paired snapshot, released export reference and completed
// publication import abort the graph carries to its own control-plane row on
// the node, one to one, and only preserves them: it never retires, collects,
// releases or restores a snapshot or publication hold.

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// rebootClosureVersionNodeHeld is the ownership closure version that carries
// Snapshots. Version 2 is the reserved multi-generation closure the step 2
// gate refuses, so the node-held closure takes 3. A closure without
// node-held snapshots stays version 1 and byte-identical, and a registration
// stored under version 1 never matches a recomputed version 3 closure: it
// keeps today's refusal of a machine with live snapshots.
const rebootClosureVersionNodeHeld = 3

// RebootSnapshotBinding is one disk_snapshots row a registration binds, as
// the control plane read it under the registration's row lock.
type RebootSnapshotBinding struct {
	SnapshotID     string `json:"snapshot_id"`
	ProjectID      string `json:"project_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
	State          string `json:"state"`
	DiskMiB        int64  `json:"disk_mib"`
}

// rebootNodeHeldScope matches the graph's node-held bindings against the
// node's rows and returns the closure bindings and the bound ready snapshot
// IDs. Any row in scope without its host set, any host set without its row,
// and any unfinished state on either side is ErrConflict.
//
//   - Snapshots: every disk_snapshots row on the node whose state is not
//     deleted, plus each deleted row whose host tombstone the graph carries,
//     read with its snapshot_reservations row FOR SHARE. capturing and
//     deleting refuse (unfinished_snapshot). ready needs a ready host set and
//     a held reservation; deleted a deleted host set and a released one.
//   - Publications: every snapshot_publications row on the node, FOR SHARE.
//     pending, verified and canceling refuse (unfinished_publication). A
//     publication follows its snapshot's scope: of a snapshot in scope,
//     released (helper release acknowledged) and canceled_dispatched
//     (cancellation release acknowledged) need the host reference whose
//     terminal record is the stored release receipt, and canceled (never
//     dispatched) must have none.
//   - Import aborts: every publication_restore_aborts row of a restore on the
//     node, FOR SHARE. released needs the host abort with the stored abort and
//     receipt digests; superseded must have none; requested and drained refuse
//     (unfinished_publication_import).
//
// A state change after the host capture makes the match fail; it never binds
// a stale state. Migration 0085 then keeps the bound snapshot rows still for
// the registration's lifetime.
//
// Lock order: snapshot and publication writers lock their disk_snapshots row,
// then their snapshot_publications row, then the source machine (CompleteSnapshot
// through rebootUnfenced; the 0047 and 0084 fence triggers through PERFORM ...
// FOR SHARE). So validateRebootOwnership reads the snapshot and publication
// rows before it locks the node's machines FOR UPDATE. An import abort writer
// locks its restored machine first (publicationAbortNodeLock), so the aborts
// are read after the machines (rebootNodeHeldAborts).
func rebootNodeHeldScope(ctx context.Context, tx *sql.Tx, node string, snapshots map[string]hostruntime.RecoverySnapshotBinding, exports map[string]hostruntime.RecoverySnapshotExportBinding) ([]RebootSnapshotBinding, []string, error) {
	var ids []string
	for id := range snapshots {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if ids == nil {
		ids = []string{}
	}
	graphIDs, _ := json.Marshal(ids)
	const scope = `d.node_id=$1 AND (d.state<>'deleted' OR d.id IN (SELECT jsonb_array_elements_text($2::jsonb)))`
	rows, e := tx.QueryContext(ctx, `SELECT d.id,d.project_id,d.source_machine_id,d.state,COALESCE(d.manifest_sha256,''),q.node_id,q.project_id,q.disk_mib,q.released_at IS NOT NULL FROM disk_snapshots d JOIN snapshot_reservations q ON q.snapshot_id=d.id WHERE `+scope+` ORDER BY d.id FOR SHARE OF d,q`, node, string(graphIDs))
	if e != nil {
		return nil, nil, e
	}
	var bound []RebootSnapshotBinding
	var ready []string
	scoped := map[string]bool{}
	for rows.Next() {
		var b RebootSnapshotBinding
		var source, reservationNode, reservationProject string
		var released bool
		if e = rows.Scan(&b.SnapshotID, &b.ProjectID, &source, &b.State, &b.ManifestSHA256, &reservationNode, &reservationProject, &b.DiskMiB, &released); e != nil {
			rows.Close()
			return nil, nil, e
		}
		h, ok := snapshots[b.SnapshotID]
		if !ok || h.State != b.State || h.ProjectID != b.ProjectID || h.SourceMachineID != source || h.ManifestSHA256 != b.ManifestSHA256 || h.DiskMiB != b.DiskMiB || reservationNode != node || reservationProject != b.ProjectID || released != (b.State == hostruntime.RecoverySnapshotDeleted) {
			rows.Close()
			return nil, nil, ErrConflict
		}
		if b.State == hostruntime.RecoverySnapshotReady {
			ready = append(ready, b.SnapshotID)
		}
		bound = append(bound, b)
		scoped[b.SnapshotID] = true
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, nil, e
	}
	// A row in scope without a reservation would be silently dropped by the
	// join; one host set without a row of this node is never matched.
	var count int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM disk_snapshots d WHERE `+scope, node, string(graphIDs)).Scan(&count); e != nil {
		return nil, nil, e
	}
	if count != len(bound) || len(bound) != len(snapshots) {
		return nil, nil, ErrConflict
	}

	rows, e = tx.QueryContext(ctx, `SELECT p.id,p.snapshot_id,p.state,d.command_sha256,d.release_sha256,c.release_sha256 FROM snapshot_publications p LEFT JOIN snapshot_publication_dispatch d ON d.publication_id=p.id LEFT JOIN snapshot_publication_cancellations c ON c.publication_id=p.id WHERE p.node_id=$1 ORDER BY p.id FOR SHARE OF p`, node)
	if e != nil {
		return nil, nil, e
	}
	matched := 0
	for rows.Next() {
		var id, snapshot, state string
		var command sql.NullString
		var dispatchRelease, cancelRelease []byte
		if e = rows.Scan(&id, &snapshot, &state, &command, &dispatchRelease, &cancelRelease); e != nil {
			rows.Close()
			return nil, nil, e
		}
		h, ok := exports[id]
		var outcome string
		var receipt []byte
		if state != "canceled" && state != "released" && state != "canceled_dispatched" {
			// pending, verified, canceling: still dispatching, whatever its
			// snapshot's scope.
			rows.Close()
			return nil, nil, ErrConflict
		}
		if !scoped[snapshot] {
			// A publication follows its snapshot's scope: one of a deleted
			// snapshot whose host tombstone is gone has no host set either.
			// The graph cannot carry an export without its snapshot set.
			if ok {
				rows.Close()
				return nil, nil, ErrConflict
			}
			continue
		}
		switch state {
		case "canceled":
			// Canceled before dispatch: the helper never saw it.
			if ok {
				rows.Close()
				return nil, nil, ErrConflict
			}
			continue
		case "released":
			outcome, receipt = "verified", dispatchRelease
		case "canceled_dispatched":
			outcome, receipt = "canceled", cancelRelease
		}
		if !ok || len(receipt) == 0 || !command.Valid || h.Outcome != outcome || h.SnapshotID != snapshot || h.CommandSHA256 != command.String || h.ReleaseSHA256 != hex.EncodeToString(receipt) {
			rows.Close()
			return nil, nil, ErrConflict
		}
		matched++
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, nil, e
	}
	if matched != len(exports) {
		return nil, nil, ErrConflict
	}
	return bound, ready, nil
}

// rebootNodeHeldAborts matches the graph's import aborts against every
// publication_restore_aborts row of a restore on the node, FOR SHARE (see
// rebootNodeHeldScope).
func rebootNodeHeldAborts(ctx context.Context, tx *sql.Tx, node string, aborts map[string]hostruntime.RecoveryImportAbortBinding) error {
	rows, e := tx.QueryContext(ctx, `SELECT a.operation_id,a.abort_operation_id,a.abort_sha256,a.receipt_sha256,a.released_at IS NOT NULL,a.superseded_at IS NOT NULL FROM publication_restore_aborts a JOIN publication_restore_references r ON r.operation_id=a.operation_id WHERE r.node_id=$1 ORDER BY a.operation_id FOR SHARE OF a`, node)
	if e != nil {
		return e
	}
	matched := 0
	for rows.Next() {
		var op, abortOp, abortHash string
		var receipt []byte
		var released, superseded bool
		if e = rows.Scan(&op, &abortOp, &abortHash, &receipt, &released, &superseded); e != nil {
			rows.Close()
			return e
		}
		h, ok := aborts[op]
		if superseded && !ok {
			// Runtime evidence won: no abort ran on the helper.
			continue
		}
		if superseded || !released || !ok || h.AbortOperationID != abortOp || h.AbortSHA256 != abortHash || h.ReceiptSHA256 != hex.EncodeToString(receipt) {
			rows.Close()
			return ErrConflict
		}
		matched++
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	if matched != len(aborts) {
		return ErrConflict
	}
	return nil
}

// rebootNodeHeldBound runs the scope rule and returns the closure bindings
// and the bound ready snapshot IDs as a JSON array for the per-machine
// snapshot rule.
func rebootNodeHeldBound(ctx context.Context, tx *sql.Tx, node string, snapshots map[string]hostruntime.RecoverySnapshotBinding, exports map[string]hostruntime.RecoverySnapshotExportBinding) ([]RebootSnapshotBinding, string, error) {
	bound, ready, e := rebootNodeHeldScope(ctx, tx, node, snapshots, exports)
	if e != nil {
		return nil, "", e
	}
	if ready == nil {
		ready = []string{}
	}
	raw, _ := json.Marshal(ready)
	return bound, string(raw), nil
}
