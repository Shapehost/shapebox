package machines

import (
	"context"
	"database/sql"
	"errors"
)

// Bind the current local pair to the independently recorded capture. A
// replacement manifest can be internally valid and carry a matching new pin.
// Keep the recovery projection and mutation admission on the same predicate.
const snapshotCaptureMatch = `o.operation_id=d.create_operation_id AND o.snapshot_id=d.id AND o.node_id=d.node_id
 AND o.action='create' AND o.completed_at=d.ready_at AND o.command=d.command
 AND o.result->'manifest'=d.manifest AND o.result->>'manifest_sha256'=d.manifest_sha256
 AND o.completion->>'manifest_sha256'=d.manifest_sha256
 AND o.completion->>'state'='ready' AND o.completion->'disk_reservation_held'='true'::jsonb`

func (r Snapshot) backedBy(mib int64, commandHash string) bool {
	return r.Manifest != nil && r.Command.SHA256() == commandHash &&
		(r.Manifest.Root.Bytes+r.Manifest.Data.Bytes+(1<<20)-1)>>20 == mib
}

// The caller has validated the local snapshot. Hold the charge and capture
// rows through the decision. A remote publication has independent backing.
func requireSnapshotBacking(ctx context.Context, tx *sql.Tx, r Snapshot) error {
	var mib int64
	var commandHash string
	err := tx.QueryRowContext(ctx, `SELECT q.disk_mib,o.command_sha256 FROM disk_snapshots d
 JOIN snapshot_reservations q ON q.snapshot_id=d.id AND q.project_id=d.project_id AND q.node_id=d.node_id
 JOIN snapshot_operations o ON `+snapshotCaptureMatch+`
 WHERE d.id=$1 AND d.project_id=$2 AND d.node_id=$3 AND d.state=$4 AND d.manifest_sha256=$5
 AND q.released_at IS NULL FOR SHARE OF d,q,o`, r.ID, r.ProjectID, r.NodeID, r.State, r.ManifestSHA256).Scan(&mib, &commandHash)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if !r.backedBy(mib, commandHash) {
		return ErrConflict
	}
	return nil
}
