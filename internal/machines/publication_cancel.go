package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// CancelPublication releases undispatched admissions synchronously. Dispatched
// admissions are fenced and retain their holds until drain and helper release.
func (s *Store) CancelPublication(ctx context.Context, actor, project, publication, key string) (_ SnapshotPublication, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty SnapshotPublication
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(publication) || !text(key, 256) {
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
	// An unknown publication, or one of another project, is refused like
	// an unknown id (403) before the idempotency record, so reusing a key
	// cannot turn the refusal into a changed-request 409 (SEC-58).
	// Publication rows are never deleted or moved, so a replay always
	// passes.
	if e = publicationInProject(ctx, tx, project, publication); e != nil {
		return empty, false, e
	}
	old, raw, h, e := publicationRequest(ctx, tx, project, "snapshot.publish.cancel", key, map[string]string{"publication_id": publication})
	if e != nil {
		return empty, false, e
	}
	if old != "" {
		p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE cancel_operation_id=$1 AND project_id=$2`, old, project))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(p, true, tx.Commit())
	}
	var locked string
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM snapshot_publication_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked); e != nil {
		return empty, false, e
	}
	var node, snapshot string
	if e = tx.QueryRowContext(ctx, `SELECT node_id,snapshot_id FROM snapshot_publications WHERE id=$1 AND project_id=$2`, publication, project).Scan(&node, &snapshot); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	} else if e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&locked); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM disk_snapshots WHERE id=$1 FOR UPDATE`, snapshot).Scan(&locked); e != nil {
		return empty, false, e
	}
	p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND project_id=$2 FOR UPDATE`, publication, project))
	if e != nil {
		return empty, false, e
	}
	if p.State != "pending" {
		return empty, false, ErrConflict
	}
	var operationState string
	var revision int64
	if e = tx.QueryRowContext(ctx, `SELECT status,revision FROM operations WHERE id=$1 FOR UPDATE`, p.OperationID).Scan(&operationState, &revision); e != nil {
		return empty, false, e
	}
	if (p.DispatchStartedAt == nil && (operationState != "pending" || revision != 0)) || (p.DispatchStartedAt != nil && (operationState != "running" || revision != 1)) {
		return empty, false, ErrConflict
	}
	op, e := id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	if p.DispatchStartedAt != nil {
		p, e = requestPublicationCancellation(ctx, tx, p, op, key, raw, h, now)
		if e != nil {
			return empty, false, e
		}
		// Dispatched: the node drains the export, so the cancel is admitted
		// here and completes on its receipt.
		return confirmedRelease(p, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "publication.cancel", audit.OutcomeAccepted).Target(project, publication).Operation(op).With("publication_operation_id", p.OperationID)))
	}
	p.State = "canceled"
	p.CanceledAt = &now
	p.CancelOperationID = op
	result, e := json.Marshal(p)
	if e != nil {
		return empty, false, e
	}
	resultHash := sha256.Sum256(result)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'snapshot.publish.cancel',$3,$4,$5)`, op, project, key, h, string(raw)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publications SET state='canceled',canceled_at=$2,cancel_operation_id=$3 WHERE id=$1`, publication, now, op); e != nil {
		return empty, false, e
	}
	for _, statement := range []string{
		`UPDATE snapshot_publication_reservations SET remote_released_at=$2,staging_released_at=$2 WHERE publication_id=$1 AND remote_released_at IS NULL AND staging_released_at IS NULL`,
		`UPDATE snapshot_transfer_references SET released_at=$2 WHERE publication_id=$1 AND released_at IS NULL`,
	} {
		update, e := tx.ExecContext(ctx, statement, publication, now)
		if e != nil {
			return empty, false, e
		}
		n, e := update.RowsAffected()
		if e != nil {
			return empty, false, e
		}
		if n != 1 {
			return empty, false, ErrConflict
		}
	}
	if _, e = tx.ExecContext(ctx, `UPDATE operations SET status='canceled',revision=1,observed_state=$2 WHERE id=$1`, p.OperationID, string(result)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,observed_state) VALUES($1,'publication:cancel-undispatched',$2,0,1,'canceled',$3)`, p.OperationID, resultHash[:], string(result)); e != nil {
		return empty, false, e
	}
	payload, _ := json.Marshal(map[string]any{"operation_id": p.OperationID, "revision": 1, "status": "canceled"})
	if e = observationEvent(ctx, tx, p.OperationID, "operation.transitioned", 1, payload); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE outbox_events SET delivered_at=$2 WHERE operation_id=$1 AND event_type='operation.requested' AND delivered_at IS NULL`, p.OperationID, now); e != nil {
		return empty, false, e
	}
	// Even a synchronously completed operation requires revision-zero request
	// history before its transitions; the operation event reader rejects gaps.
	event, e := id()
	if e != nil {
		return empty, false, e
	}
	requested, _ := json.Marshal(map[string]string{"operation_id": op, "publication_id": publication})
	if _, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, event, op, string(requested)); e != nil {
		return empty, false, e
	}
	if e = snapshotCompleteOperation(ctx, tx, op, result, resultHash[:]); e != nil {
		return empty, false, e
	}
	return confirmedRelease(p, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "publication.cancel", audit.OutcomeSucceeded).Target(project, publication).Operation(op).With("publication_operation_id", p.OperationID)))
}
