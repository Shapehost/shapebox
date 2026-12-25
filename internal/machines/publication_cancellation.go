package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type PublicationCancellation struct {
	Command           hostruntime.ExportCommand `json:"command"`
	CancelOperationID string                    `json:"cancel_operation_id"`
	RequestedAt       time.Time                 `json:"requested_at"`
}

func (v PublicationCancellation) ValidFor(c hostruntime.ExportCommand) bool {
	return c.Valid() && v.Command.Valid() && v.Command.SHA256() == c.SHA256() && commandID.MatchString(v.CancelOperationID) && v.CancelOperationID != c.OperationID && !v.RequestedAt.IsZero()
}

type PublicationCancellationCompletion struct {
	Cancellation PublicationCancellation    `json:"cancellation"`
	Decision     hostruntime.ExportDecision `json:"decision"`
	State        string                     `json:"state"`
	DrainedAt    time.Time                  `json:"drained_at"`
	ReleasedAt   *time.Time                 `json:"released_at,omitempty"`
}

func (v PublicationCancellationCompletion) ValidFor(c hostruntime.ExportCommand) bool {
	return v.Cancellation.ValidFor(c) && v.Decision.ValidFor(c) && v.Decision.Outcome == "canceled" && !v.DrainedAt.IsZero() && !v.DrainedAt.Before(v.Cancellation.RequestedAt) && ((v.State == "drained" && v.ReleasedAt == nil) || (v.State == "released" && v.ReleasedAt != nil && !v.ReleasedAt.Before(v.DrainedAt)))
}
func requestPublicationCancellation(ctx context.Context, tx *sql.Tx, p SnapshotPublication, op, key string, request, requestHash []byte, now time.Time) (SnapshotPublication, error) {
	// The caller locked the pending publication and handled replays.
	// An existing cancellation here contradicts the publication state.
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_publication_cancellations WHERE publication_id=$1)`, p.ID).Scan(&exists); err != nil {
		return p, err
	}
	if exists {
		return p, ErrConflict
	}
	c, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return p, e
	}
	cancellation := PublicationCancellation{Command: c, CancelOperationID: op, RequestedAt: now}
	raw, _ := json.Marshal(cancellation)
	hash := sha256.Sum256(raw)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'snapshot.publish.cancel',$3,$4,$5)`, op, p.ProjectID, key, requestHash, string(request)); e != nil {
		return p, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_publication_cancellations(publication_id,cancel_operation_id,cancellation,cancellation_sha256,requested_at) VALUES($1,$2,$3,$4,$5)`, p.ID, op, string(raw), hash[:], now); e != nil {
		return p, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publications SET state='canceling',cancel_operation_id=$2 WHERE id=$1`, p.ID, op); e != nil {
		return p, e
	}
	event, e := id()
	if e != nil {
		return p, e
	}
	payload, _ := json.Marshal(map[string]string{"operation_id": op, "publication_id": p.ID})
	if _, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, event, op, string(payload)); e != nil {
		return p, e
	}
	p.State = "canceling"
	p.CancelOperationID = op
	p.RemoteCleanupRequired = true
	return p, nil
}
func loadPublicationCancellation(ctx context.Context, tx *sql.Tx, p SnapshotPublication, c hostruntime.ExportCommand) (PublicationCancellation, error) {
	var v PublicationCancellation
	var raw, hash []byte
	if e := tx.QueryRowContext(ctx, `SELECT cancellation,cancellation_sha256 FROM snapshot_publication_cancellations WHERE publication_id=$1`, p.ID).Scan(&raw, &hash); errors.Is(e, sql.ErrNoRows) {
		return v, ErrConflict
	} else if e != nil {
		return v, e
	}
	if len(raw) > 65536 || json.Unmarshal(raw, &v) != nil || !v.ValidFor(c) || v.CancelOperationID != p.CancelOperationID {
		return PublicationCancellation{}, ErrConflict
	}
	canonical, _ := json.Marshal(v)
	sum := sha256.Sum256(canonical)
	if !bytes.Equal(sum[:], hash) {
		return PublicationCancellation{}, ErrConflict
	}
	return v, nil
}
func samePublicationCancellation(a, b PublicationCancellation) bool {
	return a.Command.SHA256() == b.Command.SHA256() && a.CancelOperationID == b.CancelOperationID && a.RequestedAt.Equal(b.RequestedAt)
}
func loadPublicationCancellationCompletion(ctx context.Context, tx *sql.Tx, p SnapshotPublication, c hostruntime.ExportCommand, released bool) (PublicationCancellationCompletion, error) {
	var v PublicationCancellationCompletion
	var raw []byte
	column := "drained_completion"
	want := "drained"
	if released {
		column = "released_completion"
		want = "released"
	}
	if e := tx.QueryRowContext(ctx, `SELECT `+column+` FROM snapshot_publication_cancellations WHERE publication_id=$1`, p.ID).Scan(&raw); errors.Is(e, sql.ErrNoRows) {
		return v, ErrConflict
	} else if e != nil {
		return v, e
	}
	if len(raw) > 65536 || json.Unmarshal(raw, &v) != nil || !v.ValidFor(c) || v.State != want {
		return PublicationCancellationCompletion{}, ErrConflict
	}
	cancellation, e := loadPublicationCancellation(ctx, tx, p, c)
	if e != nil {
		return PublicationCancellationCompletion{}, e
	}
	if !samePublicationCancellation(cancellation, v.Cancellation) {
		return PublicationCancellationCompletion{}, ErrConflict
	}
	return v, nil
}
func (s *Store) GetPublicationCancellation(ctx context.Context, leaf *x509.Certificate, id, hash string) (PublicationCancellation, bool, error) {
	var z PublicationCancellation
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) {
		return z, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, false, e
	}
	defer tx.Rollback()
	p, e := publicationLock(ctx, tx, leaf, id, false)
	if e != nil {
		return z, false, e
	}
	c, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return z, false, e
	}
	if c.SHA256() != hash {
		return z, false, ErrConflict
	}
	if p.State != "canceling" && p.State != "canceled_dispatched" {
		return confirmedRelease(z, false, tx.Commit())
	}
	v, e := loadPublicationCancellation(ctx, tx, p, c)
	if e != nil {
		return z, false, e
	}
	return confirmedRelease(v, true, tx.Commit())
}
func (s *Store) NextPublicationCancellation(ctx context.Context, leaf *x509.Certificate) (PublicationCancellation, bool, error) {
	var z PublicationCancellation
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, false, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return z, false, e
	}
	// Discovery has no row locks. Re-authentication and quota-first locks are taken
	// by Get; an empty queue must still reject retired node credentials.
	// A cancellation the node refused (typically: its journal was full) is
	// handed out only after every unrefused one, least recently refused first,
	// so a recordable cancellation never waits behind an unrecordable one.
	var id, hash string
	e = tx.QueryRowContext(ctx, `SELECT p.id,d.command_sha256 FROM snapshot_publications p JOIN snapshot_publication_dispatch d ON d.publication_id=p.id LEFT JOIN snapshot_publication_cancellation_refusals r ON r.publication_id=p.id AND r.cancel_operation_id=p.cancel_operation_id WHERE p.node_id=$1 AND p.state='canceling' ORDER BY r.last_refused_at NULLS FIRST,p.created_at,p.id LIMIT 1`, node).Scan(&id, &hash)
	if errors.Is(e, sql.ErrNoRows) {
		if e = authenticate(ctx, tx, leaf, node); e != nil {
			return z, false, e
		}
		return confirmedRelease(z, false, tx.Commit())
	}
	if e != nil {
		return z, false, e
	}
	if e = tx.Commit(); e != nil {
		return z, false, e
	}
	return s.GetPublicationCancellation(ctx, leaf, id, hash)
}
func (s *Store) CompletePublicationDrain(ctx context.Context, leaf *x509.Certificate, in PublicationCancellation) (PublicationCancellationCompletion, bool, error) {
	var z PublicationCancellationCompletion
	c := in.Command
	if !in.ValidFor(c) {
		return z, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, false, e
	}
	defer tx.Rollback()
	p, e := publicationLock(ctx, tx, leaf, c.PublicationID, false)
	if e != nil {
		return z, false, e
	}
	stored, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return z, false, e
	}
	if stored.SHA256() != c.SHA256() {
		return z, false, ErrConflict
	}
	cancellation, e := loadPublicationCancellation(ctx, tx, p, c)
	if e != nil {
		return z, false, e
	}
	if !samePublicationCancellation(in, cancellation) {
		return z, false, ErrConflict
	}
	var old []byte
	if e = tx.QueryRowContext(ctx, `SELECT drained_completion FROM snapshot_publication_cancellations WHERE publication_id=$1 FOR UPDATE`, p.ID).Scan(&old); e != nil {
		return z, false, e
	}
	if old != nil {
		v, e := loadPublicationCancellationCompletion(ctx, tx, p, c, false)
		if e != nil {
			return z, false, e
		}
		return confirmedRelease(v, true, tx.Commit())
	}
	if p.State != "canceling" {
		return z, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return z, false, e
	}
	v := PublicationCancellationCompletion{Cancellation: cancellation, Decision: hostruntime.ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}, State: "drained", DrainedAt: now.UTC()}
	raw, _ := json.Marshal(v)
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_cancellations SET drained_completion=$2 WHERE publication_id=$1`, p.ID, string(raw)); e != nil {
		return z, false, e
	}
	if e = publicationTransition(ctx, tx, p.OperationID, "canceled", 1, raw); e != nil {
		return z, false, e
	}
	return confirmedRelease(v, false, tx.Commit())
}
func (s *Store) CompletePublicationCancellationRelease(ctx context.Context, leaf *x509.Certificate, in PublicationCancellation, status hostruntime.ExportStatus) (PublicationCancellationCompletion, bool, error) {
	var z PublicationCancellationCompletion
	c := in.Command
	if !in.ValidFor(c) || !status.ValidFor(c) || status.State != "released" || status.Decision == nil || status.Decision.Outcome != "canceled" {
		return z, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, false, e
	}
	defer tx.Rollback()
	p, e := publicationLock(ctx, tx, leaf, c.PublicationID, false)
	if e != nil {
		return z, false, e
	}
	stored, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return z, false, e
	}
	if stored.SHA256() != c.SHA256() {
		return z, false, ErrConflict
	}
	v, e := loadPublicationCancellationCompletion(ctx, tx, p, c, false)
	if e != nil {
		return z, false, e
	}
	if !samePublicationCancellation(in, v.Cancellation) || v.Decision.SHA256() != status.Decision.SHA256() {
		return z, false, ErrConflict
	}
	raw, _ := json.Marshal(status)
	hash := sha256.Sum256(raw)
	var old []byte
	if e = tx.QueryRowContext(ctx, `SELECT release_sha256 FROM snapshot_publication_cancellations WHERE publication_id=$1 FOR UPDATE`, p.ID).Scan(&old); e != nil {
		return z, false, e
	}
	if old != nil {
		if !bytes.Equal(old, hash[:]) {
			return z, false, ErrConflict
		}
		v, e = loadPublicationCancellationCompletion(ctx, tx, p, c, true)
		if e != nil {
			return z, false, e
		}
		return confirmedRelease(v, true, tx.Commit())
	}
	if p.State != "canceling" {
		return z, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return z, false, e
	}
	now = now.UTC()
	v.State = "released"
	v.ReleasedAt = &now
	for _, q := range []string{`UPDATE snapshot_publication_reservations SET staging_released_at=$2 WHERE publication_id=$1 AND staging_released_at IS NULL AND remote_released_at IS NULL`, `UPDATE snapshot_transfer_references SET released_at=$2 WHERE publication_id=$1 AND released_at IS NULL`} {
		r, e := tx.ExecContext(ctx, q, p.ID, now)
		if e != nil {
			return z, false, e
		}
		n, e := r.RowsAffected()
		if e != nil {
			return z, false, e
		}
		if n != 1 {
			return z, false, ErrConflict
		}
	}
	completion, _ := json.Marshal(v)
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_cancellations SET release_receipt=$2,release_sha256=$3,released_completion=$4 WHERE publication_id=$1`, p.ID, string(raw), hash[:], string(completion)); e != nil {
		return z, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publications SET state='canceled_dispatched',canceled_at=$2 WHERE id=$1`, p.ID, now); e != nil {
		return z, false, e
	}
	sum := sha256.Sum256(completion)
	if e = snapshotCompleteOperation(ctx, tx, in.CancelOperationID, completion, sum[:]); e != nil {
		return z, false, e
	}
	// SEC-07 completion (design §4.1): the release receipt settles the
	// dispatched cancel admitted by publication.cancel.
	return confirmedRelease(v, false, audit.RecordAndCommit(ctx, tx, completionEvent(leaf, p.NodeID, "publication.cancel", p.ProjectID, p.ID, v.Cancellation.CancelOperationID, hash[:])))
}
