// Package operations implements durable request admission and an at-least-once
// transactional outbox. It does not authorize callers or execute operations.
package operations

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrIdempotencyConflict = errors.New("idempotency key already used for another request")
var ErrLeaseLost = errors.New("outbox lease expired or superseded")

type Store struct{ DB *sql.DB }
type Request struct {
	ProjectID      string
	Action         string
	IdempotencyKey string
	// DesiredState is bounded JSON. Its exact bytes define request identity;
	// the future API must canonicalize equivalent requests before admission.
	DesiredState json.RawMessage
}
type Operation struct {
	Revision      int64
	ID            string
	ProjectID     string
	Action        string
	DesiredState  json.RawMessage
	ObservedState json.RawMessage
	Status        string
	CreatedAt     time.Time
}
type Event struct {
	EventType   string
	Revision    int64
	ID          string
	OperationID string
	Payload     json.RawMessage
	Owner       string
	Token       int64
	LeaseUntil  time.Time
}

func validText(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && !strings.ContainsRune(s, 0)
}
func identifier() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Admit atomically creates one operation and one event. A replay returns the
// original operation; a different request with the same scope/key is rejected.
func (s Store) Admit(ctx context.Context, r Request) (Operation, bool, error) {
	if !validText(r.ProjectID, 128) || !validText(r.Action, 128) || !validText(r.IdempotencyKey, 256) || len(r.DesiredState) > 65536 || !json.Valid(r.DesiredState) {
		return Operation{}, false, errors.New("invalid operation request")
	}
	digest := sha256.Sum256(r.DesiredState)
	id, err := identifier()
	if err != nil {
		return Operation{}, false, err
	}
	eventID, err := identifier()
	if err != nil {
		return Operation{}, false, err
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Operation{}, false, err
	}
	defer tx.Rollback()
	var inserted string
	err = tx.QueryRowContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(project_id,action,idempotency_key) DO NOTHING RETURNING id`, id, r.ProjectID, r.Action, r.IdempotencyKey, digest[:], string(r.DesiredState)).Scan(&inserted)
	created := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Operation{}, false, err
	}
	var op Operation
	var storedDigest []byte
	var desired, observed []byte
	err = tx.QueryRowContext(ctx, `SELECT id,project_id,action,desired_state,observed_state,status,created_at,request_sha256,revision FROM operations WHERE project_id=$1 AND action=$2 AND idempotency_key=$3`, r.ProjectID, r.Action, r.IdempotencyKey).Scan(&op.ID, &op.ProjectID, &op.Action, &desired, &observed, &op.Status, &op.CreatedAt, &storedDigest, &op.Revision)
	if err != nil {
		return Operation{}, false, err
	}
	if !bytes.Equal(storedDigest, digest[:]) {
		return Operation{}, false, ErrIdempotencyConflict
	}
	op.DesiredState = desired
	op.ObservedState = observed
	if created {
		payload, _ := json.Marshal(struct {
			OperationID string `json:"operation_id"`
		}{op.ID})
		_, err = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, eventID, op.ID, string(payload))
		if err != nil {
			return Operation{}, false, err
		}
	}
	if err = tx.Commit(); err != nil {
		return Operation{}, false, err
	}
	return op, created, nil
}

// Claim leases bounded work using database time and row locks. Delivery is
// at-least-once: consumers must deduplicate event IDs before external effects.
func (s Store) Claim(ctx context.Context, owner string, limit int, lease time.Duration) ([]Event, error) {
	if !validText(owner, 128) || limit < 1 || limit > 100 || lease < time.Second || lease > 5*time.Minute {
		return nil, errors.New("invalid lease request")
	}
	rows, err := s.DB.QueryContext(ctx, `WITH candidates AS (
 SELECT id FROM outbox_events WHERE delivered_at IS NULL AND available_at<=clock_timestamp()
 AND (lease_until IS NULL OR lease_until<=clock_timestamp())
 ORDER BY available_at,created_at,id LIMIT $1 FOR UPDATE SKIP LOCKED
 ) UPDATE outbox_events e SET lease_owner=$2,lease_token=e.lease_token+1,
 lease_until=clock_timestamp()+($3 * interval '1 millisecond')
 FROM candidates c WHERE e.id=c.id RETURNING e.id,e.operation_id,e.payload,e.lease_owner,e.lease_token,e.lease_until,e.event_type,e.operation_revision`, limit, owner, lease.Milliseconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var e Event
		var payload []byte
		if err := rows.Scan(&e.ID, &e.OperationID, &payload, &e.Owner, &e.Token, &e.LeaseUntil, &e.EventType, &e.Revision); err != nil {
			return nil, err
		}
		e.Payload = payload
		events = append(events, e)
	}
	return events, rows.Err()
}

// Ack refuses stale owners/tokens and expired leases even before reassignment.
// A successful Ack confirms dispatch only, never operation/runtime completion.
func (s Store) Ack(ctx context.Context, id, owner string, token int64) error {
	if !validText(id, 128) || !validText(owner, 128) || token < 1 {
		return errors.New("invalid acknowledgement")
	}
	// Acquire the row lock in a separate statement. A conditional UPDATE alone
	// may evaluate its expiry predicate before waiting on a non-mutating locker.
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var locked string
	err = tx.QueryRowContext(ctx, `SELECT id FROM outbox_events WHERE id=$1 FOR UPDATE`, id).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrLeaseLost
	}
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE outbox_events SET delivered_at=clock_timestamp(),lease_owner=NULL,lease_until=NULL
 WHERE id=$1 AND lease_owner=$2 AND lease_token=$3 AND lease_until>clock_timestamp() AND delivered_at IS NULL`, id, owner, token)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("ack affected rows: %w", err)
	}
	if count != 1 {
		return ErrLeaseLost
	}
	return tx.Commit()
}
