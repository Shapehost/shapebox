package operations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
)

var ErrNotFound = errors.New("operation not found in project")
var ErrRevisionConflict = errors.New("operation revision changed")
var ErrInvalidTransition = errors.New("operation transition is not permitted")

type TransitionRequest struct {
	ProjectID        string
	OperationID      string
	Key              string
	ExpectedRevision int64
	Status           string
	// Nil preserves the current observed state; explicit JSON null stores JSON
	// null. Exact bytes participate in transition request identity.
	ObservedState json.RawMessage
}

// TransitionResult is the immutable result of this transition, not a promise
// that it is still the operation's latest state when an old request is replayed.
type TransitionResult struct {
	OperationID   string
	Revision      int64
	Status        string
	ObservedState json.RawMessage
}

func legalTransition(from, to string) bool {
	switch from {
	case "pending":
		return to == "running" || to == "failed" || to == "canceled"
	case "running":
		return to == "succeeded" || to == "failed"
	default:
		return false
	}
}

// Transition is a controller-side database mutation. Project scope must be
// authenticated by the caller. Revision CAS does not fence remote node effects.
// Running cancellation is intentionally rejected until a safe runtime boundary
// is represented; requested cancellation is not proof that work has stopped.
func (s Store) Transition(ctx context.Context, r TransitionRequest) (TransitionResult, bool, error) {
	if !validText(r.ProjectID, 128) || !validText(r.OperationID, 128) || !validText(r.Key, 256) || r.ExpectedRevision < 0 || r.ExpectedRevision == math.MaxInt64 || len(r.ObservedState) > 65536 || (r.ObservedState != nil && !json.Valid(r.ObservedState)) {
		return TransitionResult{}, false, errors.New("invalid transition request")
	}
	switch r.Status {
	case "running", "succeeded", "failed", "canceled":
	default:
		return TransitionResult{}, false, ErrInvalidTransition
	}
	// []byte (rather than RawMessage) preserves whitespace in the identity hash.
	identity, err := json.Marshal(struct {
		ProjectID, OperationID, Status string
		ExpectedRevision               int64
		ObservedState                  []byte
	}{r.ProjectID, r.OperationID, r.Status, r.ExpectedRevision, r.ObservedState})
	if err != nil {
		return TransitionResult{}, false, err
	}
	fingerprint := sha256.Sum256(identity)
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return TransitionResult{}, false, err
	}
	defer tx.Rollback()
	var revision int64
	var status string
	var observed []byte
	err = tx.QueryRowContext(ctx, `SELECT revision,status,observed_state FROM operations WHERE id=$1 AND project_id=$2 FOR UPDATE`, r.OperationID, r.ProjectID).Scan(&revision, &status, &observed)
	if errors.Is(err, sql.ErrNoRows) {
		return TransitionResult{}, false, ErrNotFound
	}
	if err != nil {
		return TransitionResult{}, false, err
	}
	var prior TransitionResult
	var priorHash, priorObserved []byte
	prior.OperationID = r.OperationID
	err = tx.QueryRowContext(ctx, `SELECT request_sha256,resulting_revision,target_status,observed_state FROM operation_transitions WHERE operation_id=$1 AND transition_key=$2`, r.OperationID, r.Key).Scan(&priorHash, &prior.Revision, &prior.Status, &priorObserved)
	if err == nil {
		if !bytes.Equal(priorHash, fingerprint[:]) {
			return TransitionResult{}, false, ErrIdempotencyConflict
		}
		prior.ObservedState = priorObserved
		if err = tx.Commit(); err != nil {
			return TransitionResult{}, false, err
		}
		return prior, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return TransitionResult{}, false, err
	}
	if revision != r.ExpectedRevision {
		return TransitionResult{}, false, ErrRevisionConflict
	}
	if !legalTransition(status, r.Status) {
		return TransitionResult{}, false, ErrInvalidTransition
	}
	if r.ObservedState != nil {
		observed = r.ObservedState
	}
	var observedSQL any
	if observed != nil {
		observedSQL = string(observed)
	}
	result := TransitionResult{OperationID: r.OperationID, Revision: revision + 1, Status: r.Status, ObservedState: observed}
	// Lock serializes writers; the predicate also documents/enforces compare-and-swap.
	var storedObserved []byte
	err = tx.QueryRowContext(ctx, `UPDATE operations SET revision=$3,status=$4,observed_state=$5 WHERE id=$1 AND revision=$2 RETURNING observed_state`, r.OperationID, revision, result.Revision, r.Status, observedSQL).Scan(&storedObserved)
	if errors.Is(err, sql.ErrNoRows) {
		return TransitionResult{}, false, ErrRevisionConflict
	}
	if err != nil {
		return TransitionResult{}, false, err
	}
	// Return PostgreSQL's normalized representation both initially and on replay.
	result.ObservedState = storedObserved
	_, err = tx.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,observed_state) VALUES($1,$2,$3,$4,$5,$6,$7)`, r.OperationID, r.Key, fingerprint[:], revision, result.Revision, r.Status, observedSQL)
	if err != nil {
		return TransitionResult{}, false, err
	}
	eventID, err := identifier()
	if err != nil {
		return TransitionResult{}, false, err
	}
	payload, err := json.Marshal(struct {
		OperationID string `json:"operation_id"`
		Revision    int64  `json:"revision"`
		Status      string `json:"status"`
	}{r.OperationID, result.Revision, r.Status})
	if err != nil {
		return TransitionResult{}, false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) VALUES($1,$2,'operation.transitioned',$3,$4)`, eventID, r.OperationID, result.Revision, string(payload))
	if err != nil {
		return TransitionResult{}, false, err
	}
	if err = tx.Commit(); err != nil {
		return TransitionResult{}, false, err
	}
	return result, true, nil
}
