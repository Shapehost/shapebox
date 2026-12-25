package enrollment

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

var generationPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var qualificationKeyPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type QualificationChallenge struct {
	ID               string    `json:"id"`
	NodeID           string    `json:"node_id"`
	Epoch            int64     `json:"epoch"`
	GenerationSHA256 string    `json:"generation_sha256"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
}
type QualificationResult struct {
	ChallengeID      string    `json:"challenge_id"`
	Epoch            int64     `json:"epoch"`
	GenerationSHA256 string    `json:"generation_sha256"`
	ReceiptSHA256    string    `json:"receipt_sha256"`
	AcceptedAt       time.Time `json:"accepted_at"`
	ValidUntil       time.Time `json:"valid_until"`
	Scope            string    `json:"scope"`
	Ready            bool      `json:"ready"`
}

// The identity lock serializes challenges/results with heartbeat, rotation and
// revocation. A->B->A generation changes cannot resurrect an earlier epoch.
func qualificationState(ctx context.Context, tx *sql.Tx, node string) (string, int64, error) {
	var generation sql.NullString
	var epoch int64
	var fresh bool
	// Sample both bounds after lockIdentity using one database clock reading.
	e := tx.QueryRowContext(ctx, `WITH sampled AS MATERIALIZED (SELECT clock_timestamp() AS checked_at)
 SELECT reported_generation,qualification_epoch,
		COALESCE(last_heartbeat_at > sampled.checked_at-interval '2 minutes'
			AND last_heartbeat_at <= sampled.checked_at, false)
		FROM nodes CROSS JOIN sampled WHERE id=$1`, node).Scan(&generation, &epoch, &fresh)
	if e != nil {
		return "", 0, e
	}
	if !fresh || !generation.Valid || epoch < 1 {
		return "", 0, ErrUnavailable
	}
	return generation.String, epoch, nil
}
func (s *Store) Challenge(ctx context.Context, leaf *x509.Certificate, key, generation string) (QualificationChallenge, error) {
	var q QualificationChallenge
	if !qualificationKeyPattern.MatchString(key) || !generationPattern.MatchString(generation) {
		return q, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return q, e
	}
	defer tx.Rollback()
	node, _, _, _, e := lockIdentity(ctx, tx, leaf)
	if e != nil {
		return q, e
	}
	current, epoch, e := qualificationState(ctx, tx, node)
	if e != nil {
		return q, e
	}
	if current != generation {
		return q, ErrConflict
	}
	var expired, retired bool
	e = tx.QueryRowContext(ctx, `SELECT id,node_id,epoch,generation_sha256,issued_at,expires_at,expires_at<=clock_timestamp(),retired_at IS NOT NULL FROM node_qualifications WHERE node_id=$1 AND request_key=$2`, node, key).Scan(&q.ID, &q.NodeID, &q.Epoch, &q.GenerationSHA256, &q.IssuedAt, &q.ExpiresAt, &expired, &retired)
	if e == nil {
		if q.Epoch != epoch || q.GenerationSHA256 != generation {
			return q, ErrConflict
		}
		if expired || retired {
			return q, ErrUnavailable
		}
		return q, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return q, e
	}
	// A pruned key answers like an expired one: it is never issued again
	// (migration 0069 also refuses it in the database).
	tomb, e := readQualificationTombstone(ctx, tx, node, key)
	if e != nil {
		return q, e
	}
	if tomb != nil {
		if tomb.Epoch != epoch || tomb.GenerationSHA256 != generation {
			return q, ErrConflict
		}
		return q, ErrUnavailable
	}
	// The prune commits only with the new row: every refusal below rolls it
	// back with the transaction. The daily rate counts live rows only: a row
	// issued within 24 h is never pruned (its expires_at is later still).
	if _, _, e = pruneQualifications(ctx, tx, node); e != nil {
		return q, e
	}
	var count, recent int
	var pending bool
	e = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(bool_or(epoch=$2 AND accepted_at IS NULL AND retired_at IS NULL AND expires_at>clock_timestamp()),false),count(*) FILTER (WHERE issued_at>clock_timestamp()-interval '24 hours') FROM node_qualifications WHERE node_id=$1`, node, epoch).Scan(&count, &pending, &recent)
	if e != nil {
		return q, e
	}
	if pending {
		return q, ErrUnavailable
	}
	if count >= QualificationHistoryCap {
		return q, ErrQualificationHistoryFull
	}
	if recent >= QualificationDailyChallenges {
		return q, ErrQualificationRateLimited
	}
	q.ID, e = randomID()
	if e != nil {
		return q, e
	}
	q.NodeID = node
	q.Epoch = epoch
	q.GenerationSHA256 = generation
	e = tx.QueryRowContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256) VALUES($1,$2,$3,$4,$5) RETURNING issued_at,expires_at`, q.ID, node, key, epoch, generation).Scan(&q.IssuedAt, &q.ExpiresAt)
	if e != nil {
		return q, e
	}
	return q, tx.Commit()
}
func (s *Store) AcceptQualification(ctx context.Context, leaf *x509.Certificate, r hostruntime.Receipt) (QualificationResult, error) {
	var result QualificationResult
	if !r.ValidQualificationEvidence() {
		return result, ErrInvalid
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > 32768 {
		return result, ErrInvalid
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return result, e
	}
	defer tx.Rollback()
	node, _, _, _, e := lockIdentity(ctx, tx, leaf)
	if e != nil {
		return result, e
	}
	current, epoch, e := qualificationState(ctx, tx, node)
	if e != nil {
		return result, e
	}
	var q QualificationChallenge
	var oldDigest sql.NullString
	var accepted, valid sql.NullTime
	var now time.Time
	var retired bool
	e = tx.QueryRowContext(ctx, `SELECT id,node_id,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,accepted_at,valid_until,clock_timestamp(),retired_at IS NOT NULL FROM node_qualifications WHERE id=$1 AND node_id=$2 FOR UPDATE`, r.OperationID, node).Scan(&q.ID, &q.NodeID, &q.Epoch, &q.GenerationSHA256, &q.IssuedAt, &q.ExpiresAt, &oldDigest, &accepted, &valid, &now, &retired)
	if errors.Is(e, sql.ErrNoRows) {
		return result, ErrUnavailable
	}
	if e != nil {
		return result, e
	}
	if retired {
		return result, ErrUnavailable
	}
	if q.Epoch != epoch || q.GenerationSHA256 != current || r.GenerationSHA256 != current {
		return result, ErrConflict
	}
	if !now.Before(q.ExpiresAt) || r.StartedAt.Before(q.IssuedAt) || r.CompletedAt.After(now.Add(5*time.Second)) || r.CompletedAt.After(q.ExpiresAt) || r.CompletedAt.Sub(r.StartedAt) > 2*time.Minute {
		return result, ErrUnavailable
	}
	result = QualificationResult{ChallengeID: q.ID, Epoch: epoch, GenerationSHA256: current, ReceiptSHA256: digest, Scope: "linux_smoke_only", Ready: false}
	if oldDigest.Valid {
		if oldDigest.String != digest {
			return result, ErrConflict
		}
		result.AcceptedAt = accepted.Time
		result.ValidUntil = valid.Time
		return result, tx.Commit()
	}
	e = tx.QueryRowContext(ctx, `UPDATE node_qualifications SET receipt_sha256=$2,receipt=$3,accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes' WHERE id=$1 RETURNING accepted_at,valid_until`, q.ID, digest, string(body)).Scan(&result.AcceptedAt, &result.ValidUntil)
	if e != nil {
		return result, e
	}
	_, e = tx.ExecContext(ctx, `UPDATE nodes SET qualification_id=$2,qualification_valid_until=$3 WHERE id=$1`, node, q.ID, result.ValidUntil)
	if e != nil {
		return result, e
	}
	// SEC-07: the accepted qualification outlives its pruned row (§1.6).
	fingerprint := sha256.Sum256(leaf.Raw)
	return result, audit.RecordAndCommit(ctx, tx, audit.Node(node, fingerprint[:], "qualification.accept", audit.OutcomeSucceeded).Target("", node).With("challenge_id", q.ID, "receipt_sha256", digest, "generation_sha256", current))
}
