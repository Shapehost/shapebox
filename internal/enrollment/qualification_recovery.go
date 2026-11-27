package enrollment

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"time"
)

type QualificationStatus struct {
	Found         bool                    `json:"found"`
	Challenge     *QualificationChallenge `json:"challenge,omitempty"`
	Accepted      *QualificationResult    `json:"accepted,omitempty"`
	RetiredAt     *time.Time              `json:"retired_at,omitempty"`
	RetirementKey string                  `json:"retirement_key,omitempty"`
	// Pruned is set, with Found false, when the key's challenge was pruned
	// (migration 0069): the control plane issued it, it was settled, and only
	// its body-less tombstone remains. It cannot be retired or reissued.
	Pruned *QualificationTombstone `json:"pruned,omitempty"`
}
type QualificationRetirement struct {
	Key              string `json:"key"`
	RetirementKey    string `json:"retirement_key"`
	ChallengeID      string `json:"challenge_id"`
	Epoch            int64  `json:"epoch"`
	GenerationSHA256 string `json:"generation_sha256"`
}

func readQualificationStatus(ctx context.Context, tx *sql.Tx, node, key string) (QualificationStatus, error) {
	var out QualificationStatus
	var q QualificationChallenge
	var digest, retirement sql.NullString
	var accepted, valid, retired sql.NullTime
	e := tx.QueryRowContext(ctx, `SELECT id,node_id,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,accepted_at,valid_until,retired_at,retirement_key FROM node_qualifications WHERE node_id=$1 AND request_key=$2 FOR UPDATE`, node, key).Scan(&q.ID, &q.NodeID, &q.Epoch, &q.GenerationSHA256, &q.IssuedAt, &q.ExpiresAt, &digest, &accepted, &valid, &retired, &retirement)
	if errors.Is(e, sql.ErrNoRows) {
		return out, nil
	}
	if e != nil {
		return out, e
	}
	out.Found = true
	out.Challenge = &q
	if accepted.Valid {
		out.Accepted = &QualificationResult{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: q.GenerationSHA256, ReceiptSHA256: digest.String, AcceptedAt: accepted.Time, ValidUntil: valid.Time, Scope: "linux_smoke_only", Ready: false}
	}
	if retired.Valid {
		out.RetiredAt = &retired.Time
		out.RetirementKey = retirement.String
	}
	return out, nil
}
func (s *Store) QualificationStatus(ctx context.Context, leaf *x509.Certificate, key string) (QualificationStatus, error) {
	var out QualificationStatus
	if !qualificationKeyPattern.MatchString(key) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	node, _, _, _, e := lockIdentity(ctx, tx, leaf)
	if e != nil {
		return out, e
	}
	out, e = readQualificationStatus(ctx, tx, node, key)
	if e != nil {
		return out, e
	}
	if !out.Found {
		// A pruned key is not "no record": the control plane says so
		// typed, so the node does not report another database.
		if out.Pruned, e = readQualificationTombstone(ctx, tx, node, key); e != nil {
			return out, e
		}
	}
	return out, tx.Commit()
}
func (s *Store) RetireQualification(ctx context.Context, leaf *x509.Certificate, input QualificationRetirement) (QualificationStatus, error) {
	var out QualificationStatus
	if !qualificationKeyPattern.MatchString(input.Key) || !qualificationKeyPattern.MatchString(input.RetirementKey) || !qualificationKeyPattern.MatchString(input.ChallengeID) || input.Epoch < 1 || !generationPattern.MatchString(input.GenerationSHA256) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	node, _, _, _, e := lockIdentity(ctx, tx, leaf)
	if e != nil {
		return out, e
	}
	out, e = readQualificationStatus(ctx, tx, node, input.Key)
	if e != nil {
		return out, e
	}
	if !out.Found {
		return out, ErrUnavailable
	}
	q := out.Challenge
	if q.ID != input.ChallengeID || q.Epoch != input.Epoch || q.GenerationSHA256 != input.GenerationSHA256 {
		return out, ErrConflict
	}
	if out.RetiredAt != nil {
		if out.RetirementKey != input.RetirementKey {
			return out, ErrConflict
		}
		return out, tx.Commit()
	}
	if _, e = tx.ExecContext(ctx, `UPDATE node_qualifications SET retired_at=clock_timestamp(),retirement_key=$2 WHERE id=$1`, q.ID, input.RetirementKey); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE nodes SET qualification_id=NULL,qualification_valid_until=NULL WHERE id=$1 AND qualification_id=$2`, node, q.ID); e != nil {
		return out, e
	}
	out, e = readQualificationStatus(ctx, tx, node, input.Key)
	if e != nil {
		return out, e
	}
	return out, tx.Commit()
}
