package enrollment

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type ArtifactPolicy struct {
	ID             string                       `json:"id"`
	Pool           string                       `json:"pool"`
	Artifacts      hostruntime.RuntimeArtifacts `json:"artifacts"`
	ManifestSHA256 string                       `json:"manifest_sha256"`
	CreatedAt      time.Time                    `json:"created_at"`
	RevokedAt      *time.Time                   `json:"revoked_at,omitempty"`
}

const policyColumns = "id,pool,manifest,manifest_sha256,created_at,revoked_at"

type policyScanner interface{ Scan(...any) error }

func scanPolicy(row policyScanner) (ArtifactPolicy, error) {
	var p ArtifactPolicy
	var raw []byte
	err := row.Scan(&p.ID, &p.Pool, &raw, &p.ManifestSHA256, &p.CreatedAt, &p.RevokedAt)
	if err == nil {
		err = json.Unmarshal(raw, &p.Artifacts)
	}
	return p, err
}

// ApproveArtifacts records an explicit administrator decision. Agent-supplied
// qualification evidence can never create or reactivate an approval.
func (s *Store) ApproveArtifacts(ctx context.Context, actor, pool, key string, a hostruntime.RuntimeArtifacts) (ArtifactPolicy, error) {
	if !text(actor, 128) || !text(pool, 128) || !qualificationKeyPattern.MatchString(key) || !a.Valid() {
		return ArtifactPolicy{}, ErrInvalid
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return ArtifactPolicy{}, err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ArtifactPolicy{}, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return ArtifactPolicy{}, err
	}
	// Fixed lock order serializes both idempotency keys and active pool manifests.
	for _, scope := range []string{"artifact-key:" + actor + ":" + key, "artifact-pool:" + pool} {
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", scope); err != nil {
			return ArtifactPolicy{}, err
		}
	}
	p, err := scanPolicy(tx.QueryRowContext(ctx, "SELECT "+policyColumns+" FROM node_artifact_policies WHERE issuer_user_id=$1 AND request_key=$2", actor, key))
	if err == nil {
		if p.Pool != pool || p.ManifestSHA256 != digest {
			return ArtifactPolicy{}, ErrConflict
		}
		return p, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ArtifactPolicy{}, err
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM node_artifact_policies WHERE pool=$1 AND manifest_sha256=$2 AND revoked_at IS NULL)", pool, digest).Scan(&exists); err != nil {
		return ArtifactPolicy{}, err
	}
	if exists {
		return ArtifactPolicy{}, ErrConflict
	}
	id, err := randomID()
	if err != nil {
		return ArtifactPolicy{}, err
	}
	p, err = scanPolicy(tx.QueryRowContext(ctx, "INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,$2,$3,$4,$5,$6) RETURNING "+policyColumns, id, actor, key, pool, string(raw), digest))
	if err != nil {
		return ArtifactPolicy{}, err
	}
	// SEC-07: the approval is recorded once, at creation; a replay of the
	// same request returned above and records nothing. The pool name is free
	// text and is not recorded.
	if err = audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "artifact_policy.create", audit.OutcomeSucceeded).Target("", p.ID).With("manifest_sha256", digest)); err != nil {
		return ArtifactPolicy{}, err
	}
	return p, nil
}
func (s *Store) ListArtifactPolicies(ctx context.Context, actor string) ([]ArtifactPolicy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+policyColumns+" FROM node_artifact_policies ORDER BY id LIMIT 1001")
	if err != nil {
		return nil, err
	}
	policies := []ArtifactPolicy{}
	for rows.Next() {
		p, e := scanPolicy(rows)
		if e != nil {
			rows.Close()
			return nil, e
		}
		policies = append(policies, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(policies) > 1000 {
		return nil, ErrUnavailable
	}
	return policies, tx.Commit()
}
func (s *Store) RevokeArtifactPolicy(ctx context.Context, actor, id string) error {
	if !qualificationKeyPattern.MatchString(id) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return err
	}
	// SEC-07: the revoker is recorded once, at the first revocation; a
	// repeated revoke changes nothing and records nothing.
	var first bool
	err = tx.QueryRowContext(ctx, "SELECT revoked_at IS NULL FROM node_artifact_policies WHERE id=$1 FOR UPDATE", id).Scan(&first)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnavailable
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE node_artifact_policies SET revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE id=$1", id); err != nil {
		return err
	}
	if !first {
		return tx.Commit()
	}
	return audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "artifact_policy.revoke", audit.OutcomeSucceeded).Target("", id))
}
