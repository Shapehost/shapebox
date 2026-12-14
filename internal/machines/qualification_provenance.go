package machines

import (
	"context"
	"crypto/x509"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

type QualificationProvenanceAuthorization struct {
	Acceptance hostruntime.QualificationProvenanceAcceptance `json:"acceptance"`
	Grant      executiongrant.Grant                          `json:"grant"`
}

// AuthorizeQualificationProvenance attests only the exact current CP acceptance.
// The privileged helper must separately resolve its own immutable capture.
func (s *Store) AuthorizeQualificationProvenance(ctx context.Context, leaf *x509.Certificate, p hostruntime.QualificationProvenance) (QualificationProvenanceAuthorization, error) {
	var zero QualificationProvenanceAuthorization
	if !p.Valid() {
		return zero, ErrInvalid
	}
	if s.signer == nil {
		return zero, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return zero, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return zero, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, e
	}
	now = now.UTC()
	c := hostruntime.QualificationProvenanceAcceptance{Version: 1, NodeID: node, ChallengeID: p.Receipt.OperationID, ProvenanceSHA256: p.SHA256()}
	e = tx.QueryRowContext(ctx, `SELECT q.epoch,q.generation_sha256,q.receipt_sha256,q.accepted_at,q.valid_until FROM node_qualifications q JOIN nodes n ON n.id=q.node_id AND n.qualification_id=q.id WHERE q.node_id=$1 AND q.id=$2 AND q.accepted_at IS NOT NULL AND q.valid_until>$3 AND n.qualification_epoch=q.epoch AND n.reported_generation=q.generation_sha256`, node, c.ChallengeID, now).Scan(&c.Epoch, &c.GenerationSHA256, &c.ReceiptSHA256, &c.AcceptedAt, &c.ValidUntil)
	if e != nil {
		return zero, ErrConflict
	}
	c.AcceptedAt = c.AcceptedAt.UTC()
	c.ValidUntil = c.ValidUntil.UTC()
	if !c.ValidFor(p) {
		return zero, ErrConflict
	}
	until := now.Add(30 * time.Second)
	if c.ValidUntil.Before(until) {
		until = c.ValidUntil
	}
	grant, e := s.signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), node, c.GenerationSHA256, c.ChallengeID, now, until)
	if e != nil {
		return zero, e
	}
	return confirmedResult(QualificationProvenanceAuthorization{Acceptance: c, Grant: grant}, tx.Commit())
}
