package machines

import (
	"context"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
)

// Check the caller or bootstrap token before operator I/O. The writer
// repeats the same lookup under lock after the independent decision.
func (s *Store) approveCustomerAccess(ctx context.Context, authority customerAuthority, proof customerRouteProof, load func(*sql.Tx) (PreviewRoute, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := load(tx)
	if err != nil {
		return err
	}
	if r.Phase != "ready" || r.Result == nil {
		return ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if !s.customerProofCurrent(ctx, authority, proof.assignment, proof.reservation, proof.receipt, r.Discovery.ProjectID, proof.assignment.Origin, proof.reservation.Generation) {
		return ErrConflict
	}
	return nil
}

func (s *Store) issueCustomerPreviewTicket(ctx context.Context, p auth.Principal, project, machine, id string, authority customerAuthority, proof customerRouteProof) (PreviewTicket, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := s.approveCustomerAccess(ctx, authority, proof, func(tx *sql.Tx) (PreviewRoute, error) {
		return loadLivePreview(ctx, tx, p, project, machine, id, &proof)
	})
	if err != nil {
		return PreviewTicket{}, err
	}
	return s.issuePreviewTicket(ctx, p, project, machine, id, &proof)
}

func (s *Store) consumeCustomerPreviewTicket(ctx context.Context, token, host string, authority customerAuthority, proof customerRouteProof) (PreviewSession, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := s.approveCustomerAccess(ctx, authority, proof, func(tx *sql.Tx) (PreviewRoute, error) {
		r, _, err := previewBootstrapAuthority(ctx, tx, token, host, &proof)
		return r, err
	})
	if err != nil {
		return PreviewSession{}, err
	}
	return s.consumePreviewTicket(ctx, token, host, &proof)
}
