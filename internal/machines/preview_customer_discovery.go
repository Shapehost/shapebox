package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// Use the same access checks on both sides of the external approval.
// Shared callers can only load a route with no customer binding.
func loadLivePreview(ctx context.Context, tx *sql.Tx, p auth.Principal, project, machine, id string, proof *customerRouteProof) (PreviewRoute, error) {
	if proof == nil {
		return previewLoad(ctx, tx, p, project, machine, id, true)
	}
	var empty PreviewRoute
	if err := terminalPrincipal(ctx, tx, p, project); err != nil {
		return empty, err
	}
	// Take the project lock before the runtime and route locks, as in creation.
	if err := lockPreviewProjectShared(ctx, tx, project); err != nil {
		return empty, err
	}
	r, err := previewLoadBinding(ctx, tx, p, project, machine, id, true, sql.NullString{String: proof.reservation.BindingID, Valid: true})
	if err != nil {
		return empty, err
	}
	var key string
	var digest []byte
	if err = tx.QueryRowContext(ctx, "SELECT request_key,request_sha256 FROM preview_routes WHERE id=$1", id).Scan(&key, &digest); err != nil {
		return empty, err
	}
	policy, err := previeworigin.New(proof.assignment.Dashboard, proof.assignment.Origin)
	if err != nil {
		return empty, ErrConflict
	}
	host, err := policy.RouteHost(project, machine, key)
	if err != nil || host != r.ExpectedHost {
		return empty, ErrConflict
	}
	expected := proof.digest(previewRequestDigest(machine, r.Discovery.Port, host))
	if !bytes.Equal(digest, expected[:]) || r.Discovery.ChallengeID != customerRouteChallenge(id, expected) {
		return empty, ErrConflict
	}
	end, err := proof.deadline(ctx, tx, project)
	if err != nil {
		return empty, err
	}
	if r.ExpiresAt.After(end) || r.DiscoveryExpiresAt.After(end) {
		return empty, ErrConflict
	}
	return r, nil
}

// Authorize the principal or enrolled node first. Never hold a PostgreSQL
// connection while asking the independent operator for a fresh signature.
func (s *Store) approveCustomerDiscovery(ctx context.Context, p auth.Principal, project, machine, id string, leaf *x509.Certificate, result *guestpreview.DiscoveryResult, authority customerAuthority, proof customerRouteProof) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if result != nil {
		node, err := resolveNode(ctx, tx, leaf)
		if err != nil || node != result.Discovery.NodeID {
			return ErrUnauthorized
		}
		stored, err := scanPreview(tx.QueryRowContext(ctx, `SELECT `+previewColumns+` FROM preview_routes WHERE id=$1 AND node_id=$2`, id, node))
		if err != nil {
			return ErrUnauthorized
		}
		if stored.Discovery != result.Discovery {
			return ErrConflict
		}
		p = auth.Principal{User: auth.User{ID: stored.UserID}, SessionID: stored.AuthSessionID}
	}
	r, err := loadLivePreview(ctx, tx, p, project, machine, id, &proof)
	if err != nil {
		return err
	}
	if result == nil && r.Phase != "pending_discovery" {
		return ErrConflict
	}
	if result != nil && (r.Discovery != result.Discovery || r.Result != nil && *r.Result != *result) {
		return ErrConflict
	}
	var timely bool
	if err = tx.QueryRowContext(ctx, `SELECT discovery_expires_at>clock_timestamp() AND ($2 OR discovery_authorized_at IS NOT NULL) FROM preview_routes WHERE id=$1`, id, result == nil).Scan(&timely); err != nil {
		return err
	}
	if !timely {
		return ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if !s.customerProofCurrent(ctx, authority, proof.assignment, proof.reservation, proof.receipt, project, proof.assignment.Origin, proof.reservation.Generation) {
		return ErrConflict
	}
	return nil
}

func (s *Store) customerPreviewDiscovery(ctx context.Context, p auth.Principal, project, machine, id string, authority customerAuthority, proof customerRouteProof) (guestpreview.Discovery, executiongrant.Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.approveCustomerDiscovery(ctx, p, project, machine, id, nil, nil, authority, proof); err != nil {
		return guestpreview.Discovery{}, executiongrant.Grant{}, err
	}
	return s.issuePreviewDiscovery(ctx, p, project, machine, id, &proof)
}

func (s *Store) completeCustomerPreviewDiscovery(ctx context.Context, leaf *x509.Certificate, result guestpreview.DiscoveryResult, authority customerAuthority, proof customerRouteProof) (PreviewRoute, error) {
	d := result.Discovery
	if !result.ValidFor(d) {
		return PreviewRoute{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.approveCustomerDiscovery(ctx, auth.Principal{}, d.ProjectID, d.MachineID, d.RouteID, leaf, &result, authority, proof); err != nil {
		return PreviewRoute{}, err
	}
	return s.finishPreviewDiscovery(ctx, leaf, result, &proof)
}

func lockPreviewProjectShared(ctx context.Context, tx *sql.Tx, project string) error {
	var locked bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock_shared(hashtextextended($1,0))", "preview-project:"+project).Scan(&locked); err != nil {
		return err
	}
	if !locked {
		return ErrConflict
	}
	return nil
}
