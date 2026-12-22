package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// CustomerPreview binds a management handler and gateway to one reviewed
// assignment. Only the integration fixture constructs one at present.
type CustomerPreview struct {
	store     *Store
	authority customerAuthority
	proof     customerRouteProof
}

// UsesStore prevents pairing a handler with a different installation.
func (c *CustomerPreview) UsesStore(s *Store) bool {
	return c != nil && s != nil && c.store == s
}

func (c *CustomerPreview) MatchesPolicy(p previeworigin.Policy) bool {
	return c != nil && c.store != nil && p.BaseOrigin() != "" && c.proof.assignment.Origin == p.BaseOrigin() && c.proof.assignment.Dashboard == p.DashboardOrigin()
}

func (c *CustomerPreview) Start(ctx context.Context, p auth.Principal, project, machine, key string, port uint16) (customerStart, error) {
	if c == nil || c.store == nil {
		return customerStart{}, ErrConflict
	}
	return c.store.startCustomerPreview(ctx, p, project, machine, key, port, func(_ context.Context, authorized string) (customerAuthority, customerRouteProof, error) {
		if c.proof.assignment.Project != authorized {
			return customerAuthority{}, customerRouteProof{}, ErrConflict
		}
		return c.authority, c.proof, nil
	})
}

func (c *CustomerPreview) GetPreview(ctx context.Context, p auth.Principal, project, machine, id string) (PreviewRoute, error) {
	if c == nil || c.store == nil {
		return PreviewRoute{}, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	read := func() (PreviewRoute, error) {
		tx, err := c.store.db.BeginTx(ctx, nil)
		if err != nil {
			return PreviewRoute{}, err
		}
		defer tx.Rollback()
		r, err := loadLivePreview(ctx, tx, p, project, machine, id, &c.proof)
		if err != nil {
			return PreviewRoute{}, err
		}
		return confirmedResult(r, commitLiveCustomerRoute(ctx, tx, r))
	}
	if _, err := read(); err != nil {
		return PreviewRoute{}, err
	}
	a, b := c.proof.assignment, c.proof.reservation
	if !c.store.customerProofCurrent(ctx, c.authority, a, b, c.proof.receipt, project, a.Origin, b.Generation) {
		return PreviewRoute{}, ErrConflict
	}
	return read()
}

func (c *CustomerPreview) PreviewDiscovery(ctx context.Context, p auth.Principal, project, machine, id string) (guestpreview.Discovery, executiongrant.Grant, error) {
	if c == nil || c.store == nil {
		return guestpreview.Discovery{}, executiongrant.Grant{}, ErrConflict
	}
	return c.store.customerPreviewDiscovery(ctx, p, project, machine, id, c.authority, c.proof)
}

func (c *CustomerPreview) CompletePreviewDiscovery(ctx context.Context, leaf *x509.Certificate, result guestpreview.DiscoveryResult) (PreviewRoute, error) {
	if c == nil || c.store == nil {
		return PreviewRoute{}, ErrConflict
	}
	return c.store.completeCustomerPreviewDiscovery(ctx, leaf, result, c.authority, c.proof)
}

func (c *CustomerPreview) IssuePreviewTicket(ctx context.Context, p auth.Principal, project, machine, id string) (PreviewTicket, error) {
	if c == nil || c.store == nil {
		return PreviewTicket{}, ErrConflict
	}
	return c.store.issueCustomerPreviewTicket(ctx, p, project, machine, id, c.authority, c.proof)
}

// Revocation remains available if proof expires or is withdrawn.
func (c *CustomerPreview) RevokePreview(ctx context.Context, p auth.Principal, project, machine, id string) (PreviewRoute, error) {
	if c == nil || c.store == nil {
		return PreviewRoute{}, ErrConflict
	}
	return c.store.revokePreview(ctx, p, project, machine, id, sql.NullString{String: c.proof.reservation.BindingID, Valid: true})
}
