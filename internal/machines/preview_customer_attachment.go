package machines

import (
	"context"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
)

// Verify the browser and any existing attachment before contacting the
// operator. Only a new open may omit the attachment ID.
func (s *Store) approveCustomerAttachment(ctx context.Context, token, host, attachment string, q *guestpreview.Request, authority customerAuthority, proof customerRouteProof) error {
	return s.approveCustomerAccess(ctx, authority, proof, func(tx *sql.Tx) (PreviewRoute, error) {
		r, sid, expiry, err := previewSessionAuthority(ctx, tx, token, host, &proof)
		if err != nil || attachment == "" {
			return r, err
		}
		a, err := loadPreviewAttachment(ctx, tx, r, sid, attachment)
		if err != nil {
			return PreviewRoute{}, err
		}
		if a.ExpiresAt.After(expiry) || a.ExpiresAt.After(r.ExpiresAt) || q != nil && (q.Identity != a.Identity || !q.ExpiresAt.Equal(a.ExpiresAt)) {
			return PreviewRoute{}, ErrConflict
		}
		return r, nil
	})
}

func (s *Store) attachCustomerPreview(ctx context.Context, token, host string, admit PreviewAdmit, authority customerAuthority, proof customerRouteProof) (PreviewAttachment, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.approveCustomerAttachment(ctx, token, host, "", nil, authority, proof); err != nil {
		return PreviewAttachment{}, err
	}
	return s.attachPreviewAdmitted(ctx, token, host, admit, &proof)
}

func (s *Store) customerPreviewAttachment(ctx context.Context, token, host, attachment string, renew bool, authority customerAuthority, proof customerRouteProof) (PreviewAttachment, error) {
	if !commandID.MatchString(attachment) {
		return PreviewAttachment{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.approveCustomerAttachment(ctx, token, host, attachment, nil, authority, proof); err != nil {
		return PreviewAttachment{}, err
	}
	return s.previewAttachment(ctx, token, host, attachment, renew, &proof)
}

func (s *Store) authorizeCustomerPreviewRequest(ctx context.Context, token, host string, q guestpreview.Request, authority customerAuthority, proof customerRouteProof) (executiongrant.Grant, error) {
	if q.Validate() != nil || (q.Action != "open" && q.Action != "renew") {
		return executiongrant.Grant{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.approveCustomerAttachment(ctx, token, host, q.Identity.AttachmentID, &q, authority, proof); err != nil {
		return executiongrant.Grant{}, err
	}
	return s.authorizePreviewRequest(ctx, token, host, q, &proof)
}
