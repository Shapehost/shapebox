package machines

import (
	"context"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
)

// Each gateway operation uses the same reviewed reservation. The store
// checks the current approval again on every admission and renewal.
func (c *CustomerPreview) ConsumePreviewTicket(ctx context.Context, token, host string) (PreviewSession, error) {
	if c == nil || c.store == nil {
		return PreviewSession{}, ErrConflict
	}
	return c.store.consumeCustomerPreviewTicket(ctx, token, host, c.authority, c.proof)
}

func (c *CustomerPreview) AttachPreviewAdmitted(ctx context.Context, token, host string, admit PreviewAdmit) (PreviewAttachment, error) {
	if c == nil || c.store == nil {
		return PreviewAttachment{}, ErrConflict
	}
	return c.store.attachCustomerPreview(ctx, token, host, admit, c.authority, c.proof)
}

func (c *CustomerPreview) CheckPreviewAttachment(ctx context.Context, token, host, attachment string) (PreviewAttachment, error) {
	if c == nil || c.store == nil {
		return PreviewAttachment{}, ErrConflict
	}
	return c.store.customerPreviewAttachment(ctx, token, host, attachment, false, c.authority, c.proof)
}

func (c *CustomerPreview) RenewPreviewAttachment(ctx context.Context, token, host, attachment string) (PreviewAttachment, error) {
	if c == nil || c.store == nil {
		return PreviewAttachment{}, ErrConflict
	}
	return c.store.customerPreviewAttachment(ctx, token, host, attachment, true, c.authority, c.proof)
}

func (c *CustomerPreview) AuthorizePreviewRequest(ctx context.Context, token, host string, q guestpreview.Request) (executiongrant.Grant, error) {
	if c == nil || c.store == nil {
		return executiongrant.Grant{}, ErrConflict
	}
	return c.store.authorizeCustomerPreviewRequest(ctx, token, host, q, c.authority, c.proof)
}

// Withdrawal must still permit cleanup. A route's host and binding are
// immutable and the host cannot be reused after pruning. The store checks
// the session token, host and attachment ID again in the write itself.
func (c *CustomerPreview) cleanupHost(ctx context.Context, host string) error {
	if c == nil || c.store == nil {
		return ErrConflict
	}
	if !validPreviewHost(host) {
		return ErrInvalid
	}
	var matches bool
	err := c.store.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM preview_routes
 WHERE expected_host=$1 AND project_id=$2 AND customer_binding_id=$3)`, host, c.proof.assignment.Project, c.proof.reservation.BindingID).Scan(&matches)
	if err != nil {
		return err
	}
	if !matches {
		return ErrUnauthorized
	}
	return nil
}

func (c *CustomerPreview) ReleasePreviewAttachment(ctx context.Context, token, host, attachment string) error {
	if err := c.cleanupHost(ctx, host); err != nil {
		return err
	}
	return c.store.ReleasePreviewAttachment(ctx, token, host, attachment)
}

func (c *CustomerPreview) DiscardPreviewAttachment(ctx context.Context, token, host, attachment string) error {
	if err := c.cleanupHost(ctx, host); err != nil {
		return err
	}
	return c.store.DiscardPreviewAttachment(ctx, token, host, attachment)
}
