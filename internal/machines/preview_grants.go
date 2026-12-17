package machines

import (
	"context"
	"database/sql"
	"errors"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"time"
)

func (s *Store) PreviewDiscovery(ctx context.Context, p auth.Principal, project, machine, id string) (guestpreview.Discovery, executiongrant.Grant, error) {
	return s.issuePreviewDiscovery(ctx, p, project, machine, id, nil)
}

func (s *Store) issuePreviewDiscovery(ctx context.Context, p auth.Principal, project, machine, id string, proof *customerRouteProof) (guestpreview.Discovery, executiongrant.Grant, error) {
	var d guestpreview.Discovery
	var g executiongrant.Grant
	if s.signer == nil {
		return d, g, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return d, g, e
	}
	defer tx.Rollback()
	r, e := loadLivePreview(ctx, tx, p, project, machine, id, proof)
	if e != nil {
		return d, g, e
	}
	if r.Phase != "pending_discovery" {
		return d, g, ErrConflict
	}
	now, until, e := previewLeaseWindow(ctx, tx, r)
	if e != nil {
		return d, g, e
	}
	if r.DiscoveryExpiresAt.Before(until) {
		until = r.DiscoveryExpiresAt
	}
	if !until.After(now) {
		return d, g, ErrConflict
	}
	if e := rebootUnfenced(ctx, tx, r.Discovery.MachineID); e != nil {
		return d, g, e
	}
	g, e = s.signer.SignPreviewDiscoveryUntil(r.Discovery, now, until)
	if e != nil {
		return d, executiongrant.Grant{}, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE preview_routes SET discovery_authorized_at=COALESCE(discovery_authorized_at,$2) WHERE id=$1`, id, now); e != nil {
		return d, executiongrant.Grant{}, e
	}
	if e = commitPreviewDiscovery(ctx, tx, r, until); e != nil {
		return d, executiongrant.Grant{}, e
	}
	return r.Discovery, g, nil
}

// AuthorizePreviewRequest signs only a server-built exact attachment descriptor.
// Stream adapters must call CheckPreviewAttachment independently at least every
// five seconds and enforce the exact target and preview-origin isolation at their HTTP boundary.
func (s *Store) AuthorizePreviewRequest(ctx context.Context, token, host string, q guestpreview.Request) (executiongrant.Grant, error) {
	return s.authorizePreviewRequest(ctx, token, host, q, nil)
}
func (s *Store) authorizePreviewRequest(ctx context.Context, token, host string, q guestpreview.Request, proof *customerRouteProof) (executiongrant.Grant, error) {
	var g executiongrant.Grant
	if s.signer == nil {
		return g, ErrNoCapacity
	}
	if q.Validate() != nil || (q.Action != "open" && q.Action != "renew") {
		return g, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return g, e
	}
	defer tx.Rollback()
	r, sid, sessionExpiry, e := previewSessionAuthority(ctx, tx, token, host, proof)
	if e != nil {
		return g, e
	}
	if r.Result == nil || r.Phase != "ready" {
		return g, ErrConflict
	}
	var raw []byte
	var expiry, now time.Time
	e = tx.QueryRowContext(ctx, `SELECT identity,expires_at,clock_timestamp() FROM preview_attachments WHERE id=$1 AND preview_id=$2 AND session_id=$3 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE`, q.Identity.AttachmentID, r.ID, sid).Scan(&raw, &expiry, &now)
	if errors.Is(e, sql.ErrNoRows) {
		return g, ErrConflict
	}
	if e != nil {
		return g, e
	}
	expected := guestpreview.Identity{Runtime: r.Discovery.Runtime, Target: r.Discovery.Target, Epochs: r.Result.Epochs, RouteID: r.ID, AttachmentID: q.Identity.AttachmentID}
	var saved guestpreview.Identity
	if previewDecode(raw, &saved) != nil || saved != expected || q.Identity != expected || !q.ExpiresAt.Equal(expiry) || !q.ValidAt(now.UTC()) {
		return g, ErrConflict
	}
	checkedNow, until, e := previewLeaseWindow(ctx, tx, r)
	if e != nil {
		return g, e
	}
	if !q.ValidAt(checkedNow) || q.ExpiresAt.After(until) || q.ExpiresAt.After(sessionExpiry) {
		return g, ErrConflict
	}
	if e := rebootUnfenced(ctx, tx, r.Discovery.MachineID); e != nil {
		return g, e
	}
	if q.Action == "open" {
		g, e = s.signer.SignPreviewOpen(guestpreview.Open{Version: 1, Identity: q.Identity, ExpiresAt: q.ExpiresAt}, checkedNow)
	} else {
		g, e = s.signer.SignPreviewRenew(guestpreview.Renew{Version: 1, Identity: q.Identity, ExpiresAt: q.ExpiresAt}, checkedNow)
	}
	if e != nil {
		return executiongrant.Grant{}, e
	}
	return confirmedResult(g, commitReadyPreview(ctx, tx, r, q.ExpiresAt))
}
