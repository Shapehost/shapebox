package machines

import (
	"context"
	"database/sql"
	"errors"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"time"
)

func (s *Store) DesktopDiscovery(ctx context.Context, p auth.Principal, project, machine, id string) (guestdesktop.Discovery, executiongrant.Grant, error) {
	var d guestdesktop.Discovery
	var g executiongrant.Grant
	if s.signer == nil {
		return d, g, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return d, g, e
	}
	defer tx.Rollback()
	r, e := desktopLoad(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return d, g, e
	}
	if r.Phase != "pending_discovery" {
		return d, g, ErrConflict
	}
	now, until, e := desktopLeaseWindow(ctx, tx, r)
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
	g, e = s.signer.SignDesktopDiscoveryUntil(r.Discovery, now, until)
	if e != nil {
		return d, executiongrant.Grant{}, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE desktop_sessions SET discovery_authorized_at=COALESCE(discovery_authorized_at,$2) WHERE id=$1`, id, now); e != nil {
		return d, executiongrant.Grant{}, e
	}
	if e = tx.Commit(); e != nil {
		return d, executiongrant.Grant{}, e
	}
	return r.Discovery, g, nil
}

// AuthorizeDesktopRequest signs only a server-built exact attachment descriptor.
// Stream adapters must call CheckDesktopAttachment independently at least every
// five seconds and enforce this signed mode at their RFB boundary.
func (s *Store) AuthorizeDesktopRequest(ctx context.Context, p auth.Principal, project, machine, id string, q guestdesktop.Request) (executiongrant.Grant, error) {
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
	r, e := desktopLoad(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return g, e
	}
	if r.Result == nil || r.Phase != "ready" {
		return g, ErrConflict
	}
	var raw []byte
	var expiry, now time.Time
	e = tx.QueryRowContext(ctx, `SELECT identity,expires_at,clock_timestamp() FROM desktop_attachments WHERE id=$1 AND desktop_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE`, q.Identity.AttachmentID, id).Scan(&raw, &expiry, &now)
	if errors.Is(e, sql.ErrNoRows) {
		return g, ErrConflict
	}
	if e != nil {
		return g, e
	}
	expected := guestdesktop.Identity{Runtime: r.Discovery.Runtime, Policy: r.Discovery.Policy, Epochs: r.Result.Epochs, SessionID: id, AttachmentID: q.Identity.AttachmentID, Mode: r.Discovery.Mode}
	var saved guestdesktop.Identity
	if desktopDecode(raw, &saved) != nil || saved != expected || q.Identity != expected || !q.ExpiresAt.Equal(expiry) || !q.ValidAt(now.UTC()) {
		return g, ErrConflict
	}
	checkedNow, until, e := desktopLeaseWindow(ctx, tx, r)
	if e != nil {
		return g, e
	}
	if !q.ValidAt(checkedNow) || q.ExpiresAt.After(until) {
		return g, ErrConflict
	}
	if e := rebootUnfenced(ctx, tx, r.Discovery.MachineID); e != nil {
		return g, e
	}
	if q.Action == "open" {
		g, e = s.signer.SignDesktopOpen(guestdesktop.Open{Version: 1, Identity: q.Identity, ExpiresAt: q.ExpiresAt}, checkedNow)
	} else {
		g, e = s.signer.SignDesktopRenew(guestdesktop.Renew{Version: 1, Identity: q.Identity, ExpiresAt: q.ExpiresAt}, checkedNow)
	}
	if e != nil {
		return executiongrant.Grant{}, e
	}
	return confirmedResult(g, tx.Commit())
}
