package machines

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"time"
)

type DesktopTicket struct {
	Token     string            `json:"-"`
	DesktopID string            `json:"desktop_id"`
	Mode      guestdesktop.Mode `json:"mode"`
	ExpiresAt time.Time         `json:"expires_at"`
}
type DesktopAttachment struct {
	Identity  guestdesktop.Identity `json:"identity"`
	ExpiresAt time.Time             `json:"expires_at"`
}

func desktopTokenHash(token string) ([]byte, error) {
	if len(token) != 43 {
		return nil, ErrInvalid
	}
	b, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != token {
		return nil, ErrInvalid
	}
	h := sha256.Sum256(append([]byte("agents-cloud/desktop-ticket/v1\x00"), b...))
	return h[:], nil
}
func desktopLeaseWindow(ctx context.Context, tx *sql.Tx, r DesktopSession) (time.Time, time.Time, error) {
	var now, until time.Time
	e := tx.QueryRowContext(ctx, `SELECT statement_timestamp(),LEAST(statement_timestamp()+interval '30 seconds',s.expires_at,d.expires_at) FROM auth_sessions s JOIN desktop_sessions d ON d.id=$2 WHERE s.id=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND d.revoked_at IS NULL AND d.expires_at>clock_timestamp()`, r.AuthSessionID, r.ID).Scan(&now, &until)
	if errors.Is(e, sql.ErrNoRows) {
		e = ErrUnauthorized
	}
	return now.UTC(), until.UTC(), e
}
func (s *Store) IssueDesktopTicket(ctx context.Context, p auth.Principal, project, machine, id string) (DesktopTicket, error) {
	var out DesktopTicket
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := desktopLoad(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return out, e
	}
	if r.Phase != "ready" || r.Result == nil {
		return out, ErrConflict
	}
	if e = execLock(ctx, tx, "desktop-tickets"); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, `DELETE FROM desktop_tickets WHERE token_hash IN(SELECT token_hash FROM desktop_tickets WHERE expires_at<=clock_timestamp() ORDER BY expires_at LIMIT 256)`); e != nil {
		return out, e
	}
	var count, live int
	if e = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE desktop_id=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp()) FROM desktop_tickets`, id).Scan(&count, &live); e != nil {
		return out, e
	}
	if count >= 4096 || live >= 2 {
		return out, ErrQuotaExceeded
	}
	now, until, e := desktopLeaseWindow(ctx, tx, r)
	if e != nil {
		return out, e
	}
	var b [32]byte
	if _, e = rand.Read(b[:]); e != nil {
		return out, e
	}
	token := base64.RawURLEncoding.EncodeToString(b[:])
	hash, _ := desktopTokenHash(token)
	if _, e = tx.ExecContext(ctx, `INSERT INTO desktop_tickets(token_hash,desktop_id,issued_at,expires_at) VALUES($1,$2,$3,$4)`, hash, id, now, until); e != nil {
		return out, e
	}
	out = DesktopTicket{token, id, r.Discovery.Mode, until}
	return confirmedResult(out, tx.Commit())
}
func (s *Store) ConsumeDesktopTicketFor(ctx context.Context, p auth.Principal, project, machine, id, token string) (DesktopAttachment, error) {
	var out DesktopAttachment
	hash, e := desktopTokenHash(token)
	if e != nil {
		return out, e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := desktopLoad(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return out, e
	}
	if r.Phase != "ready" || r.Result == nil {
		return out, ErrConflict
	}
	// execRuntime holds the machine lock: one live attachment across every session/mode.
	var live int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM desktop_attachments a JOIN desktop_sessions d ON d.id=a.desktop_id WHERE d.machine_id=$1 AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp()`, machine).Scan(&live); e != nil {
		return out, e
	}
	if live != 0 {
		return out, ErrAttachmentBusy
	}
	var retained int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM desktop_attachments WHERE desktop_id=$1`, id).Scan(&retained); e != nil {
		return out, e
	}
	if retained >= 1024 {
		return out, ErrQuotaExceeded
	}
	attachment, e := randomDesktopID()
	if e != nil {
		return out, e
	}
	now, until, e := desktopLeaseWindow(ctx, tx, r)
	if e != nil {
		return out, e
	}
	result, e := tx.ExecContext(ctx, `UPDATE desktop_tickets SET consumed_at=$3,attachment_id=$4 WHERE token_hash=$1 AND desktop_id=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, hash, id, now, attachment)
	if e != nil {
		return out, e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return out, e
	}
	if n != 1 {
		return out, desktopTicketRefusal(ctx, tx, hash, id)
	}
	identity := guestdesktop.Identity{Runtime: r.Discovery.Runtime, Policy: r.Discovery.Policy, Epochs: r.Result.Epochs, SessionID: id, AttachmentID: attachment, Mode: r.Discovery.Mode}
	raw, _ := json.Marshal(identity)
	if _, e = tx.ExecContext(ctx, `INSERT INTO desktop_attachments(id,desktop_id,identity,created_at,leased_at,expires_at) VALUES($1,$2,$3,$4,$4,$5)`, attachment, id, string(raw), now, until); e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		// The gateway cannot release an attachment it never received. Keep
		// the consumed ticket and retained history, but free the live slot.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = s.ReleaseDesktopAttachment(cleanup, p, project, machine, id, attachment)
		return DesktopAttachment{}, e
	}
	return DesktopAttachment{identity, until}, nil
}

// CheckDesktopAttachment is the independent periodic revocation check; it never
// renews authority merely because a stream is producing pixels or input.
func (s *Store) CheckDesktopAttachment(ctx context.Context, p auth.Principal, project, machine, id, attachment string) (DesktopAttachment, error) {
	return s.desktopAttachment(ctx, p, project, machine, id, attachment, false)
}
func (s *Store) RenewDesktopAttachment(ctx context.Context, p auth.Principal, project, machine, id, attachment string) (DesktopAttachment, error) {
	return s.desktopAttachment(ctx, p, project, machine, id, attachment, true)
}
func (s *Store) desktopAttachment(ctx context.Context, p auth.Principal, project, machine, id, attachment string, renew bool) (DesktopAttachment, error) {
	var out DesktopAttachment
	if !commandID.MatchString(attachment) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return DesktopAttachment{}, e
	}
	defer tx.Rollback()
	r, e := desktopLoad(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return DesktopAttachment{}, e
	}
	if r.Phase != "ready" || r.Result == nil {
		return DesktopAttachment{}, ErrConflict
	}
	var raw []byte
	e = tx.QueryRowContext(ctx, `SELECT identity,expires_at FROM desktop_attachments WHERE id=$1 AND desktop_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE`, attachment, id).Scan(&raw, &out.ExpiresAt)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrStreamRevoked
	}
	if e != nil {
		return DesktopAttachment{}, e
	}
	if desktopDecode(raw, &out.Identity) != nil || out.Identity.Validate() != nil {
		return DesktopAttachment{}, ErrConflict
	}
	expected := guestdesktop.Identity{Runtime: r.Discovery.Runtime, Policy: r.Discovery.Policy, Epochs: r.Result.Epochs, SessionID: id, AttachmentID: attachment, Mode: r.Discovery.Mode}
	if out.Identity != expected {
		return DesktopAttachment{}, ErrConflict
	}
	out.ExpiresAt = out.ExpiresAt.UTC()
	if renew {
		now, until, e := desktopLeaseWindow(ctx, tx, r)
		if e != nil {
			return DesktopAttachment{}, e
		}
		result, e := tx.ExecContext(ctx, `UPDATE desktop_attachments SET leased_at=$2,expires_at=$3 WHERE id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp() AND $3>expires_at`, attachment, now, until)
		if e != nil {
			return DesktopAttachment{}, e
		}
		n, e := result.RowsAffected()
		if e != nil {
			return DesktopAttachment{}, e
		}
		if n != 1 {
			return DesktopAttachment{}, ErrConflict
		}
		out.ExpiresAt = until
	}
	return confirmedResult(out, tx.Commit())
}
func (s *Store) ReleaseDesktopAttachment(ctx context.Context, p auth.Principal, project, machine, id, attachment string) error {
	if !commandID.MatchString(attachment) {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = desktopLoad(ctx, tx, p, project, machine, id, false); e != nil {
		return e
	}
	result, e := tx.ExecContext(ctx, `UPDATE desktop_attachments SET revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE id=$1 AND desktop_id=$2`, attachment, id)
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrConflict
	}
	return tx.Commit()
}

// desktopTicketRefusal classifies a ticket that did not consume. The lookup is
// scoped to this already-authorized desktop session, so a ticket issued for any
// other session (another user's included) is indistinguishable from an unknown
// one.
func desktopTicketRefusal(ctx context.Context, tx *sql.Tx, hash []byte, id string) error {
	var used, expired bool
	e := tx.QueryRowContext(ctx, `SELECT consumed_at IS NOT NULL,expires_at<=clock_timestamp() FROM desktop_tickets WHERE token_hash=$1 AND desktop_id=$2`, hash, id).Scan(&used, &expired)
	switch {
	case errors.Is(e, sql.ErrNoRows):
		return ErrUnauthorized
	case e != nil:
		return e
	case used:
		return ErrTicketUsed
	case expired:
		return ErrTicketExpired
	}
	return ErrConflict
}
