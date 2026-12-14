package machines

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"github.com/shapehost/shapebox/internal/auth"
	"time"
)

type FileTransferTicket struct {
	Ticket    string    `json:"ticket"`
	ExpiresAt time.Time `json:"expires_at"`
}

func transferTokenHash(token string) ([]byte, error) {
	b, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != token {
		return nil, ErrInvalid
	}
	h := sha256.Sum256(append([]byte("agents-cloud/file-stream-ticket/v2\x00"), b...))
	return h[:], nil
}
func (s *Store) IssueFileTransferTicket(ctx context.Context, p auth.Principal, project, machine, id string) (FileTransferTicket, error) {
	var out FileTransferTicket
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := transferLoad(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return out, e
	}
	if r.Descriptor == nil || !((r.Input.Action == "put" && r.Phase == "allocated") || (r.Input.Action == "get" && r.Phase == "prepared")) {
		return FileTransferTicket{}, ErrConflict
	}
	var b [32]byte
	if _, e = rand.Read(b[:]); e != nil {
		return out, e
	}
	out.Ticket = base64.RawURLEncoding.EncodeToString(b[:])
	hash, _ := transferTokenHash(out.Ticket)
	e = tx.QueryRowContext(ctx, `UPDATE file_transfers SET ticket_hash=$2,ticket_expires_at=LEAST(clock_timestamp()+interval '30 seconds',$3,(SELECT expires_at FROM auth_sessions WHERE id=$4)) WHERE id=$1 AND (attachment_expires_at IS NULL OR attachment_expires_at<=clock_timestamp()) RETURNING ticket_expires_at`, id, hash, r.ExpiresAt, p.SessionID).Scan(&out.ExpiresAt)
	if e != nil {
		return FileTransferTicket{}, ErrConflict
	}
	return confirmedResult(out, tx.Commit())
}
func (s *Store) ConsumeFileTransferTicket(ctx context.Context, p auth.Principal, project, machine, identifier, token string) (FileTransfer, string, error) {
	var empty FileTransfer
	hash, e := transferTokenHash(token)
	if e != nil {
		return empty, "", e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, "", e
	}
	defer tx.Rollback()
	r, e := transferLoad(ctx, tx, p, project, machine, identifier, true)
	if e != nil {
		return empty, "", e
	}
	attachment, e := id()
	if e != nil {
		return empty, "", e
	}
	result, e := tx.ExecContext(ctx, `UPDATE file_transfers SET ticket_hash=NULL,attachment_id=$3,attachment_expires_at=LEAST(clock_timestamp()+interval '30 seconds',$4) WHERE id=$1 AND ticket_hash=$2 AND ticket_expires_at>clock_timestamp() AND (attachment_expires_at IS NULL OR attachment_expires_at<=clock_timestamp())`, identifier, hash, attachment, r.ExpiresAt)
	if e != nil {
		return empty, "", e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return empty, "", ErrConflict
	}
	if n != 1 {
		return empty, "", transferTicketRefusal(ctx, tx, identifier, hash)
	}
	if e = tx.Commit(); e != nil {
		// No caller received the attachment ID. If the consume committed,
		// free only that unsent lease and leave its ticket spent. On rollback
		// or replacement the attachment ID no longer matches.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = s.EndFileTransferAttachment(cleanup, identifier, attachment)
		return empty, "", e
	}
	return r, attachment, nil
}
func (s *Store) EndFileTransferAttachment(ctx context.Context, id, attachment string) error {
	_, e := s.db.ExecContext(ctx, `UPDATE file_transfers SET attachment_expires_at=NULL WHERE id=$1 AND attachment_id=$2`, id, attachment)
	return e
}

// transferTicketRefusal classifies a ticket that did not consume. As for
// desktops, a live attachment is reported first, whatever token was presented
// (so a replay during the stream stays ErrAttachmentBusy, an ErrConflict). A
// transfer keeps only its current ticket (consumption clears it), so otherwise
// a used, replaced, unknown or foreign token is one indistinguishable
// ErrUnauthorized.
func transferTicketRefusal(ctx context.Context, tx *sql.Tx, id string, hash []byte) error {
	var current, expired, busy bool
	if e := tx.QueryRowContext(ctx, `SELECT COALESCE(ticket_hash=$2,false),COALESCE(ticket_expires_at<=clock_timestamp(),false),COALESCE(attachment_expires_at>clock_timestamp(),false) FROM file_transfers WHERE id=$1`, id, hash).Scan(&current, &expired, &busy); e != nil {
		return ErrConflict
	}
	switch {
	case busy:
		return ErrAttachmentBusy
	case !current:
		return ErrUnauthorized
	case expired:
		return ErrTicketExpired
	}
	return ErrConflict
}
