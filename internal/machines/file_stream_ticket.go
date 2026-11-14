package machines

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"github.com/ccycv/agents-cloud/internal/auth"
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
		return out, ErrConflict
	}
	var b [32]byte
	if _, e = rand.Read(b[:]); e != nil {
		return out, e
	}
	out.Ticket = base64.RawURLEncoding.EncodeToString(b[:])
	hash, _ := transferTokenHash(out.Ticket)
	e = tx.QueryRowContext(ctx, `UPDATE file_transfers SET ticket_hash=$2,ticket_expires_at=LEAST(clock_timestamp()+interval '30 seconds',$3,(SELECT expires_at FROM auth_sessions WHERE id=$4)) WHERE id=$1 AND (attachment_expires_at IS NULL OR attachment_expires_at<=clock_timestamp()) RETURNING ticket_expires_at`, id, hash, r.ExpiresAt, p.SessionID).Scan(&out.ExpiresAt)
	if e != nil {
		return out, ErrConflict
	}
	return out, tx.Commit()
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
	if e != nil || n != 1 {
		return empty, "", ErrConflict
	}
	return r, attachment, tx.Commit()
}
func (s *Store) EndFileTransferAttachment(ctx context.Context, id, attachment string) error {
	_, e := s.db.ExecContext(ctx, `UPDATE file_transfers SET attachment_expires_at=NULL WHERE id=$1 AND attachment_id=$2`, id, attachment)
	return e
}
