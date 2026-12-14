package machines

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"time"
)

const TerminalTicketLimit = 4096
const TerminalTicketPurgeLimit = 256
const TerminalAttachmentLifetime = 60 * time.Second

// Token is deliberately excluded from serialization; callers must deliver it only
// through a private channel. The database retains only its domain-separated hash.
type TerminalTicket struct {
	Token      string    `json:"-"`
	TerminalID string    `json:"terminal_id"`
	Mode       string    `json:"mode"`
	ExpiresAt  time.Time `json:"expires_at"`
}
type TerminalAttachment struct {
	ID         string    `json:"id"`
	TerminalID string    `json:"terminal_id"`
	Mode       string    `json:"mode"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func terminalTokenHash(token string) ([]byte, error) {
	b, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != token {
		return nil, ErrInvalid
	}
	h := sha256.Sum256(append([]byte("agents-cloud/terminal-ticket/v1\x00"), b...))
	return h[:], nil
}
func terminalTicketPhase(r TerminalSession) bool {
	return r.AgentEpoch != "" && (r.Phase == "opening" || r.Phase == "open" || r.Phase == "uncertain")
}
func terminalAttachmentExpiry(ctx context.Context, tx *sql.Tx, p auth.Principal, r TerminalSession) (time.Time, error) {
	var expiry time.Time
	e := tx.QueryRowContext(ctx, `SELECT LEAST(clock_timestamp()+interval '60 seconds',expires_at,$3::timestamptz) FROM auth_sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp()`, p.SessionID, p.User.ID, r.ExpiresAt).Scan(&expiry)
	if errors.Is(e, sql.ErrNoRows) {
		return expiry, ErrUnauthorized
	}
	return expiry.UTC(), e
}
func purgeTerminalTickets(ctx context.Context, tx *sql.Tx, project string) (int64, error) {
	result, e := tx.ExecContext(ctx, `DELETE FROM terminal_tickets WHERE token_hash IN (SELECT token_hash FROM terminal_tickets WHERE project_id=$1 AND expires_at<=clock_timestamp() ORDER BY expires_at,token_hash LIMIT 256)`, project)
	if e != nil {
		return 0, e
	}
	return result.RowsAffected()
}

// PurgeTerminalTickets removes at most 256 expired capabilities. Missing tickets
// cannot be consumed; terminal identities are retained separately and never reused.
// The count covers only a confirmed batch. After a commit error, a retry
// may find fewer rows because PostgreSQL already removed the first batch.
func (s *Store) PurgeTerminalTickets(ctx context.Context, p auth.Principal, project string) (int64, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	if e = terminalPrincipal(ctx, tx, p, project); e != nil {
		return 0, e
	}
	if e = execLock(ctx, tx, "terminal-ticket-project:"+project); e != nil {
		return 0, e
	}
	n, e := purgeTerminalTickets(ctx, tx, project)
	if e != nil {
		return 0, e
	}
	if e = tx.Commit(); e != nil {
		return 0, e
	}
	return n, nil
}
func (s *Store) IssueTerminalTicket(ctx context.Context, p auth.Principal, project, machine, terminalID, mode string) (TerminalTicket, error) {
	var out TerminalTicket
	if mode != "control" {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := terminalAuthorize(ctx, tx, p, project, machine, terminalID)
	if e != nil {
		return out, e
	}
	if !terminalTicketPhase(r) {
		return out, ErrConflict
	}
	if e = execLock(ctx, tx, "terminal-ticket-project:"+project); e != nil {
		return out, e
	}
	if _, e = purgeTerminalTickets(ctx, tx, project); e != nil {
		return out, e
	}
	var retained, active int
	if e = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE terminal_id=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp()) FROM terminal_tickets WHERE project_id=$1`, project, terminalID).Scan(&retained, &active); e != nil {
		return out, e
	}
	if retained >= TerminalTicketLimit || active >= 2 {
		return out, ErrQuotaExceeded
	}
	expires, e := terminalAttachmentExpiry(ctx, tx, p, r)
	if e != nil {
		return out, e
	}
	var secret [32]byte
	if _, e = rand.Read(secret[:]); e != nil {
		return out, e
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	hash, _ := terminalTokenHash(token)
	_, e = tx.ExecContext(ctx, `INSERT INTO terminal_tickets(token_hash,terminal_id,user_id,auth_session_id,project_id,machine_id,machine_generation,mode,issued_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp(),$9)`, hash, r.ID, p.User.ID, p.SessionID, project, machine, r.MachineGeneration, mode, expires)
	if e != nil {
		return out, e
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return TerminalTicket{Token: token, TerminalID: r.ID, Mode: mode, ExpiresAt: expires}, nil
}
func (s *Store) ConsumeTerminalTicket(ctx context.Context, p auth.Principal, token string) (TerminalAttachment, error) {
	return s.consumeTerminalTicket(ctx, p, "", "", "", token)
}

// ConsumeTerminalTicketFor checks the URL scope before consuming any capability.
func (s *Store) ConsumeTerminalTicketFor(ctx context.Context, p auth.Principal, project, machine, terminalID, token string) (TerminalAttachment, error) {
	if !text(project, 128) || !commandID.MatchString(machine) || !commandID.MatchString(terminalID) {
		return TerminalAttachment{}, ErrInvalid
	}
	return s.consumeTerminalTicket(ctx, p, project, machine, terminalID, token)
}
func (s *Store) consumeTerminalTicket(ctx context.Context, p auth.Principal, expectedProject, expectedMachine, expectedTerminal, token string) (TerminalAttachment, error) {
	var out TerminalAttachment
	hash, e := terminalTokenHash(token)
	if e != nil {
		return out, e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	// Discover immutable routing without a row lock, then acquire the common runtime
	// and terminal locks before consuming; this avoids inverse lock ordering.
	var terminalID, project, machine string
	e = tx.QueryRowContext(ctx, `SELECT terminal_id,project_id,machine_id FROM terminal_tickets WHERE token_hash=$1 AND user_id=$2 AND auth_session_id=$3`, hash, p.User.ID, p.SessionID).Scan(&terminalID, &project, &machine)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrUnauthorized
	}
	if e != nil {
		return out, e
	}
	if expectedProject != "" && (project != expectedProject || machine != expectedMachine || terminalID != expectedTerminal) {
		return out, ErrUnauthorized
	}
	r, e := terminalAuthorize(ctx, tx, p, project, machine, terminalID)
	if e != nil {
		return out, e
	}
	if !terminalTicketPhase(r) {
		return out, ErrConflict
	}
	var live bool
	if e = tx.QueryRowContext(ctx, `SELECT attachment_id IS NOT NULL AND attachment_expires_at>clock_timestamp() FROM terminal_sessions WHERE id=$1`, r.ID).Scan(&live); e != nil {
		return out, e
	}
	if live {
		return out, ErrAttachmentBusy
	}
	expires, e := terminalAttachmentExpiry(ctx, tx, p, r)
	if e != nil {
		return out, e
	}
	attachment, e := id()
	if e != nil {
		return out, e
	}
	result, e := tx.ExecContext(ctx, `UPDATE terminal_tickets SET consumed_at=clock_timestamp(),attachment_id=$2 WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp() AND terminal_id=$3 AND user_id=$4 AND auth_session_id=$5 AND project_id=$6 AND machine_id=$7 AND machine_generation=$8 AND mode='control'`, hash, attachment, r.ID, p.User.ID, p.SessionID, project, machine, r.MachineGeneration)
	if e != nil {
		return out, e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return out, e
	}
	if n != 1 {
		// The ticket row was found above for this user and auth session.
		var used, expired bool
		if e = tx.QueryRowContext(ctx, `SELECT consumed_at IS NOT NULL,expires_at<=clock_timestamp() FROM terminal_tickets WHERE token_hash=$1`, hash).Scan(&used, &expired); e != nil {
			return out, e
		}
		if used {
			return out, ErrTicketUsed
		}
		if expired {
			return out, ErrTicketExpired
		}
		return out, ErrConflict
	}
	_, e = tx.ExecContext(ctx, `UPDATE terminal_sessions SET attachment_id=$2,attachment_expires_at=$3 WHERE id=$1`, r.ID, attachment, expires)
	if e != nil {
		return out, e
	}
	// SEC-07: the attachment column is overwritten by the next attach; the
	// event keeps every attach. Never the ticket or its hash.
	if e = audit.RecordAndCommit(ctx, tx, audit.User(p.User.ID, "terminal.attach", audit.OutcomeSucceeded).Authn(audit.AuthnTicket, p.SessionID).Target(project, machine).With("terminal_session_id", r.ID, "attachment_id", attachment)); e != nil {
		// A lost reply can leave an unsent lease. Release only this attachment
		// so a later connection is untouched. Keep the ticket and audit event.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = s.ReleaseTerminalAttachment(cleanup, p, project, machine, r.ID, attachment)
		return out, e
	}
	return TerminalAttachment{ID: attachment, TerminalID: r.ID, Mode: "control", ExpiresAt: expires}, nil
}
func (s *Store) RenewTerminalAttachment(ctx context.Context, p auth.Principal, project, machine, terminalID, attachmentID string) (TerminalAttachment, error) {
	var out TerminalAttachment
	if !commandID.MatchString(attachmentID) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := terminalAuthorize(ctx, tx, p, project, machine, terminalID)
	if e != nil {
		return out, e
	}
	if !terminalTicketPhase(r) {
		return out, ErrConflict
	}
	expires, e := terminalAttachmentExpiry(ctx, tx, p, r)
	if e != nil {
		return out, e
	}
	result, e := tx.ExecContext(ctx, `UPDATE terminal_sessions SET attachment_expires_at=$3 WHERE id=$1 AND attachment_id=$2 AND attachment_expires_at>clock_timestamp()`, r.ID, attachmentID, expires)
	if e != nil {
		return out, e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return out, e
	}
	if n != 1 {
		return out, ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return out, e
	}
	return TerminalAttachment{ID: attachmentID, TerminalID: r.ID, Mode: "control", ExpiresAt: expires}, nil
}
func (s *Store) ReleaseTerminalAttachment(ctx context.Context, p auth.Principal, project, machine, terminalID, attachmentID string) error {
	if !commandID.MatchString(attachmentID) {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	r, e := terminalAuthorize(ctx, tx, p, project, machine, terminalID)
	if e != nil {
		return e
	}
	result, e := tx.ExecContext(ctx, `UPDATE terminal_sessions SET attachment_id=NULL,attachment_expires_at=NULL WHERE id=$1 AND attachment_id=$2`, r.ID, attachmentID)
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
