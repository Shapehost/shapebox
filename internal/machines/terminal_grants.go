package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/enrollment"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestpty"
	"time"
)

// TerminalDiscovery resolves the immutable current runtime under the same locks
// as terminal authorization. It conveys no permission to open or type input.
func (s *Store) TerminalDiscovery(ctx context.Context, p auth.Principal, project, machine, id string) (guestpty.Discovery, executiongrant.Grant, error) {
	var empty guestpty.Discovery
	var grant executiongrant.Grant
	if s.signer == nil {
		return empty, grant, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, grant, e
	}
	defer tx.Rollback()
	r, e := terminalAuthorize(ctx, tx, p, project, machine, id)
	if e != nil {
		return empty, grant, e
	}
	if r.Phase != "pending_epoch" || r.AgentEpoch != "" {
		return empty, grant, ErrConflict
	}
	d := guestpty.Discovery{Version: 1, ProjectID: r.ProjectID, MachineID: r.MachineID, AssignmentID: r.AssignmentID, StartOperationID: r.StartOperationID, StartCommandSHA256: r.StartCommandSHA256, NodeID: r.NodeID, NodeGenerationSHA256: r.NodeGenerationSHA256, MachineGeneration: r.MachineGeneration, AssignmentEpoch: r.AssignmentEpoch}
	hash, e := d.SHA256()
	if e != nil {
		return empty, grant, ErrConflict
	}
	now, until, e := terminalGrantWindow(ctx, tx, p, r, false)
	if e != nil {
		return empty, grant, e
	}
	if e := rebootUnfenced(ctx, tx, r.MachineID); e != nil {
		return empty, grant, e
	}
	grant, e = s.signer.SignPTYDiscoveryUntil(hash, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, now, until)
	if e != nil {
		return empty, grant, e
	}
	if e = tx.Commit(); e != nil {
		return empty, executiongrant.Grant{}, e
	}
	return d, grant, nil
}
func terminalGrantWindow(ctx context.Context, tx *sql.Tx, p auth.Principal, r TerminalSession, attachment bool) (time.Time, time.Time, error) {
	var now, until time.Time
	e := tx.QueryRowContext(ctx, `SELECT clock_timestamp(),LEAST(s.expires_at,t.expires_at,CASE WHEN $3 THEN t.attachment_expires_at ELSE t.expires_at END) FROM auth_sessions s JOIN auth_users u ON u.id=s.user_id JOIN terminal_sessions t ON t.id=$4 WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL AND t.expires_at>clock_timestamp() AND (NOT $3 OR t.attachment_expires_at>clock_timestamp())`, p.SessionID, p.User.ID, attachment, r.ID).Scan(&now, &until)
	if errors.Is(e, sql.ErrNoRows) {
		return now, until, ErrUnauthorized
	}
	if e != nil {
		return now, until, e
	}
	if !until.After(now) {
		return now, until, ErrConflict
	}
	return now.UTC(), until.UTC(), nil
}

// AuthorizeTerminalRequest must receive a request built by the trusted gateway.
// The guest writer lease is transient; this store never persists it or PTY data.
func (s *Store) AuthorizeTerminalRequest(ctx context.Context, p auth.Principal, project, machine, id, attachmentID string, q guestpty.Request) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if q.Validate() != nil || !commandID.MatchString(attachmentID) {
		return empty, ErrInvalid
	}
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	q.Data = append([]byte(nil), q.Data...)
	if q.Open != nil {
		spec := *q.Open
		q.Open = &spec
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	r, e := terminalAuthorize(ctx, tx, p, project, machine, id)
	if e != nil {
		return empty, e
	}
	if r.AttachmentID != attachmentID || r.AttachmentExpiresAt == nil {
		return empty, ErrConflict
	}
	original, e := r.OpenRequest()
	if e != nil || q.Identity != original.Identity {
		return empty, ErrConflict
	}
	switch q.Op {
	case "open":
		if !terminalTicketPhase(r) || q.Open == nil || *q.Open != r.OpenSpec {
			return empty, ErrConflict
		}
	case "close":
	case "read", "input", "resize", "inspect":
		if r.Phase != "open" {
			return empty, ErrConflict
		}
	default:
		return empty, ErrInvalid
	}
	now, until, e := terminalGrantWindow(ctx, tx, p, r, true)
	if e != nil {
		return empty, e
	}
	hash, e := q.SHA256()
	if e != nil {
		return empty, ErrInvalid
	}
	if e := rebootUnfenced(ctx, tx, r.MachineID); e != nil {
		return empty, e
	}
	grant, e := s.signer.SignPTYUntil(hash, r.NodeID, r.NodeGenerationSHA256, r.StartOperationID, r.ID, now, until)
	if e != nil {
		return empty, e
	}
	return grant, tx.Commit()
}

// ValidateTerminalNode is called before stream admission, dispatch and periodic
// checks. Per-terminal issuance additionally checks exact incarnation and policy.
func (s *Store) ValidateTerminalNode(ctx context.Context, leaf *x509.Certificate) (string, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	node, e := enrollment.LockIdentity(ctx, tx, leaf)
	if e != nil {
		return "", e
	}
	return node, tx.Commit()
}

// RefusedNodeCertificates returns fingerprints of unexpired node certificates
// that are permanently refused (see enrollment.RefusedCertificateFingerprints).
// Relay endpoints use it to refuse such certificates before taking a slot.
func (s *Store) RefusedNodeCertificates(ctx context.Context) ([][32]byte, bool, error) {
	return enrollment.RefusedCertificateFingerprints(ctx, s.db)
}
