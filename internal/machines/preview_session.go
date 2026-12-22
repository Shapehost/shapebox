package machines

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"net"
	"regexp"
	"strings"
	"time"
)

var previewLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validPreviewHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !previewLabel.MatchString(label) {
			return false
		}
	}
	return true
}

type PreviewTicket struct {
	Token        string    `json:"-"`
	RouteID      string    `json:"route_id"`
	ExpectedHost string    `json:"expected_host"`
	ExpiresAt    time.Time `json:"expires_at"`
}
type PreviewSession struct {
	ID           string    `json:"id"`
	Token        string    `json:"-"`
	RouteID      string    `json:"route_id"`
	ExpectedHost string    `json:"expected_host"`
	ExpiresAt    time.Time `json:"expires_at"`
	// UserID is the route's issuing user; the preview gateway classifies the
	// new session for request limits. It is never serialized.
	UserID string `json:"-"`
}
type PreviewAttachment struct {
	Identity  guestpreview.Identity `json:"identity"`
	ExpiresAt time.Time             `json:"expires_at"`
	// UserID is the route's issuing user; the gateway charges its per-user
	// stream share. It is set only by AttachPreview and never serialized.
	UserID string `json:"-"`
	// OpenGrant authorizes the node to open exactly this attachment. It is
	// signed inside the attach transaction (after the reboot fence check), so
	// no authorization refusal can follow the insert (SEC-60). It is set only
	// by AttachPreview and never serialized.
	OpenGrant executiongrant.Grant `json:"-"`
}

func previewTokenHash(token, purpose string) ([]byte, error) {
	b, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil || len(b) != 32 || len(token) != 43 || base64.RawURLEncoding.EncodeToString(b) != token {
		return nil, ErrInvalid
	}
	h := sha256.Sum256(append([]byte("agents-cloud/preview-"+purpose+"/v1\x00"), b...))
	return h[:], nil
}
func previewToken(purpose string) (string, []byte, error) {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", nil, e
	}
	t := base64.RawURLEncoding.EncodeToString(b[:])
	h, e := previewTokenHash(t, purpose)
	return t, h, e
}
func previewLeaseWindow(ctx context.Context, tx *sql.Tx, r PreviewRoute) (time.Time, time.Time, error) {
	var now, until time.Time
	e := tx.QueryRowContext(ctx, `SELECT statement_timestamp(),LEAST(statement_timestamp()+interval '30 seconds',s.expires_at,d.expires_at) FROM auth_sessions s JOIN preview_routes d ON d.id=$2 WHERE s.id=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND d.revoked_at IS NULL AND d.expires_at>clock_timestamp()`, r.AuthSessionID, r.ID).Scan(&now, &until)
	if errors.Is(e, sql.ErrNoRows) {
		e = ErrUnauthorized
	}
	return now.UTC(), until.UTC(), e
}
func (s *Store) IssuePreviewTicket(ctx context.Context, p auth.Principal, project, machine, id string) (PreviewTicket, error) {
	return s.issuePreviewTicket(ctx, p, project, machine, id, nil)
}

func (s *Store) issuePreviewTicket(ctx context.Context, p auth.Principal, project, machine, id string, proof *customerRouteProof) (PreviewTicket, error) {
	var out PreviewTicket
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, e := loadLivePreview(ctx, tx, p, project, machine, id, proof)
	if e != nil {
		return out, e
	}
	if r.Phase != "ready" || r.Result == nil {
		return out, ErrConflict
	}
	if e = execLock(ctx, tx, "preview-tickets"); e != nil {
		return out, e
	}
	if _, e = tx.ExecContext(ctx, `DELETE FROM preview_tickets WHERE token_hash IN(SELECT token_hash FROM preview_tickets WHERE expires_at<=clock_timestamp() ORDER BY expires_at LIMIT 256)`); e != nil {
		return out, e
	}
	var count, live int
	if e = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE preview_id=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp()) FROM preview_tickets`, id).Scan(&count, &live); e != nil {
		return out, e
	}
	if count >= 4096 || live >= 2 {
		return out, ErrQuotaExceeded
	}
	now, until, e := previewLeaseWindow(ctx, tx, r)
	if e != nil {
		return out, e
	}
	token, hash, e := previewToken("bootstrap")
	if e != nil {
		return out, e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO preview_tickets(token_hash,preview_id,issued_at,expires_at) VALUES($1,$2,$3,$4)`, hash, id, now, until)
	if e != nil {
		return out, e
	}
	out = PreviewTicket{token, id, r.ExpectedHost, until}
	return confirmedResult(out, commitReadyPreview(ctx, tx, r, until))
}

// ConsumePreviewTicket resolves the issuing principal internally. The separate
// preview origin must never receive or require the dashboard session cookie.
func (s *Store) ConsumePreviewTicket(ctx context.Context, token, host string) (PreviewSession, error) {
	return s.consumePreviewTicket(ctx, token, host, nil)
}

func previewBootstrapAuthority(ctx context.Context, tx *sql.Tx, token, host string, proof *customerRouteProof) (PreviewRoute, []byte, error) {
	hash, err := previewTokenHash(token, "bootstrap")
	if err != nil || !validPreviewHost(host) {
		return PreviewRoute{}, nil, ErrInvalid
	}
	var route string
	if err = tx.QueryRowContext(ctx, `SELECT preview_id FROM preview_tickets WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, hash).Scan(&route); err != nil {
		return PreviewRoute{}, nil, ErrUnauthorized
	}
	r, err := previewStoredAuthority(ctx, tx, route, host, proof)
	if err != nil {
		return PreviewRoute{}, nil, err
	}
	if r.Phase != "ready" || r.Result == nil {
		return PreviewRoute{}, nil, ErrConflict
	}
	// The route lock can wait behind a concurrent redemption.
	var live bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM preview_tickets WHERE token_hash=$1 AND preview_id=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp())`, hash, route).Scan(&live); err != nil {
		return PreviewRoute{}, nil, err
	}
	if !live {
		return PreviewRoute{}, nil, ErrUnauthorized
	}
	return r, hash, nil
}

func (s *Store) consumePreviewTicket(ctx context.Context, token, host string, proof *customerRouteProof) (PreviewSession, error) {
	var out PreviewSession
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, hash, e := previewBootstrapAuthority(ctx, tx, token, host, proof)
	if e != nil {
		return out, e
	}
	route := r.ID
	var count int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM preview_browser_sessions WHERE preview_id=$1`, route).Scan(&count); e != nil {
		return out, e
	}
	if count >= 64 {
		return out, ErrQuotaExceeded
	}
	sid, e := id()
	if e != nil {
		return out, e
	}
	now, _, e := previewLeaseWindow(ctx, tx, r)
	if e != nil {
		return out, e
	}
	sessionToken, sessionHash, e := previewToken("session")
	if e != nil {
		return out, e
	}
	var until time.Time
	e = tx.QueryRowContext(ctx, `INSERT INTO preview_browser_sessions(id,preview_id,token_hash,created_at,expires_at) SELECT $1,$2,$3,$4,LEAST($4::timestamptz+interval '10 minutes',s.expires_at,r.expires_at) FROM auth_sessions s JOIN preview_routes r ON r.id=$2 WHERE s.id=$5 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND r.revoked_at IS NULL AND r.expires_at>clock_timestamp() RETURNING expires_at`, sid, route, sessionHash, now, r.AuthSessionID).Scan(&until)
	if e != nil {
		return out, e
	}
	result, e := tx.ExecContext(ctx, `UPDATE preview_tickets SET consumed_at=clock_timestamp(),session_id=$2 WHERE token_hash=$1 AND preview_id=$3 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, hash, sid, route)
	if e != nil {
		return out, e
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return out, ErrConflict
	}
	out = PreviewSession{ID: sid, Token: sessionToken, RouteID: route, ExpectedHost: host, ExpiresAt: until.UTC(), UserID: r.UserID}
	return confirmedResult(out, commitReadyPreview(ctx, tx, r, until))
}

// Discovery may already have expired. The ready route, principal and
// issued credential must still be live when the transaction completes.
func commitReadyPreview(ctx context.Context, tx *sql.Tx, r PreviewRoute, until time.Time) error {
	start := time.Now()
	var now, deadline time.Time
	err := tx.QueryRowContext(ctx, `SELECT clock_timestamp(),LEAST(d.expires_at,s.expires_at,$3::timestamptz)
 FROM preview_routes d JOIN auth_sessions s ON s.id=d.auth_session_id
 WHERE d.id=$1 AND s.id=$2 AND d.phase='ready'
 AND s.revoked_at IS NULL AND d.revoked_at IS NULL`, r.ID, r.AuthSessionID, until).Scan(&now, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return commitPreviewBefore(ctx, tx, start, deadline.Sub(now))
}

func previewStoredAuthority(ctx context.Context, tx *sql.Tx, route, host string, proof *customerRouteProof) (PreviewRoute, error) {
	r, e := scanPreview(tx.QueryRowContext(ctx, `SELECT `+previewColumns+` FROM preview_routes WHERE id=$1 AND expected_host=$2`, route, host))
	if e != nil {
		return PreviewRoute{}, ErrUnauthorized
	}
	p := auth.Principal{User: auth.User{ID: r.UserID}, SessionID: r.AuthSessionID}
	locked, err := loadLivePreview(ctx, tx, p, r.Discovery.ProjectID, r.Discovery.MachineID, r.ID, proof)
	if err != nil {
		return PreviewRoute{}, err
	}
	if locked.ExpectedHost != host {
		return PreviewRoute{}, ErrUnauthorized
	}
	return locked, nil
}
func previewSessionAuthority(ctx context.Context, tx *sql.Tx, token, host string, proof *customerRouteProof) (PreviewRoute, string, time.Time, error) {
	var empty PreviewRoute
	if !validPreviewHost(host) {
		return empty, "", time.Time{}, ErrInvalid
	}
	hash, e := previewTokenHash(token, "session")
	if e != nil {
		return empty, "", time.Time{}, e
	}
	var route, sid string
	e = tx.QueryRowContext(ctx, `SELECT preview_id,id FROM preview_browser_sessions WHERE token_hash=$1`, hash).Scan(&route, &sid)
	if e != nil {
		return empty, "", time.Time{}, ErrUnauthorized
	}
	r, e := previewStoredAuthority(ctx, tx, route, host, proof)
	if e != nil {
		return empty, "", time.Time{}, e
	}
	var expiry time.Time
	e = tx.QueryRowContext(ctx, `SELECT expires_at FROM preview_browser_sessions WHERE id=$1 AND token_hash=$2 AND preview_id=$3 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE`, sid, hash, route).Scan(&expiry)
	if errors.Is(e, sql.ErrNoRows) {
		e = ErrUnauthorized
	}
	if e == nil && (r.Phase != "ready" || r.Result == nil) {
		e = ErrConflict
	}
	return r, sid, expiry.UTC(), e
}
func previewIdentity(r PreviewRoute, attachment string) guestpreview.Identity {
	return guestpreview.Identity{Runtime: r.Discovery.Runtime, Target: r.Discovery.Target, Epochs: r.Result.Epochs, RouteID: r.ID, AttachmentID: attachment}
}

// PreviewAdmit charges and reserves the caller's capacity for one attachment
// of the authenticated route owner (user, project) on the route's node. It
// must not block. A
// non-nil error refuses the attachment: AttachPreviewAdmitted returns it
// unchanged and inserts nothing. On success the returned release (non-nil)
// belongs to the caller once the attachment commits; on any later failure
// AttachPreviewAdmitted runs it.
type PreviewAdmit func(user, project, node string) (release func(), err error)

func (s *Store) AttachPreview(ctx context.Context, token, host string) (PreviewAttachment, error) {
	return s.AttachPreviewAdmitted(ctx, token, host, nil)
}

// AttachPreviewAdmitted creates one attachment for the browser session and
// signs its open grant. Every refusal that can happen before the node is
// contacted is decided inside this transaction before the row is inserted, so
// a refused request never consumes the route's retained attachments: the
// authorization checks the open grant needs (signer, reboot fence, a lease
// that is still valid) with authentication and the attachment bounds, then
// the admit decision (gateway request rate, stream capacity and the relay's
// pending-pairing reservation; SEC-10, SEC-60). Requests that fail
// authentication never reach admit.
func (s *Store) AttachPreviewAdmitted(ctx context.Context, token, host string, admit PreviewAdmit) (_ PreviewAttachment, err error) {
	return s.attachPreviewAdmitted(ctx, token, host, admit, nil)
}

func (s *Store) attachPreviewAdmitted(ctx context.Context, token, host string, admit PreviewAdmit, proof *customerRouteProof) (_ PreviewAttachment, err error) {
	var out PreviewAttachment
	if s.signer == nil {
		return out, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, sid, sessionExpiry, e := previewSessionAuthority(ctx, tx, token, host, proof)
	if e != nil {
		return out, e
	}
	var live, retained int
	e = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM preview_attachments a JOIN preview_routes r ON r.id=a.preview_id WHERE r.machine_id=$1 AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp()),(SELECT count(*) FROM preview_attachments WHERE preview_id=$2)`, r.Discovery.MachineID, r.ID).Scan(&live, &retained)
	if e != nil {
		return out, e
	}
	if live >= 4 || retained >= 1024 {
		return out, ErrQuotaExceeded
	}
	// The open grant's checks, formerly a separate AuthorizePreviewRequest
	// after the commit, are decided here, before admit and the insert. The
	// reboot fence was already applied, under the machine lock, by
	// previewSessionAuthority (previewLoad, execRuntime, rebootUnfenced).
	started := time.Now()
	now, until, e := previewLeaseWindow(ctx, tx, r)
	if e != nil {
		return out, e
	}
	if sessionExpiry.Before(until) {
		until = sessionExpiry
	}
	if !until.After(now) {
		return out, ErrConflict
	}
	if admit != nil {
		release, e := admit(r.UserID, r.Discovery.Runtime.ProjectID, r.Discovery.Runtime.NodeID)
		if e != nil {
			return out, e
		}
		if release == nil {
			// Contract breach: a nil release would panic on a later failure.
			return out, errors.New("preview admit returned no release")
		}
		defer func() {
			if err != nil {
				release()
			}
		}()
	}
	attachment, e := id()
	if e != nil {
		return out, e
	}
	identity := previewIdentity(r, attachment)
	raw, _ := json.Marshal(identity)
	_, e = tx.ExecContext(ctx, `INSERT INTO preview_attachments(id,preview_id,session_id,identity,created_at,leased_at,expires_at) VALUES($1,$2,$3,$4,$5,$5,$6)`, attachment, r.ID, sid, string(raw), now, until)
	if e != nil {
		return out, e
	}
	// Signed under the same machine lock as the fence check: a fence
	// committed after this attach is the same window as one committed after
	// the former separate authorization.
	g, e := s.signer.SignPreviewOpen(guestpreview.Open{Version: 1, Identity: identity, ExpiresAt: until}, now)
	if e != nil {
		return out, e
	}
	// SEC-07: attachments are deleted at detach; the event keeps the attach.
	// The preview browser session authenticated it, not an auth session.
	ev := audit.User(r.UserID, "preview.attach", audit.OutcomeSucceeded).Authn(audit.AuthnTicket, "").Target(r.Discovery.Runtime.ProjectID, r.Discovery.MachineID).With("preview_route_id", r.ID, "browser_session_id", sid, "attachment_id", attachment)
	e = audit.RecordAndCommit(ctx, tx, ev.WithCommitWindow(now, until))
	if errors.Is(e, audit.ErrCommitWindow) || e == nil && (time.Since(started) >= until.Sub(now) || ctx.Err() != nil) {
		e = ErrConflict
	}
	return s.confirmPreviewAttachment(ctx, token, host, PreviewAttachment{Identity: identity, ExpiresAt: until, UserID: r.UserID, OpenGrant: g}, e)
}
func (s *Store) CheckPreviewAttachment(ctx context.Context, token, host, attachment string) (PreviewAttachment, error) {
	return s.previewAttachment(ctx, token, host, attachment, false, nil)
}
func (s *Store) RenewPreviewAttachment(ctx context.Context, token, host, attachment string) (PreviewAttachment, error) {
	return s.previewAttachment(ctx, token, host, attachment, true, nil)
}
func loadPreviewAttachment(ctx context.Context, tx *sql.Tx, r PreviewRoute, sid, attachment string) (PreviewAttachment, error) {
	var out PreviewAttachment
	var raw []byte
	e := tx.QueryRowContext(ctx, `SELECT identity,expires_at FROM preview_attachments WHERE id=$1 AND preview_id=$2 AND session_id=$3 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE`, attachment, r.ID, sid).Scan(&raw, &out.ExpiresAt)
	if errors.Is(e, sql.ErrNoRows) {
		return out, ErrConflict
	}
	if e != nil {
		return out, e
	}
	if previewDecode(raw, &out.Identity) != nil || out.Identity != previewIdentity(r, attachment) {
		return PreviewAttachment{}, ErrConflict
	}
	out.ExpiresAt = out.ExpiresAt.UTC()
	return out, nil
}

func (s *Store) previewAttachment(ctx context.Context, token, host, attachment string, renew bool, proof *customerRouteProof) (PreviewAttachment, error) {
	var out PreviewAttachment
	if !commandID.MatchString(attachment) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	r, sid, sessionExpiry, e := previewSessionAuthority(ctx, tx, token, host, proof)
	if e != nil {
		return out, e
	}
	out, e = loadPreviewAttachment(ctx, tx, r, sid, attachment)
	if e != nil {
		return PreviewAttachment{}, e
	}
	if out.ExpiresAt.After(sessionExpiry) || out.ExpiresAt.After(r.ExpiresAt) {
		return PreviewAttachment{}, ErrConflict
	}
	if renew {
		now, until, e := previewLeaseWindow(ctx, tx, r)
		if e != nil {
			return PreviewAttachment{}, e
		}
		if sessionExpiry.Before(until) {
			until = sessionExpiry
		}
		result, e := tx.ExecContext(ctx, `UPDATE preview_attachments SET leased_at=$2,expires_at=$3 WHERE id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp() AND $3>expires_at`, attachment, now, until)
		if e != nil {
			return PreviewAttachment{}, e
		}
		n, _ := result.RowsAffected()
		if n != 1 {
			return PreviewAttachment{}, ErrConflict
		}
		out.ExpiresAt = until
	}
	return confirmedResult(out, commitReadyPreview(ctx, tx, r, out.ExpiresAt))
}

// DiscardPreviewAttachment deletes this browser session's attachment whose
// open request never reached a node (the relay refused it before writing; see
// previewrelay.Unsent). Nothing on any node refers to the attachment, so it
// needs no retained row and does not count toward the route's retained bound
// (SEC-60). A request that may have been written must be released instead.
func (s *Store) DiscardPreviewAttachment(ctx context.Context, token, host, attachment string) error {
	hash, e := previewTokenHash(token, "session")
	if e != nil || !validPreviewHost(host) || !commandID.MatchString(attachment) {
		return ErrInvalid
	}
	result, e := s.db.ExecContext(ctx, `DELETE FROM preview_attachments a USING preview_browser_sessions b,preview_routes r WHERE a.id=$1 AND a.session_id=b.id AND b.token_hash=$2 AND b.preview_id=r.id AND r.expected_host=$3`, attachment, hash, host)
	if e != nil {
		return e
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return ErrUnauthorized
	}
	return nil
}

// Release closes only this browser session's attachment and grants no fresh work.
func (s *Store) ReleasePreviewAttachment(ctx context.Context, token, host, attachment string) error {
	hash, e := previewTokenHash(token, "session")
	if e != nil || !validPreviewHost(host) || !commandID.MatchString(attachment) {
		return ErrInvalid
	}
	result, e := s.db.ExecContext(ctx, `UPDATE preview_attachments a SET revoked_at=COALESCE(a.revoked_at,clock_timestamp()) FROM preview_browser_sessions b,preview_routes r WHERE a.id=$1 AND a.session_id=b.id AND b.token_hash=$2 AND b.preview_id=r.id AND r.expected_host=$3`, attachment, hash, host)
	if e != nil {
		return e
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return ErrUnauthorized
	}
	return nil
}

// A missing commit acknowledgement can leave a live row even though the
// gateway never received an open grant. No node has seen this attachment.
// Keep the audit event, but try to free this exact slot independently of
// the request deadline. On rollback there is no row to discard.
func (s *Store) confirmPreviewAttachment(ctx context.Context, token, host string, a PreviewAttachment, err error) (PreviewAttachment, error) {
	if err == nil {
		return a, nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	_ = s.DiscardPreviewAttachment(cleanup, token, host, a.Identity.AttachmentID)
	return PreviewAttachment{}, err
}
