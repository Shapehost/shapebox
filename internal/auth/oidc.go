package auth

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/audit"
)

const oidcFlowLock int64 = 4703805602101185878

var oidcProviderKey = regexp.MustCompile(`^[0-9a-f]{64}$`)
var oidcVerifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func validOIDCIdentity(issuer, subject string) bool {
	if len(issuer) == 0 || len(issuer) > 2048 || len(subject) == 0 || len(subject) > 255 || !utf8.ValidString(subject) || !utf8.ValidString(issuer) {
		return false
	}
	u, e := url.Parse(issuer)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != issuer {
		return false
	}
	for _, v := range issuer + subject {
		if unicode.IsControl(v) {
			return false
		}
	}
	return true
}

// BindOIDC is a trusted local operator action. Email locates an existing account;
// no provider email claim is used for linking and no account is created.
func (s *Service) BindOIDC(ctx context.Context, issuer, subject, email string) error {
	address, ok := emailAddress(email)
	if !ok || !validOIDCIdentity(issuer, subject) {
		return ErrInvalidInput
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var user string
	e = tx.QueryRowContext(ctx, `SELECT id FROM auth_users WHERE email=$1 AND disabled_at IS NULL FOR UPDATE`, address).Scan(&user)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	if e != nil {
		return e
	}
	result, e := tx.ExecContext(ctx, `INSERT INTO auth_oidc_identities(issuer,subject,user_id) VALUES($1,$2,$3) ON CONFLICT(issuer,subject) DO NOTHING`, issuer, subject, user)
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return e
	}
	var mapped string
	if e = tx.QueryRowContext(ctx, `SELECT user_id FROM auth_oidc_identities WHERE issuer=$1 AND subject=$2 FOR UPDATE`, issuer, subject).Scan(&mapped); e != nil {
		return e
	}
	if mapped != user {
		return ErrUnauthorized
	}
	if n == 1 {
		if _, e = oidcAudit(ctx, tx, user, "bind", issuer, subject); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func (s *Service) UnbindOIDC(ctx context.Context, issuer, subject string) error {
	if !validOIDCIdentity(issuer, subject) {
		return ErrInvalidInput
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	user, e := lockOIDCUser(ctx, tx, issuer, subject, false)
	if errors.Is(e, ErrUnauthorized) {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM auth_oidc_identities WHERE issuer=$1 AND subject=$2)`, issuer, subject).Scan(&exists); err != nil {
			return err
		}
		// Exact retries after completed removal do not repeat audit or session work.
		// A concurrently rebound mapping is not treated as absent.
		if !exists {
			return tx.Commit()
		}
	}
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `DELETE FROM auth_oidc_identities WHERE issuer=$1 AND subject=$2 AND user_id=$3`, issuer, subject, user.ID); e != nil {
		return e
	}
	revoked, e := tx.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL`, user.ID)
	if e != nil {
		return e
	}
	sessions, e := revoked.RowsAffected()
	if e != nil {
		return e
	}
	change, e := oidcAudit(ctx, tx, user.ID, "unbind", issuer, subject)
	if e != nil {
		return e
	}
	// SEC-07: the removal and its session revocation are recorded as the
	// last step, after the user and mapping locks, by the host CLI actor. The
	// event names the auth_oidc_changes row, never the issuer or subject. The
	// replay after a completed removal returned above and records nothing.
	return audit.RecordAndCommit(ctx, tx,
		audit.OperatorCLI("auth.oidc.unbind", audit.OutcomeSucceeded).Target("", user.ID).With("change_id", change),
		audit.OperatorCLI("auth.session.revoke_all", audit.OutcomeSucceeded).Target("", user.ID).With("sessions_revoked", sessions))
}

// LoginOIDC accepts only a subject already authenticated by the configured
// provider verifier. It does not validate remote tokens itself.
func (s *Service) LoginOIDC(ctx context.Context, issuer, subject string) (LoginResult, error) {
	return s.LoginOIDCWith(ctx, issuer, subject, OIDCLoginOptions{})
}

// OIDCLoginOptions carry the authentication_policy decision for one verified
// OIDC login. The zero value is the unrestricted login of LoginOIDC.
type OIDCLoginOptions struct {
	// RefusePlatformAdmin refuses the login (ErrAuthenticationStrength) when
	// the mapped account is a platform administrator: the token failed the
	// stricter platform_admin requirement.
	RefusePlatformAdmin bool
	// AuthenticatedAt is the token's auth_time; when set it becomes the
	// session's created_at (capped at now) for max_auth_age step-up.
	AuthenticatedAt time.Time
}

func (s *Service) LoginOIDCWith(ctx context.Context, issuer, subject string, o OIDCLoginOptions) (LoginResult, error) {
	if !validOIDCIdentity(issuer, subject) {
		return LoginResult{}, ErrUnauthorized
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return LoginResult{}, e
	}
	defer tx.Rollback()
	user, e := lockOIDCUser(ctx, tx, issuer, subject, true)
	if e != nil {
		return LoginResult{}, e
	}
	if o.RefusePlatformAdmin && user.PlatformAdmin {
		return LoginResult{}, ErrAuthenticationStrength
	}
	result, e := s.newSessionAt(ctx, tx, user, o.AuthenticatedAt)
	if e != nil {
		return LoginResult{}, e
	}
	if e = audit.RecordAndCommit(ctx, tx, loginEvent(user, audit.AuthnOIDC, result.SessionID)); e != nil {
		return LoginResult{}, e
	}
	return result, nil
}
func lockOIDCUser(ctx context.Context, tx *sql.Tx, issuer, subject string, enabled bool) (User, error) {
	var user User
	var id string
	e := tx.QueryRowContext(ctx, `SELECT user_id FROM auth_oidc_identities WHERE issuer=$1 AND subject=$2`, issuer, subject).Scan(&id)
	if errors.Is(e, sql.ErrNoRows) {
		return user, ErrUnauthorized
	}
	if e != nil {
		return user, e
	}
	var disabled bool
	e = tx.QueryRowContext(ctx, `SELECT id,email,platform_admin,disabled_at IS NOT NULL FROM auth_users WHERE id=$1 FOR UPDATE`, id).Scan(&user.ID, &user.Email, &user.PlatformAdmin, &disabled)
	if errors.Is(e, sql.ErrNoRows) {
		return user, ErrUnauthorized
	}
	if e != nil {
		return user, e
	}
	if enabled && disabled {
		return user, ErrUnauthorized
	}
	var mapped string
	e = tx.QueryRowContext(ctx, `SELECT user_id FROM auth_oidc_identities WHERE issuer=$1 AND subject=$2 FOR UPDATE`, issuer, subject).Scan(&mapped)
	if errors.Is(e, sql.ErrNoRows) || e == nil && mapped != id {
		return User{}, ErrUnauthorized
	}
	return user, e
}
func oidcAudit(ctx context.Context, tx *sql.Tx, user, action, issuer, subject string) (string, error) {
	id, e := identifier()
	if e != nil {
		return "", e
	}
	// Subject/issuer are mapping metadata, not bearer credentials. No flow tokens,
	// authorization codes, verifier, ID token, or access token enter the audit.
	_, e = tx.ExecContext(ctx, `INSERT INTO auth_oidc_changes(id,user_id,action,issuer,subject) VALUES($1,$2,$3,$4,$5)`, id, user, action, issuer, subject)
	return id, e
}

func (s *Service) CreateOIDCFlow(ctx context.Context, providerKey, state, browser, nonce, verifier string) error {
	sh, e := tokenHash("oidc-state", state)
	if e != nil {
		return ErrInvalidInput
	}
	bh, e := tokenHash("oidc-browser", browser)
	if e != nil {
		return ErrInvalidInput
	}
	if _, ok := tokenBytes(nonce); !ok || !oidcProviderKey.MatchString(providerKey) || !oidcVerifier.MatchString(verifier) {
		return ErrInvalidInput
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, oidcFlowLock); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `DELETE FROM auth_oidc_flows WHERE expires_at<=clock_timestamp()`); e != nil {
		return e
	}
	var count int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM auth_oidc_flows`).Scan(&count); e != nil {
		return e
	}
	if count >= 1024 {
		return ErrBusy
	}
	r, e := tx.ExecContext(ctx, `INSERT INTO auth_oidc_flows(provider_key,state_hash,browser_hash,nonce,verifier,expires_at) VALUES($1,$2,$3,$4,$5,clock_timestamp()+interval '5 minutes') ON CONFLICT DO NOTHING`, providerKey, sh, bh, nonce, verifier)
	if e != nil {
		return e
	}
	n, e := r.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrUnauthorized
	}
	return tx.Commit()
}
func (s *Service) ConsumeOIDCFlow(ctx context.Context, providerKey, state, browser string) (string, string, error) {
	sh, e := tokenHash("oidc-state", state)
	if e != nil {
		return "", "", ErrUnauthorized
	}
	bh, e := tokenHash("oidc-browser", browser)
	if e != nil || !oidcProviderKey.MatchString(providerKey) {
		return "", "", ErrUnauthorized
	}
	var nonce, verifier string
	// Lock first, then evaluate the database clock after any wait. Commit
	// consumption before returning to the remote exchange. Wrong browser/provider
	// attempts do not destroy another browser's outstanding flow.
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return "", "", e
	}
	defer tx.Rollback()
	var locked []byte
	e = tx.QueryRowContext(ctx, `SELECT state_hash FROM auth_oidc_flows WHERE provider_key=$1 AND state_hash=$2 AND browser_hash=$3 FOR UPDATE`, providerKey, sh, bh).Scan(&locked)
	if errors.Is(e, sql.ErrNoRows) {
		return "", "", ErrUnauthorized
	}
	if e != nil {
		return "", "", e
	}
	e = tx.QueryRowContext(ctx, `DELETE FROM auth_oidc_flows WHERE provider_key=$1 AND state_hash=$2 AND browser_hash=$3 AND expires_at>clock_timestamp() RETURNING nonce,verifier`, providerKey, sh, bh).Scan(&nonce, &verifier)
	if errors.Is(e, sql.ErrNoRows) {
		return "", "", ErrUnauthorized
	}
	if e != nil {
		return "", "", e
	}
	if _, ok := tokenBytes(nonce); !ok || !oidcVerifier.MatchString(verifier) || strings.ContainsRune(verifier, 0) {
		return "", "", ErrUnauthorized
	}
	if e = tx.Commit(); e != nil {
		return "", "", e
	}
	return nonce, verifier, nil
}
