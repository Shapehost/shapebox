// Package auth provides browser identity and project-scoped reads. HTTP callers
// must additionally enforce origin, CSRF and transport policy.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ccycv/agents-cloud/internal/audit"
	"github.com/ccycv/agents-cloud/internal/operations"
	"golang.org/x/crypto/argon2"
)

var ErrInvalidInput = errors.New("invalid authentication input")
var ErrUnauthorized = errors.New("authentication failed")
var ErrNotFound = errors.New("resource not found")
var ErrBootstrapUnavailable = errors.New("bootstrap unavailable")
var ErrBusy = errors.New("authentication capacity exhausted")

// ErrAuthenticationStrength refuses a login whose authentication method or
// strength the configured authentication_policy does not accept (INS-02).
var ErrAuthenticationStrength = errors.New("authentication strength insufficient")

const sessionLifetime = 12 * time.Hour
const bootstrapLock int64 = 4703805602101185877
const passwordPrefix = "$argon2id$v=19$m=19456,t=2,p=1$"

type Service struct {
	db  *sql.DB
	kdf chan struct{}
}
type User struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	PlatformAdmin bool   `json:"platform_admin"`
}
type Principal struct {
	User      User      `json:"user"`
	SessionID string    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
}
type LoginResult struct {
	SessionToken string    `json:"-"`
	SessionID    string    `json:"-"`
	CSRFToken    string    `json:"csrf_token"`
	User         User      `json:"user"`
	ExpiresAt    time.Time `json:"expires_at"`
}
type Project struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

func NewService(db *sql.DB) *Service { return &Service{db: db, kdf: make(chan struct{}, 2)} }

// Database returns the service's pool. The HTTP layer charges the shared
// request-rate budgets (internal/sharedlimit) on the same database.
func (s *Service) Database() *sql.DB { return s.db }
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func identifier() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func tokenBytes(raw string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	return b, err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == raw
}
func tokenHash(kind, raw string) ([]byte, error) {
	b, ok := tokenBytes(raw)
	if !ok {
		return nil, ErrUnauthorized
	}
	h := sha256.New()
	h.Write([]byte("agents-cloud/" + kind + "/v1\x00"))
	h.Write(b)
	return h.Sum(nil), nil
}

// CSRF derives no token for malformed sessions. Authenticate before returning it.
func CSRF(raw string) string {
	b, ok := tokenBytes(raw)
	if !ok {
		return ""
	}
	h := hmac.New(sha256.New, b)
	h.Write([]byte("agents-cloud/csrf/v1"))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
func ValidateCSRF(raw, supplied string) bool {
	expected := CSRF(raw)
	return expected != "" && len(supplied) == len(expected) && subtle.ConstantTimeCompare([]byte(expected), []byte(supplied)) == 1
}
func emailAddress(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) > 254 || !utf8.ValidString(s) {
		return "", false
	}
	a, e := mail.ParseAddress(s)
	return s, e == nil && a.Address == s && !strings.ContainsAny(s, "\r\n")
}
func validPassword(s string) bool {
	return utf8.ValidString(s) && len(s) >= 12 && len(s) <= 1024 && !strings.ContainsRune(s, 0)
}
func (s *Service) derive(ctx context.Context, password string, salt []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case s.kdf <- struct{}{}:
		defer func() { <-s.kdf }()
	default:
		return nil, ErrBusy
	}
	key := argon2.IDKey([]byte(password), salt, 2, 19456, 1, 32)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return key, nil
}
func (s *Service) hashPassword(ctx context.Context, password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := s.derive(ctx, password, salt)
	if err != nil {
		return "", err
	}
	return passwordPrefix + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key), nil
}
func (s *Service) verifyPassword(ctx context.Context, password, encoded string) (bool, error) {
	if !strings.HasPrefix(encoded, passwordPrefix) || len(encoded) > 160 {
		return false, ErrUnauthorized
	}
	parts := strings.Split(strings.TrimPrefix(encoded, passwordPrefix), "$")
	if len(parts) != 2 {
		return false, ErrUnauthorized
	}
	salt, e := base64.RawStdEncoding.DecodeString(parts[0])
	if e != nil || len(salt) != 16 {
		return false, ErrUnauthorized
	}
	expected, e := base64.RawStdEncoding.DecodeString(parts[1])
	if e != nil || len(expected) != 32 {
		return false, ErrUnauthorized
	}
	key, e := s.derive(ctx, password, salt)
	if e != nil {
		return false, e
	}
	return subtle.ConstantTimeCompare(key, expected) == 1, nil
}

// IssueBootstrap is local-only. The caller must durably create its protected
// token file first. Same-token retries preserve expiry, including after ambiguity.
func (s *Service) IssueBootstrap(ctx context.Context, raw string, ttl time.Duration) error {
	hash, err := tokenHash("bootstrap", raw)
	if err != nil || ttl < time.Minute || ttl > time.Hour {
		return ErrInvalidInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", bootstrapLock); err != nil {
		return err
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM auth_users WHERE platform_admin)").Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrBootstrapUnavailable
	}
	var prior []byte
	var consumed, expired bool
	var locked bool
	err = tx.QueryRowContext(ctx, "SELECT singleton FROM auth_bootstrap WHERE singleton=true FOR UPDATE").Scan(&locked)
	if err == nil {
		err = tx.QueryRowContext(ctx, "SELECT token_hash,consumed_at IS NOT NULL,expires_at<=clock_timestamp() FROM auth_bootstrap WHERE singleton=true").Scan(&prior, &consumed, &expired)
	}
	if err == nil {
		if consumed || expired || !hmac.Equal(prior, hash) {
			return ErrBootstrapUnavailable
		}
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO auth_bootstrap(singleton,token_hash,expires_at) VALUES(true,$1,clock_timestamp()+($2*interval '1 second'))", hash, int64(ttl/time.Second))
	if err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Service) newSession(ctx context.Context, tx *sql.Tx, user User) (LoginResult, error) {
	return s.newSessionAt(ctx, tx, user, time.Time{})
}

// newSessionAt records authenticatedAt (never later than now) as the session's
// created_at, which max_auth_age step-up compares against. The zero time keeps
// created_at at the database clock, as for every session before INS-02.
func (s *Service) newSessionAt(ctx context.Context, tx *sql.Tx, user User, authenticatedAt time.Time) (LoginResult, error) {
	token, err := GenerateToken()
	if err != nil {
		return LoginResult{}, err
	}
	id, err := identifier()
	if err != nil {
		return LoginResult{}, err
	}
	hash, _ := tokenHash("session", token)
	result := LoginResult{SessionToken: token, SessionID: id, CSRFToken: CSRF(token), User: user}
	// The caller holds the user row exclusively (or just inserted it).
	if _, err = tx.ExecContext(ctx, "DELETE FROM auth_sessions WHERE user_id=$1 AND (revoked_at IS NOT NULL OR expires_at<=clock_timestamp())", user.ID); err != nil {
		return LoginResult{}, err
	}
	// Keep at most nine existing sessions, then insert the newest tenth.
	if _, err = tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE id IN (SELECT id FROM auth_sessions WHERE user_id=$1 ORDER BY created_at DESC,id DESC OFFSET 9)`, user.ID); err != nil {
		return LoginResult{}, err
	}
	if !authenticatedAt.IsZero() {
		err = tx.QueryRowContext(ctx, "INSERT INTO auth_sessions(id,user_id,token_hash,expires_at,created_at) VALUES($1,$2,$3,clock_timestamp()+($4*interval '1 second'),LEAST(clock_timestamp(),$5::timestamptz)) RETURNING expires_at", id, user.ID, hash, int64(sessionLifetime/time.Second), authenticatedAt.UTC()).Scan(&result.ExpiresAt)
		return result, err
	}
	err = tx.QueryRowContext(ctx, "INSERT INTO auth_sessions(id,user_id,token_hash,expires_at) VALUES($1,$2,$3,clock_timestamp()+($4*interval '1 second')) RETURNING expires_at", id, user.ID, hash, int64(sessionLifetime/time.Second)).Scan(&result.ExpiresAt)
	return result, err
}
func (s *Service) RedeemBootstrap(ctx context.Context, token, email, password, projectName string) (LoginResult, error) {
	address, ok := emailAddress(email)
	hash, err := tokenHash("bootstrap", token)
	if !ok || err != nil || !validPassword(password) || len(strings.TrimSpace(projectName)) == 0 || len(projectName) > 128 || !utf8.ValidString(projectName) || strings.ContainsRune(projectName, 0) {
		return LoginResult{}, ErrInvalidInput
	}
	// Reject unknown bootstrap tokens before the expensive password derivation.
	var valid bool
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM auth_bootstrap WHERE singleton=true AND token_hash=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp())", hash).Scan(&valid)
	if err != nil {
		return LoginResult{}, err
	}
	if !valid {
		return LoginResult{}, ErrBootstrapUnavailable
	}
	encoded, err := s.hashPassword(ctx, password)
	if err != nil {
		return LoginResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginResult{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", bootstrapLock); err != nil {
		return LoginResult{}, err
	}
	var locked bool
	if err = tx.QueryRowContext(ctx, "SELECT singleton FROM auth_bootstrap WHERE singleton=true FOR UPDATE").Scan(&locked); errors.Is(err, sql.ErrNoRows) {
		return LoginResult{}, ErrBootstrapUnavailable
	}
	if err != nil {
		return LoginResult{}, err
	}
	// Clock is evaluated after acquiring the lock, so waiters cannot redeem expiry.
	var consumed bool
	err = tx.QueryRowContext(ctx, `UPDATE auth_bootstrap SET consumed_at=clock_timestamp() WHERE singleton=true AND token_hash=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp() AND NOT EXISTS(SELECT 1 FROM auth_users WHERE platform_admin) RETURNING singleton`, hash).Scan(&consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return LoginResult{}, ErrBootstrapUnavailable
	}
	if err != nil {
		return LoginResult{}, err
	}
	userID, err := identifier()
	if err != nil {
		return LoginResult{}, err
	}
	projectID, err := identifier()
	if err != nil {
		return LoginResult{}, err
	}
	user := User{ID: userID, Email: address, PlatformAdmin: true}
	if _, err = tx.ExecContext(ctx, "INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES($1,$2,$3,true)", userID, address, encoded); err != nil {
		return LoginResult{}, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO projects(id,name) VALUES($1,$2)", projectID, strings.TrimSpace(projectName)); err != nil {
		return LoginResult{}, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')", projectID, userID); err != nil {
		return LoginResult{}, err
	}
	result, err := s.newSession(ctx, tx, user)
	if err != nil {
		return LoginResult{}, err
	}
	if err = audit.RecordAndCommit(ctx, tx, loginEvent(user, audit.AuthnBootstrap, result.SessionID)); err != nil {
		return LoginResult{}, err
	}
	return result, nil
}

// loginEvent is auth.login (SEC-07): the session row is pruned at a later
// login, the event is not. It names the session, never its token.
func loginEvent(user User, method audit.AuthnMethod, session string) audit.Event {
	e := audit.User(user.ID, "auth.login", audit.OutcomeSucceeded).Authn(method, session).Target("", session)
	e.PlatformAdmin = user.PlatformAdmin
	return e
}
func (s *Service) Login(ctx context.Context, email, password string) (LoginResult, error) {
	return s.LoginWith(ctx, email, password, PasswordLoginOptions{})
}

// PasswordLoginOptions carry the authentication_policy decision for local
// password login. The zero value is the unrestricted login of Login.
type PasswordLoginOptions struct {
	// RefusePlatformAdmin refuses, after the password is verified, a login
	// whose account is a platform administrator (ErrAuthenticationStrength).
	RefusePlatformAdmin bool
}

func (s *Service) LoginWith(ctx context.Context, email, password string, o PasswordLoginOptions) (LoginResult, error) {
	address, ok := emailAddress(email)
	if !ok || len(password) > 1024 || !utf8.ValidString(password) {
		return LoginResult{}, ErrUnauthorized
	}
	var user User
	var encoded string
	err := s.db.QueryRowContext(ctx, "SELECT id,email,platform_admin,password_hash FROM auth_users WHERE email=$1 AND disabled_at IS NULL", address).Scan(&user.ID, &user.Email, &user.PlatformAdmin, &encoded)
	if errors.Is(err, sql.ErrNoRows) {
		_, deriveErr := s.derive(ctx, password, make([]byte, 16))
		if deriveErr != nil {
			return LoginResult{}, deriveErr
		}
		return LoginResult{}, ErrUnauthorized
	}
	if err != nil {
		return LoginResult{}, err
	}
	matched, err := s.verifyPassword(ctx, password, encoded)
	if err != nil {
		return LoginResult{}, err
	}
	if !matched {
		return LoginResult{}, ErrUnauthorized
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginResult{}, err
	}
	defer tx.Rollback()
	var current string
	err = tx.QueryRowContext(ctx, "SELECT password_hash,email,platform_admin FROM auth_users WHERE id=$1 AND disabled_at IS NULL FOR UPDATE", user.ID).Scan(&current, &user.Email, &user.PlatformAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return LoginResult{}, ErrUnauthorized
	}
	if err != nil {
		return LoginResult{}, err
	}
	if current != encoded {
		return LoginResult{}, ErrUnauthorized
	}
	if o.RefusePlatformAdmin && user.PlatformAdmin {
		return LoginResult{}, ErrAuthenticationStrength
	}
	result, err := s.newSession(ctx, tx, user)
	if err != nil {
		return LoginResult{}, err
	}
	if err = audit.RecordAndCommit(ctx, tx, loginEvent(user, audit.AuthnPassword, result.SessionID)); err != nil {
		return LoginResult{}, err
	}
	return result, nil
}
func (s *Service) Authenticate(ctx context.Context, raw string) (Principal, error) {
	hash, err := tokenHash("session", raw)
	if err != nil {
		return Principal{}, ErrUnauthorized
	}
	var p Principal
	err = s.db.QueryRowContext(ctx, `SELECT u.id,u.email,u.platform_admin,s.id,s.expires_at FROM auth_sessions s JOIN auth_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL`, hash).Scan(&p.User.ID, &p.User.Email, &p.User.PlatformAdmin, &p.SessionID, &p.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Principal{}, ErrUnauthorized
	}
	return p, err
}

// FreshSession reports whether the live session's authentication time
// (created_at) lies within maxAge of the database clock. It backs the optional
// max_auth_age step-up for sensitive actions.
func (s *Service) FreshSession(ctx context.Context, sessionID string, maxAge time.Duration) (bool, error) {
	if sessionID == "" || maxAge <= 0 {
		return false, ErrUnauthorized
	}
	var fresh bool
	err := s.db.QueryRowContext(ctx, `SELECT created_at>clock_timestamp()-make_interval(secs=>$2::bigint) FROM auth_sessions WHERE id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()`, sessionID, int64(maxAge/time.Second)).Scan(&fresh)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrUnauthorized
	}
	return fresh, err
}
func (s *Service) Logout(ctx context.Context, raw string) error {
	hash, err := tokenHash("session", raw)
	if err != nil {
		return ErrUnauthorized
	}
	// SEC-07: a transaction, so the first revocation and auth.logout commit
	// together. Logging out a revoked or unknown session changes nothing and
	// records nothing, as before.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id, user string
	err = tx.QueryRowContext(ctx, "UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE token_hash=$1 AND revoked_at IS NULL RETURNING id,user_id", hash).Scan(&id, &user)
	if errors.Is(err, sql.ErrNoRows) {
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	return audit.RecordAndCommit(ctx, tx, audit.User(user, "auth.logout", audit.OutcomeSucceeded).Authn(audit.AuthnSession, id).Target("", id))
}
func (s *Service) Projects(ctx context.Context, raw string) ([]Project, error) {
	if _, err := s.Authenticate(ctx, raw); err != nil {
		return nil, err
	}
	hash, _ := tokenHash("session", raw)
	rows, err := s.db.QueryContext(ctx, `SELECT p.id,p.name,m.role FROM projects p JOIN project_memberships m ON m.project_id=p.id JOIN auth_users u ON u.id=m.user_id JOIN auth_sessions s ON s.user_id=u.id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL ORDER BY p.id`, hash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	projects := []Project{}
	for rows.Next() {
		var p Project
		if err = rows.Scan(&p.ID, &p.Name, &p.Role); err != nil {
			return nil, err
		}
		projects = append(projects, p)
	}
	return projects, rows.Err()
}
func (s *Service) GetOperation(ctx context.Context, raw, projectID, operationID string) (operations.Operation, error) {
	if len(projectID) == 0 || len(projectID) > 128 || len(operationID) == 0 || len(operationID) > 128 {
		return operations.Operation{}, ErrNotFound
	}
	if _, err := s.Authenticate(ctx, raw); err != nil {
		return operations.Operation{}, err
	}
	hash, _ := tokenHash("session", raw)
	var op operations.Operation
	var desired, observed []byte
	err := s.db.QueryRowContext(ctx, `SELECT o.id,o.project_id,o.action,o.desired_state,o.observed_state,o.status,o.created_at,o.revision FROM operations o JOIN projects p ON p.id=o.project_id JOIN project_memberships m ON m.project_id=p.id JOIN auth_users u ON u.id=m.user_id JOIN auth_sessions s ON s.user_id=u.id WHERE o.id=$1 AND p.id=$2 AND s.token_hash=$3 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL`, operationID, projectID, hash).Scan(&op.ID, &op.ProjectID, &op.Action, &desired, &observed, &op.Status, &op.CreatedAt, &op.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return operations.Operation{}, ErrNotFound
	}
	op.DesiredState = desired
	op.ObservedState = observed
	return op, err
}

// RenewBootstrap is an explicit local recovery action for an expired, unconsumed
// token whose protected file still exists. It never changes the token identity.
func (s *Service) RenewBootstrap(ctx context.Context, raw string, ttl time.Duration) error {
	hash, err := tokenHash("bootstrap", raw)
	if err != nil || ttl < time.Minute || ttl > time.Hour {
		return ErrInvalidInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", bootstrapLock); err != nil {
		return err
	}
	var locked bool
	err = tx.QueryRowContext(ctx, "SELECT singleton FROM auth_bootstrap WHERE singleton=true FOR UPDATE").Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrBootstrapUnavailable
	}
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE auth_bootstrap SET expires_at=clock_timestamp()+($2*interval '1 second') WHERE singleton=true AND token_hash=$1 AND consumed_at IS NULL AND expires_at<=clock_timestamp() AND NOT EXISTS(SELECT 1 FROM auth_users WHERE platform_admin)`, hash, int64(ttl/time.Second))
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrBootstrapUnavailable
	}
	return tx.Commit()
}
