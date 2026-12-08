package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/audit"
)

// PasswordChangeResult is a non-secret audit receipt, not a replacement session.
// An ambiguous commit must be resolved by testing login; these operations do not
// claim idempotency or return the previous receipt on retry.
type PasswordChangeResult struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Method    string    `json:"method"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Service) ChangePassword(ctx context.Context, sessionToken, currentPassword, newPassword string) (PasswordChangeResult, error) {
	if !validPassword(newPassword) || currentPassword == newPassword {
		return PasswordChangeResult{}, ErrInvalidInput
	}
	if len(currentPassword) > 1024 || !utf8.ValidString(currentPassword) {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	hash, err := tokenHash("session", sessionToken)
	if err != nil {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	var userID, encoded string
	err = s.db.QueryRowContext(ctx, `SELECT u.id,u.password_hash FROM auth_users u JOIN auth_sessions s ON s.user_id=u.id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL`, hash).Scan(&userID, &encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	if err != nil {
		return PasswordChangeResult{}, err
	}
	matched, err := s.verifyPassword(ctx, currentPassword, encoded)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	if !matched {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	replacement, err := s.hashPassword(ctx, newPassword)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	defer tx.Rollback()
	var current string
	err = tx.QueryRowContext(ctx, `SELECT password_hash FROM auth_users WHERE id=$1 AND disabled_at IS NULL FOR UPDATE`, userID).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	if err != nil {
		return PasswordChangeResult{}, err
	}
	if current != encoded {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	// Lock the exact session after the user, like Login's user-first serialization.
	// Re-evaluate expiry after the lock so waiting on logout cannot revive authority.
	var sessionID string
	err = tx.QueryRowContext(ctx, `SELECT id FROM auth_sessions WHERE token_hash=$1 AND user_id=$2 FOR UPDATE`, hash, userID).Scan(&sessionID)
	if errors.Is(err, sql.ErrNoRows) {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	if err != nil {
		return PasswordChangeResult{}, err
	}
	var live bool
	err = tx.QueryRowContext(ctx, `SELECT revoked_at IS NULL AND expires_at>clock_timestamp() FROM auth_sessions WHERE id=$1`, sessionID).Scan(&live)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	if !live {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	return commitPasswordChange(ctx, tx, userID, replacement, "self_service", sessionID)
}

// RecoverLocalAdministrator is for the protected local administrator command
// only. It never provisions, enables, or promotes an account.
func (s *Service) RecoverLocalAdministrator(ctx context.Context, email, newPassword string) (PasswordChangeResult, error) {
	address, ok := emailAddress(email)
	if !ok || !validPassword(newPassword) {
		return PasswordChangeResult{}, ErrInvalidInput
	}
	// Reject ineligible accounts before spending KDF capacity, then recheck locked.
	var userID string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM auth_users WHERE email=$1 AND platform_admin AND disabled_at IS NULL`, address).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	if err != nil {
		return PasswordChangeResult{}, err
	}
	replacement, err := s.hashPassword(ctx, newPassword)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	defer tx.Rollback()
	var locked string
	err = tx.QueryRowContext(ctx, `SELECT id FROM auth_users WHERE id=$1 AND email=$2 AND platform_admin AND disabled_at IS NULL FOR UPDATE`, userID, address).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return PasswordChangeResult{}, ErrUnauthorized
	}
	if err != nil {
		return PasswordChangeResult{}, err
	}
	// The local recovery is a host CLI writer; its auth.password.recover_local
	// event waits for the CLI's MAC secret (audit design §4.1, Q1).
	return commitPasswordChange(ctx, tx, userID, replacement, "local_administrator", "")
}

// commitPasswordChange replaces the hash, revokes every session of the user
// and writes the durable change row. A self-service change (session is the
// authorizing auth session) records auth.password.change and
// auth.session.revoke_all (SEC-07) as the last step of its transaction, after
// the user and session locks; a refused change returned before this and
// records nothing.
func commitPasswordChange(ctx context.Context, tx *sql.Tx, userID, encoded, method, session string) (PasswordChangeResult, error) {
	id, err := identifier()
	if err != nil {
		return PasswordChangeResult{}, err
	}
	result := PasswordChangeResult{ID: id, UserID: userID, Method: method}
	if _, err = tx.ExecContext(ctx, `UPDATE auth_users SET password_hash=$2 WHERE id=$1`, userID, encoded); err != nil {
		return PasswordChangeResult{}, err
	}
	revoked, err := tx.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	sessions, err := revoked.RowsAffected()
	if err != nil {
		return PasswordChangeResult{}, err
	}
	if err = tx.QueryRowContext(ctx, `INSERT INTO auth_password_changes(id,user_id,method) VALUES($1,$2,$3) RETURNING created_at`, id, userID, method).Scan(&result.CreatedAt); err != nil {
		return PasswordChangeResult{}, err
	}
	if method != "self_service" {
		err = tx.Commit()
	} else {
		err = audit.RecordAndCommit(ctx, tx,
			audit.User(userID, "auth.password.change", audit.OutcomeSucceeded).Authn(audit.AuthnSession, session).Target("", userID).With("password_change_id", id),
			audit.User(userID, "auth.session.revoke_all", audit.OutcomeSucceeded).Authn(audit.AuthnSession, session).Target("", userID).With("sessions_revoked", sessions))
	}
	if err != nil {
		return PasswordChangeResult{}, err
	}
	result.CreatedAt = result.CreatedAt.UTC()
	return result, nil
}
