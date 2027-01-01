package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/audit"
)

var ErrProvisionConflict = errors.New("provisioning request conflicts with current state")

// ExpectedRole is optional for legacy callers. An explicit precondition must
// name a role or "absent", never silently disable the check with null or "".
type ExpectedRole string

func (r *ExpectedRole) UnmarshalJSON(data []byte) error {
	var role string
	if err := json.Unmarshal(data, &role); err != nil || role == "" {
		return ErrInvalidInput
	}
	*r = ExpectedRole(role)
	return nil
}

// ProvisionSpec contains only non-secret metadata. Passwords are separate,
// one-shot inputs and must never enter durable request or audit records.
type ProvisionSpec struct {
	Email        string       `json:"email,omitempty"`
	Name         string       `json:"name,omitempty"`
	OwnerID      string       `json:"owner_id,omitempty"`
	ProjectID    string       `json:"project_id,omitempty"`
	UserID       string       `json:"user_id,omitempty"`
	Role         string       `json:"role,omitempty"`
	ExpectedRole ExpectedRole `json:"expected_role,omitempty"`
}
type ProvisionReceipt struct {
	ID        string    `json:"id"`
	Action    string    `json:"action"`
	UserID    string    `json:"user_id,omitempty"`
	ProjectID string    `json:"project_id,omitempty"`
	Role      string    `json:"role,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func provisionID(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == s
}
func provisionRole(s string) bool {
	return s == "owner" || s == "admin" || s == "operator" || s == "viewer"
}
func validProvision(action string, p ProvisionSpec) bool {
	if p.ExpectedRole != "" {
		if action != "member.set" && action != "member.remove" {
			return false
		}
		if p.ExpectedRole != "absent" && !provisionRole(string(p.ExpectedRole)) {
			return false
		}
	}
	switch action {
	case "user.create":
		email, ok := emailAddress(p.Email)
		return ok && email == p.Email && p.Name == "" && p.OwnerID == "" && p.ProjectID == "" && p.UserID == "" && p.Role == ""
	case "project.create":
		return len(p.Name) > 0 && len(p.Name) <= 256 && utf8.ValidString(p.Name) && strings.TrimSpace(p.Name) == p.Name && strings.IndexFunc(p.Name, unicode.IsControl) < 0 && provisionID(p.OwnerID) && p.Email == "" && p.ProjectID == "" && p.UserID == "" && p.Role == ""
	case "user.disable":
		return provisionID(p.UserID) && p.Email == "" && p.Name == "" && p.OwnerID == "" && p.ProjectID == "" && p.Role == ""
	case "member.set", "member.remove":
		return provisionID(p.ProjectID) && provisionID(p.UserID) && p.Email == "" && p.Name == "" && p.OwnerID == "" && (action == "member.set" && provisionRole(p.Role) || action == "member.remove" && p.Role == "")
	}
	return false
}

type provisionAuthority struct {
	actor      string
	start, end time.Time
}

// Replay and inventory reads have no audit event. Sample database time again
// after any waits while the same user and session rows are still locked.
func (a provisionAuthority) checkRead(ctx context.Context, tx *sql.Tx) error {
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if now.Before(a.start) || !now.Before(a.end) {
		return ErrUnauthorized
	}
	return nil
}

// lockProvisionAdmin serializes admin mutations before locking the current user
// and exact session, matching the user-before-session password/logout ordering.
// Session validity is checked after waiting; authentication before the transaction
// is not sufficient authority for a mutation or replay.
func (s *Service) lockProvisionAdmin(ctx context.Context, tx *sql.Tx, token string) (provisionAuthority, error) {
	hash, e := tokenHash("session", token)
	if e != nil {
		return provisionAuthority{}, ErrUnauthorized
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(4703805602101185880)`); e != nil {
		return provisionAuthority{}, e
	}
	var user string
	e = tx.QueryRowContext(ctx, `SELECT u.id FROM auth_users u JOIN auth_sessions s ON s.user_id=u.id WHERE s.token_hash=$1 AND u.platform_admin AND u.disabled_at IS NULL FOR UPDATE OF u`, hash).Scan(&user)
	if errors.Is(e, sql.ErrNoRows) {
		return provisionAuthority{}, ErrUnauthorized
	}
	if e != nil {
		return provisionAuthority{}, e
	}
	var session string
	e = tx.QueryRowContext(ctx, `SELECT id FROM auth_sessions WHERE token_hash=$1 AND user_id=$2 FOR UPDATE`, hash, user).Scan(&session)
	if errors.Is(e, sql.ErrNoRows) {
		return provisionAuthority{}, ErrUnauthorized
	}
	if e != nil {
		return provisionAuthority{}, e
	}
	var authority provisionAuthority
	authority.actor = user
	var live bool
	if e = tx.QueryRowContext(ctx, `SELECT created_at, expires_at, revoked_at IS NULL AND expires_at>clock_timestamp() FROM auth_sessions WHERE id=$1`, session).Scan(&authority.start, &authority.end, &live); e != nil {
		return provisionAuthority{}, e
	}
	if !live {
		return provisionAuthority{}, ErrUnauthorized
	}
	return authority, nil
}

// Provision synchronously commits the change and its completed operation receipt.
// Admin scopes cannot be project IDs, and no outbox event is created. User-create
// is deliberately one-shot: any repeated key conflicts, even with the same secret.
// Resolve ambiguous user-create replies through inventory; never reset/adopt users.
func (s *Service) Provision(ctx context.Context, token, key, action string, p ProvisionSpec, password string) (ProvisionReceipt, error) {
	var zero ProvisionReceipt
	if !provisionID(key) || !validProvision(action, p) || (action == "user.create" && !validPassword(password)) || (action != "user.create" && password != "") {
		return zero, ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	principal, e := s.Authenticate(ctx, token)
	if e != nil {
		return zero, e
	}
	if !principal.User.PlatformAdmin {
		return zero, ErrUnauthorized
	}
	var encoded string
	if action == "user.create" {
		encoded, e = s.hashPassword(ctx, password)
		if e != nil {
			return zero, e
		}
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback()
	authority, e := s.lockProvisionAdmin(ctx, tx, token)
	if e != nil {
		return zero, e
	}
	actor := authority.actor
	raw, _ := json.Marshal(p)
	digest := sha256.Sum256(raw)
	var prior, priorDigest []byte
	e = tx.QueryRowContext(ctx, `SELECT observed_state,request_sha256 FROM operations WHERE project_id=$1 AND action=$2 AND idempotency_key=$3`, "admin:"+actor, "admin."+action, key).Scan(&prior, &priorDigest)
	if e == nil {
		if action == "user.create" || !bytes.Equal(priorDigest, digest[:]) {
			return zero, ErrProvisionConflict
		}
		var receipt ProvisionReceipt
		if e = json.Unmarshal(prior, &receipt); e != nil {
			return zero, e
		}
		if e = authority.checkRead(ctx, tx); e != nil {
			return zero, e
		}
		return receipt, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return zero, e
	}
	id, e := identifier()
	if e != nil {
		return zero, e
	}
	result := ProvisionReceipt{ID: id, Action: action, UserID: p.UserID, ProjectID: p.ProjectID, Role: p.Role}
	var previousRole string
	var sessions int64
	switch action {
	case "user.create":
		result.UserID, e = identifier()
		if e != nil {
			return zero, e
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES($1,$2,$3,false) ON CONFLICT(email) DO NOTHING`, result.UserID, p.Email, encoded)
		if err != nil {
			return zero, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return zero, err
		}
		if n != 1 {
			return zero, ErrProvisionConflict
		}
	case "project.create":
		if e = enabledProvisionUser(ctx, tx, p.OwnerID); e != nil {
			return zero, e
		}
		result.ProjectID, e = identifier()
		if e != nil {
			return zero, e
		}
		result.UserID = p.OwnerID
		result.Role = "owner"
		if _, e = tx.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,$2)`, result.ProjectID, p.Name); e != nil {
			return zero, e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, result.ProjectID, p.OwnerID); e != nil {
			return zero, e
		}
	case "user.disable":
		if sessions, e = disableProvisionUser(ctx, tx, p.UserID); e != nil {
			return zero, e
		}
	default:
		var project string
		e = tx.QueryRowContext(ctx, `SELECT id FROM projects WHERE id=$1 FOR UPDATE`, p.ProjectID).Scan(&project)
		if errors.Is(e, sql.ErrNoRows) {
			return zero, ErrNotFound
		}
		if e != nil {
			return zero, e
		}
		if action == "member.set" {
			e = enabledProvisionUser(ctx, tx, p.UserID)
		} else {
			var existing string
			e = tx.QueryRowContext(ctx, `SELECT id FROM auth_users WHERE id=$1 FOR SHARE`, p.UserID).Scan(&existing)
			if errors.Is(e, sql.ErrNoRows) {
				e = ErrNotFound
			}
		}
		if e != nil {
			return zero, e
		}
		// Refuse any mutation that leaves no enabled owner, including legacy-invalid
		// projects. Adding an enabled owner repairs that state through this API.
		if p.Role != "owner" {
			var other bool
			e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM project_memberships m JOIN auth_users u ON u.id=m.user_id WHERE m.project_id=$1 AND m.role='owner' AND m.user_id<>$2 AND u.disabled_at IS NULL)`, p.ProjectID, p.UserID).Scan(&other)
			if e != nil {
				return zero, e
			}
			if !other {
				return zero, ErrProvisionConflict
			}
		}
		// The previous role is read under the project lock taken above,
		// which every membership mutation takes first.
		if e = tx.QueryRowContext(ctx, `SELECT role FROM project_memberships WHERE project_id=$1 AND user_id=$2 FOR UPDATE`, p.ProjectID, p.UserID).Scan(&previousRole); e != nil && !errors.Is(e, sql.ErrNoRows) {
			return zero, e
		}
		// Compare only new writes. Exact replays already returned their
		// historical receipt, even if a later request changed the role.
		if p.ExpectedRole != "" {
			current := previousRole
			if current == "" {
				current = "absent"
			}
			if string(p.ExpectedRole) != current {
				return zero, ErrProvisionConflict
			}
		}
		if action == "member.set" {
			_, e = tx.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,$3) ON CONFLICT(project_id,user_id) DO UPDATE SET role=EXCLUDED.role`, p.ProjectID, p.UserID, p.Role)
		} else {
			_, e = tx.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id=$1 AND user_id=$2`, p.ProjectID, p.UserID)
		}
		if e != nil {
			return zero, e
		}
	}
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&result.CreatedAt); e != nil {
		return zero, e
	}
	observed, _ := json.Marshal(result)
	_, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,observed_state,status,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,'succeeded',$8)`, id, "admin:"+actor, "admin."+action, key, digest[:], string(raw), string(observed), result.CreatedAt)
	if e != nil {
		return zero, e
	}
	events := []audit.Event{provisionEvent(actor, id, action, result, previousRole)}
	if action == "user.disable" {
		// The disable revokes every session of the account (SEC-07,
		// design §2.2): a second event in the same call, with the number of
		// sessions this disable revoked.
		events = append(events, audit.Admin(actor, "auth.session.revoke_all", audit.OutcomeSucceeded).Operation(id).Target("", result.UserID).With("sessions_revoked", sessions))
	}
	// The recorder checks database time after target and audit-head waits.
	// One window bounds the entire transaction, including secondary events.
	events[0] = events[0].WithCommitWindow(authority.start, authority.end)
	e = audit.RecordAndCommit(ctx, tx, events...)
	if errors.Is(e, audit.ErrCommitWindow) {
		return zero, ErrUnauthorized
	}
	return result, e
}

// MembershipReceipt reads a successful operation in the current administrator's
// private scope. Unlike replay it can never submit a missing change. A miss can
// also mean that an earlier submission has not reached the transaction yet.
func (s *Service) MembershipReceipt(ctx context.Context, token, key, action string, p ProvisionSpec) (ProvisionReceipt, error) {
	var zero ProvisionReceipt
	if (action != "member.remove" && action != "member.set") || !provisionID(key) || !validProvision(action, p) {
		return zero, ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	principal, err := s.Authenticate(ctx, token)
	if err != nil {
		return zero, err
	}
	if !principal.User.PlatformAdmin {
		return zero, ErrUnauthorized
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	authority, err := s.lockProvisionAdmin(ctx, tx, token)
	if err != nil {
		return zero, err
	}
	if authority.actor != principal.User.ID {
		return zero, ErrUnauthorized
	}
	raw, _ := json.Marshal(p)
	digest := sha256.Sum256(raw)
	var id string
	var created time.Time
	var observed []byte
	err = tx.QueryRowContext(ctx, `SELECT id, created_at, observed_state FROM operations
		WHERE project_id=$1 AND action=$2 AND idempotency_key=$3 AND request_sha256=$4
		AND desired_state=$5::jsonb AND status='succeeded'`,
		"admin:"+authority.actor, "admin."+action, key, digest[:], string(raw)).Scan(&id, &created, &observed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	var receipt ProvisionReceipt
	if err == nil && (json.Unmarshal(observed, &receipt) != nil || !provisionID(id) || receipt.ID != id ||
		receipt.Action != action || receipt.ProjectID != p.ProjectID || receipt.UserID != p.UserID ||
		receipt.Role != p.Role || created.IsZero() || !receipt.CreatedAt.Equal(created)) {
		return zero, errors.New("inconsistent membership receipt")
	}
	if check := authority.checkRead(ctx, tx); check != nil {
		return zero, check
	}
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrNotFound
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return receipt, nil
}

// provisionEvent is the audit event of one committed provisioning change
// (audit design §2.2). It names IDs only: the email of user.create and the
// project name are tenant strings that wait for the subject side table
// (§2.3 rule 3, §4.4). The operation is the provisioning receipt.
func provisionEvent(actor, operation, action string, r ProvisionReceipt, previousRole string) audit.Event {
	e := audit.Admin(actor, action, audit.OutcomeSucceeded).Operation(operation)
	switch action {
	case "user.create", "user.disable":
		return e.Target("", r.UserID)
	case "project.create":
		return e.Target(r.ProjectID, r.ProjectID).With("owner_id", r.UserID)
	case "member.set":
		e = e.Target(r.ProjectID, r.ProjectID+"/"+r.UserID).With("role", r.Role)
	default:
		e = e.Target(r.ProjectID, r.ProjectID+"/"+r.UserID)
	}
	if previousRole != "" {
		e = e.With("previous_role", previousRole)
	}
	return e
}

// disableProvisionUser disables an ordinary account and revokes every one of
// its sessions in the same transaction, so browser authentication and every
// session-bound ticket/lease/stream check (which test revoked_at) refuse it as
// soon as the change commits. Platform administrators cannot be disabled here
// (that would allow removing the last recovery-capable administrator), and an
// account that is the last enabled owner of a project is refused like the
// last-owner removal. Disabling an already-disabled account still revokes any
// remaining session and records a receipt. Memberships and OIDC mappings are
// kept so the change is auditable; disabled accounts cannot log in.
func disableProvisionUser(ctx context.Context, tx *sql.Tx, id string) (int64, error) {
	var admin bool
	e := tx.QueryRowContext(ctx, `SELECT platform_admin FROM auth_users WHERE id=$1 FOR UPDATE`, id).Scan(&admin)
	if errors.Is(e, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if e != nil {
		return 0, e
	}
	if admin {
		return 0, ErrProvisionConflict
	}
	var sole bool
	e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM project_memberships m WHERE m.user_id=$1 AND m.role='owner' AND NOT EXISTS(SELECT 1 FROM project_memberships o JOIN auth_users u ON u.id=o.user_id WHERE o.project_id=m.project_id AND o.role='owner' AND o.user_id<>$1 AND u.disabled_at IS NULL))`, id).Scan(&sole)
	if e != nil {
		return 0, e
	}
	if sole {
		return 0, ErrProvisionConflict
	}
	if _, e = tx.ExecContext(ctx, `UPDATE auth_users SET disabled_at=COALESCE(disabled_at,clock_timestamp()) WHERE id=$1`, id); e != nil {
		return 0, e
	}
	revoked, e := tx.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL`, id)
	if e != nil {
		return 0, e
	}
	return revoked.RowsAffected()
}
func enabledProvisionUser(ctx context.Context, tx *sql.Tx, id string) error {
	var found string
	e := tx.QueryRowContext(ctx, `SELECT id FROM auth_users WHERE id=$1 AND disabled_at IS NULL FOR SHARE`, id).Scan(&found)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNotFound
	}
	return e
}

type ProvisionEntry struct {
	ID            string `json:"id"`
	Email         string `json:"email,omitempty"`
	Name          string `json:"name,omitempty"`
	Role          string `json:"role,omitempty"`
	PlatformAdmin bool   `json:"platform_admin,omitempty"`
	Disabled      bool   `json:"disabled,omitempty"`
}
type ProvisionInventory struct {
	Entries   []ProvisionEntry `json:"entries"`
	Truncated bool             `json:"truncated"`
}

// MatchesOrdinaryMember reports whether a project inventory entry is enabled,
// has the expected project role and is not a platform administrator. Inventory
// describes a snapshot and cannot authorize a membership change.
func (e ProvisionEntry) MatchesOrdinaryMember(role string) bool {
	return provisionRole(role) && e.Role == role && !e.Disabled && !e.PlatformAdmin
}

// AdminInventory bounds results to 256 rows, reports truncation, and never reads
// password hashes or session data. IDs allow independent normal-user login tests.
func (s *Service) AdminInventory(ctx context.Context, token, kind, project string) (ProvisionInventory, error) {
	return s.AdminInventoryPage(ctx, token, kind, project, "")
}

// AdminInventoryPage rechecks administrator authority for each page. The cursor
// is exclusive and remains usable even if the corresponding row was removed.
func (s *Service) AdminInventoryPage(ctx context.Context, token, kind, project, after string) (ProvisionInventory, error) {
	result := ProvisionInventory{Entries: []ProvisionEntry{}}
	if after != "" && (len(after) != 32 || !provisionID(after)) {
		return result, ErrInvalidInput
	}
	if kind != "users" && kind != "projects" && kind != "members" || kind == "members" && !provisionID(project) || kind != "members" && project != "" {
		return result, ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return result, e
	}
	defer tx.Rollback()
	authority, e := s.lockProvisionAdmin(ctx, tx, token)
	if e != nil {
		return result, e
	}
	query := `SELECT id,email,'','',platform_admin,disabled_at IS NOT NULL FROM auth_users WHERE id>$1 ORDER BY id LIMIT 257`
	args := []any{after}
	if kind == "projects" {
		query = `SELECT id,'',name,'',false,false FROM projects WHERE id>$1 ORDER BY id LIMIT 257`
	}
	if kind == "members" {
		query = `SELECT u.id,u.email,'',m.role,u.platform_admin,u.disabled_at IS NOT NULL FROM project_memberships m JOIN auth_users u ON u.id=m.user_id WHERE m.project_id=$1 AND m.user_id>$2 ORDER BY m.user_id LIMIT 257`
		args = []any{project, after}
	}
	rows, e := tx.QueryContext(ctx, query, args...)
	if e != nil {
		return result, e
	}
	defer rows.Close()
	for rows.Next() {
		var entry ProvisionEntry
		if e = rows.Scan(&entry.ID, &entry.Email, &entry.Name, &entry.Role, &entry.PlatformAdmin, &entry.Disabled); e != nil {
			return result, e
		}
		if len(result.Entries) == 256 {
			result.Truncated = true
			break
		}
		result.Entries = append(result.Entries, entry)
	}
	if e = rows.Err(); e != nil {
		return result, e
	}
	if e = rows.Close(); e != nil {
		return result, e
	}
	if e = authority.checkRead(ctx, tx); e != nil {
		return ProvisionInventory{}, e
	}
	return result, tx.Commit()
}
