package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestpty"
	"io"
	"time"
)

type TerminalSession struct {
	Revision             int64             `json:"revision"`
	ID                   string            `json:"id"`
	OpenID               string            `json:"open_id"`
	ProjectID            string            `json:"project_id"`
	MachineID            string            `json:"machine_id"`
	UserID               string            `json:"user_id"`
	AuthSessionID        string            `json:"-"`
	NodeID               string            `json:"node_id"`
	StartOperationID     string            `json:"start_operation_id"`
	StartCommandSHA256   string            `json:"start_command_sha256"`
	AssignmentID         string            `json:"assignment_id"`
	NodeGenerationSHA256 string            `json:"node_generation_sha256"`
	MachineGeneration    int64             `json:"machine_generation"`
	AssignmentEpoch      int64             `json:"assignment_epoch"`
	AgentEpoch           string            `json:"agent_epoch,omitempty"`
	OpenSpec             guestpty.OpenSpec `json:"open_spec"`
	Phase                string            `json:"phase"`
	CreatedAt            time.Time         `json:"created_at"`
	ExpiresAt            time.Time         `json:"expires_at"`
	AttachmentID         string            `json:"attachment_id,omitempty"`
	AttachmentExpiresAt  *time.Time        `json:"attachment_expires_at,omitempty"`
}

const terminalColumns = `revision,id,open_id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,COALESCE(agent_epoch,''),open_spec,phase,created_at,expires_at,COALESCE(attachment_id,''),attachment_expires_at`

func scanTerminal(row scanner) (TerminalSession, error) {
	var r TerminalSession
	var spec []byte
	e := row.Scan(&r.Revision, &r.ID, &r.OpenID, &r.ProjectID, &r.MachineID, &r.UserID, &r.AuthSessionID, &r.NodeID, &r.StartOperationID, &r.StartCommandSHA256, &r.AssignmentID, &r.NodeGenerationSHA256, &r.MachineGeneration, &r.AssignmentEpoch, &r.AgentEpoch, &spec, &r.Phase, &r.CreatedAt, &r.ExpiresAt, &r.AttachmentID, &r.AttachmentExpiresAt)
	if e != nil {
		return r, e
	}
	d := json.NewDecoder(bytes.NewReader(spec))
	d.DisallowUnknownFields()
	if d.Decode(&r.OpenSpec) != nil || d.Decode(&struct{}{}) != io.EOF || r.OpenSpec.Validate() != nil {
		return r, ErrConflict
	}
	r.CreatedAt = r.CreatedAt.UTC()
	r.ExpiresAt = r.ExpiresAt.UTC()
	if r.AttachmentExpiresAt != nil {
		v := r.AttachmentExpiresAt.UTC()
		r.AttachmentExpiresAt = &v
	}
	return r, nil
}
func (r TerminalSession) OpenRequest() (guestpty.Request, error) {
	q := guestpty.Request{Version: 1, Op: "open", Identity: guestpty.Identity{SessionID: r.ID, OpenID: r.OpenID, ProjectID: r.ProjectID, MachineID: r.MachineID, AssignmentID: r.AssignmentID, StartOperationID: r.StartOperationID, StartCommandSHA256: r.StartCommandSHA256, NodeID: r.NodeID, NodeGenerationSHA256: r.NodeGenerationSHA256, MachineGeneration: r.MachineGeneration, AssignmentEpoch: r.AssignmentEpoch, AgentEpoch: r.AgentEpoch}, Open: &r.OpenSpec}
	return q, q.Validate()
}
func terminalPrincipal(ctx context.Context, tx *sql.Tx, p auth.Principal, project string) error {
	if !text(p.User.ID, 128) || !text(p.SessionID, 128) {
		return ErrUnauthorized
	}
	var id string
	e := tx.QueryRowContext(ctx, `SELECT id FROM auth_users WHERE id=$1 AND disabled_at IS NULL FOR SHARE`, p.User.ID).Scan(&id)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	if e != nil {
		return e
	}
	e = tx.QueryRowContext(ctx, `SELECT id FROM auth_sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR SHARE`, p.SessionID, p.User.ID).Scan(&id)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	if e != nil {
		return e
	}
	return member(ctx, tx, p.User.ID, project, true)
}
func terminalLoadAuthorized(ctx context.Context, tx *sql.Tx, p auth.Principal, project, machine, identifier string, allowClosed bool) (TerminalSession, error) {
	var empty TerminalSession
	if !commandID.MatchString(identifier) || !commandID.MatchString(machine) {
		return empty, ErrInvalid
	}
	if e := terminalPrincipal(ctx, tx, p, project); e != nil {
		return empty, e
	}
	current, e := execRuntime(ctx, tx, project, machine, "")
	if e != nil {
		return empty, e
	}
	// Live terminal operations (discovery, ticket issuance, attach, dispatch,
	// renewal) re-check the Android gate, so sessions created before the
	// creation gate existed cannot be reattached. Reads and close
	// (allowClosed) stay available so such a session can still be ended.
	if !allowClosed {
		if e = rawAndroidGate(current); e != nil {
			return empty, e
		}
	}
	r, e := scanTerminal(tx.QueryRowContext(ctx, `SELECT `+terminalColumns+` FROM terminal_sessions WHERE id=$1 AND project_id=$2 AND machine_id=$3 FOR UPDATE`, identifier, project, machine))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	if r.UserID != p.User.ID || r.AuthSessionID != p.SessionID {
		return empty, ErrUnauthorized
	}
	if r.NodeID != current.NodeID || r.StartOperationID != current.OperationID || r.StartCommandSHA256 != current.SHA256() || r.AssignmentID != current.AssignmentID || r.NodeGenerationSHA256 != current.NodeGeneration || r.MachineGeneration != current.Generation || r.AssignmentEpoch != current.Epoch {
		return empty, ErrGenerationChanged
	}
	var databaseNow time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); e != nil {
		return empty, e
	}
	if !allowClosed && (r.Phase == "closed" || !databaseNow.Before(r.ExpiresAt)) {
		return empty, ErrStreamEnded
	}
	if e = terminalPrincipal(ctx, tx, p, project); e != nil {
		return empty, e
	}
	return r, nil
}
func terminalAuthorize(ctx context.Context, tx *sql.Tx, p auth.Principal, project, machine, id string) (TerminalSession, error) {
	return terminalLoadAuthorized(ctx, tx, p, project, machine, id, false)
}
func (s *Store) CreateTerminal(ctx context.Context, p auth.Principal, project, machine, key string, spec guestpty.OpenSpec) (TerminalSession, bool, error) {
	var empty TerminalSession
	if !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) || spec.Validate() != nil {
		return empty, false, ErrInvalid
	}
	raw, _ := json.Marshal(struct {
		Machine string
		Spec    guestpty.OpenSpec
	}{machine, spec})
	hash := sha256.Sum256(raw)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = terminalPrincipal(ctx, tx, p, project); e != nil {
		return empty, false, e
	}
	// SEC-58: an unknown or foreign machine is refused like an unknown id
	// (403) before the idempotency record, so a reused key cannot turn the
	// refusal into a changed-request 409. Machine rows are never deleted or
	// moved, so a replay always passes.
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	// Serialize the project's live-record bound, its pruned request keys
	// (BRW-05: the prune takes this lock too) and per-auth-session capacity.
	if e = execLock(ctx, tx, "terminal-project:"+project); e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "terminal-auth:"+p.SessionID); e != nil {
		return empty, false, e
	}
	var existing string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM terminal_sessions WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&existing, &old)
	if e == nil {
		if !bytes.Equal(hash[:], old) {
			return empty, false, ErrConflict
		}
		r, e := terminalLoadAuthorized(ctx, tx, p, project, machine, existing, true)
		if e != nil {
			return empty, false, e
		}
		return commitTerminalCreate(tx, r, true)
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	if e = sessionKeyPruned(ctx, tx, "terminal", project, key); e != nil {
		return empty, false, e
	}
	current, e := execRuntime(ctx, tx, project, machine, "")
	if e != nil {
		return empty, false, e
	}
	if e = rawAndroidGate(current); e != nil {
		return empty, false, e
	}
	var total, live, authLive int
	e = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM terminal_sessions WHERE project_id=$1 AND `+terminalLive+`),(SELECT count(*) FROM terminal_sessions WHERE machine_id=$2 AND `+terminalLive+`),(SELECT count(*) FROM terminal_sessions WHERE auth_session_id=$3 AND `+terminalLive+`)`, project, machine, p.SessionID).Scan(&total, &live, &authLive)
	if e != nil {
		return empty, false, e
	}
	if total >= MaxSessionProjectRecords || live >= 4 || authLive >= 4 {
		return empty, false, ErrQuotaExceeded
	}
	if e = terminalPrincipal(ctx, tx, p, project); e != nil {
		return empty, false, e
	}
	identifier, e := id()
	if e != nil {
		return empty, false, e
	}
	openID, e := id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	expires := now.Add(time.Duration(spec.MaxLifetimeMS) * time.Millisecond)
	specRaw, _ := json.Marshal(spec)
	r, e := scanTerminal(tx.QueryRowContext(ctx, `INSERT INTO terminal_sessions(id,open_id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,open_spec,phase,request_key,request_sha256,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'pending_epoch',$15,$16,$17,$18) RETURNING `+terminalColumns, identifier, openID, project, machine, p.User.ID, p.SessionID, current.NodeID, current.OperationID, current.SHA256(), current.AssignmentID, current.NodeGeneration, current.Generation, current.Epoch, string(specRaw), key, hash[:], now, expires))
	if e != nil {
		return empty, false, e
	}
	return commitTerminalCreate(tx, r, false)
}
func (s *Store) GetTerminal(ctx context.Context, p auth.Principal, project, machine, id string) (TerminalSession, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return TerminalSession{}, e
	}
	defer tx.Rollback()
	r, e := terminalLoadAuthorized(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return r, e
	}
	return commitTerminalSession(tx, r)
}
func (s *Store) BindTerminalEpoch(ctx context.Context, p auth.Principal, project, machine, id, epoch string) (TerminalSession, error) {
	if !commandID.MatchString(epoch) {
		return TerminalSession{}, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return TerminalSession{}, e
	}
	defer tx.Rollback()
	r, e := terminalAuthorize(ctx, tx, p, project, machine, id)
	if e != nil {
		return r, e
	}
	if r.AgentEpoch != "" {
		if r.AgentEpoch != epoch {
			return r, ErrConflict
		}
		return commitTerminalSession(tx, r)
	}
	if r.Phase != "pending_epoch" {
		return r, ErrConflict
	}
	r, e = scanTerminal(tx.QueryRowContext(ctx, `UPDATE terminal_sessions SET agent_epoch=$2,phase='opening',revision=revision+1 WHERE id=$1 RETURNING `+terminalColumns, id, epoch))
	if e != nil {
		return r, e
	}
	return commitTerminalSession(tx, r)
}

// RecordTerminalPhase accepts proof only from a trusted relay with fresh request
// correlation, never directly from a browser. Revision fences delayed phase ABA;
// it is independent of attachment lease renewal.
func (s *Store) RecordTerminalPhase(ctx context.Context, p auth.Principal, project, machine, id, expected, next string, expectedRevision int64, proof *guestpty.Result) (TerminalSession, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return TerminalSession{}, e
	}
	defer tx.Rollback()
	r, e := terminalAuthorize(ctx, tx, p, project, machine, id)
	if e != nil {
		return r, e
	}
	if expectedRevision < 1 || r.Revision != expectedRevision {
		return r, ErrConflict
	}
	valid := (expected == "opening" && (next == "open" || next == "uncertain")) || (expected == "open" && next == "uncertain") || (expected == "uncertain" && next == "open")
	if !valid {
		return r, ErrInvalid
	}
	if next == "open" {
		q, e := r.OpenRequest()
		if e != nil || proof == nil || proof.ValidateFor(q) != nil || proof.Status != "running" || !commandID.MatchString(proof.WriterLease) || proof.NextSequence < 1 {
			return r, ErrConflict
		}
	}
	if r.Phase == next {
		return commitTerminalSession(tx, r)
	}
	if r.Phase != expected {
		return r, ErrConflict
	}
	r, e = scanTerminal(tx.QueryRowContext(ctx, `UPDATE terminal_sessions SET phase=$2,revision=revision+1 WHERE id=$1 RETURNING `+terminalColumns, id, next))
	if e != nil {
		return r, e
	}
	return commitTerminalSession(tx, r)
}

// Close revokes future control-plane attachment; it does not assert guest reaping.
func (s *Store) CloseTerminal(ctx context.Context, p auth.Principal, project, machine, id string) (TerminalSession, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return TerminalSession{}, e
	}
	defer tx.Rollback()
	r, e := terminalLoadAuthorized(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return r, e
	}
	if r.Phase == "closed" {
		return commitTerminalSession(tx, r)
	}
	r, e = scanTerminal(tx.QueryRowContext(ctx, `UPDATE terminal_sessions SET phase='closed',revision=revision+1,attachment_id=NULL,attachment_expires_at=NULL WHERE id=$1 RETURNING `+terminalColumns, id))
	if e != nil {
		return r, e
	}
	return commitTerminalSession(tx, r)
}

// AuthorizeTerminal is a read-only authorization decision for every future
// gateway dispatch and output delivery. It never renews an attachment lease.
func (s *Store) AuthorizeTerminal(ctx context.Context, p auth.Principal, project, machine, id, attachmentID, action string) (TerminalSession, error) {
	var empty TerminalSession
	if !commandID.MatchString(attachmentID) {
		return empty, ErrInvalid
	}
	switch action {
	case "open", "read", "input", "resize", "inspect", "close":
	default:
		return empty, ErrInvalid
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
	var live bool
	if e = tx.QueryRowContext(ctx, `SELECT COALESCE(expires_at>clock_timestamp() AND attachment_id=$2 AND attachment_expires_at>clock_timestamp(),false) FROM terminal_sessions WHERE id=$1`, id, attachmentID).Scan(&live); e != nil {
		return empty, e
	}
	if !live || r.AttachmentID != attachmentID || r.AttachmentExpiresAt == nil {
		return empty, ErrStreamRevoked
	}
	switch action {
	case "open":
		if r.Phase != "opening" && r.Phase != "open" && r.Phase != "uncertain" {
			return empty, ErrConflict
		}
		if _, e = r.OpenRequest(); e != nil {
			return empty, ErrConflict
		}
	case "close":
	default:
		if r.Phase != "open" {
			return empty, ErrConflict
		}
	}
	return commitTerminalSession(tx, r)
}

// A failed acknowledgement leaves the outcome unknown. Re-read the
// session before relying on its phase, revision or attachment.
func commitTerminalSession(tx *sql.Tx, r TerminalSession) (TerminalSession, error) {
	if err := tx.Commit(); err != nil {
		return TerminalSession{}, err
	}
	return r, nil
}

func commitTerminalCreate(tx *sql.Tx, r TerminalSession, replayed bool) (TerminalSession, bool, error) {
	session, err := commitTerminalSession(tx, r)
	return session, replayed && err == nil, err
}
