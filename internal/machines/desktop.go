package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/guestdesktop"
)

// DesktopSession contains authority metadata, never pixels or input.
// Discovery epochs are trusted enrolled-node reports, not root attestation.
type DesktopSession struct {
	ID                 string                        `json:"id"`
	UserID             string                        `json:"user_id"`
	AuthSessionID      string                        `json:"-"`
	Discovery          guestdesktop.Discovery        `json:"discovery"`
	Result             *guestdesktop.DiscoveryResult `json:"discovery_result,omitempty"`
	DiscoveryExpiresAt time.Time                     `json:"discovery_expires_at"`
	Phase              string                        `json:"phase"`
	CreatedAt          time.Time                     `json:"created_at"`
	ExpiresAt          time.Time                     `json:"expires_at"`
	RevokedAt          *time.Time                    `json:"revoked_at,omitempty"`
}

const desktopColumns = `id,user_id,auth_session_id,discovery,discovery_result,phase,created_at,expires_at,revoked_at,discovery_expires_at`

func desktopDecode(raw []byte, v any) error {
	if len(raw) > guestdesktop.MaxEnvelopeBytes {
		return ErrConflict
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		return ErrConflict
	}
	return nil
}
func scanDesktop(row scanner) (DesktopSession, error) {
	var r DesktopSession
	var d, result []byte
	e := row.Scan(&r.ID, &r.UserID, &r.AuthSessionID, &d, &result, &r.Phase, &r.CreatedAt, &r.ExpiresAt, &r.RevokedAt, &r.DiscoveryExpiresAt)
	if e != nil {
		return r, e
	}
	if desktopDecode(d, &r.Discovery) != nil || r.Discovery.Validate() != nil || r.Discovery.SessionID != r.ID {
		return r, ErrConflict
	}
	if len(result) > 0 {
		r.Result = &guestdesktop.DiscoveryResult{}
		if desktopDecode(result, r.Result) != nil || !r.Result.ValidFor(r.Discovery) {
			return r, ErrConflict
		}
	}
	r.DiscoveryExpiresAt = r.DiscoveryExpiresAt.UTC()
	r.CreatedAt = r.CreatedAt.UTC()
	r.ExpiresAt = r.ExpiresAt.UTC()
	return r, nil
}
func desktopPrincipal(ctx context.Context, tx *sql.Tx, p auth.Principal, project string, mode guestdesktop.Mode) error {
	if mode != guestdesktop.ModeView && mode != guestdesktop.ModeControl {
		return ErrInvalid
	}
	var found string
	e := tx.QueryRowContext(ctx, `SELECT s.id FROM auth_sessions s JOIN auth_users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL FOR SHARE OF s,u`, p.SessionID, p.User.ID).Scan(&found)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	if e != nil {
		return e
	}
	return member(ctx, tx, p.User.ID, project, mode == guestdesktop.ModeControl)
}
func desktopRuntime(project string, c Command) guestdesktop.Runtime {
	return guestdesktop.Runtime{ProjectID: project, MachineID: c.MachineID, AssignmentID: c.AssignmentID, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, MachineGeneration: c.Generation, AssignmentEpoch: c.Epoch}
}
func desktopLoad(ctx context.Context, tx *sql.Tx, p auth.Principal, project, machine, id string, fresh bool) (DesktopSession, error) {
	var empty DesktopSession
	if !commandID.MatchString(id) || !commandID.MatchString(machine) {
		return empty, ErrInvalid
	}
	r, e := scanDesktop(tx.QueryRowContext(ctx, `SELECT `+desktopColumns+` FROM desktop_sessions WHERE id=$1 AND project_id=$2 AND machine_id=$3`, id, project, machine))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	if r.UserID != p.User.ID || r.AuthSessionID != p.SessionID {
		return empty, ErrUnauthorized
	}
	mode := r.Discovery.Mode
	if !fresh {
		mode = guestdesktop.ModeView
	} // Closing authority cannot grant control.
	if e = desktopPrincipal(ctx, tx, p, project, mode); e != nil {
		return empty, e
	}
	if fresh {
		c, e := execRuntime(ctx, tx, project, machine, "")
		if e != nil {
			return empty, e
		}
		if desktopRuntime(project, c) != r.Discovery.Runtime {
			return empty, ErrGenerationChanged
		}
	}
	r, e = scanDesktop(tx.QueryRowContext(ctx, `SELECT `+desktopColumns+` FROM desktop_sessions WHERE id=$1 FOR UPDATE`, id))
	if e != nil {
		return empty, e
	}
	if fresh {
		var revoked, expired bool
		if e = tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL,expires_at<=clock_timestamp() FROM desktop_sessions WHERE id=$1`, id).Scan(&revoked, &expired); e != nil {
			return empty, e
		}
		if revoked {
			return empty, ErrStreamRevoked
		}
		if expired {
			return empty, ErrStreamEnded
		}
	}
	return r, nil
}
func (s *Store) CreateDesktop(ctx context.Context, p auth.Principal, project, machine, key string, mode string, orientation ...string) (DesktopSession, bool, error) {
	var empty DesktopSession
	viewOrientation := ""
	if len(orientation) > 1 {
		return empty, false, ErrInvalid
	}
	if len(orientation) == 1 {
		viewOrientation = orientation[0]
	}
	if viewOrientation != "" && viewOrientation != "portrait" && viewOrientation != "landscape" {
		return empty, false, ErrInvalid
	}
	if viewOrientation == "portrait" {
		viewOrientation = ""
	}
	if !text(key, 256) || !commandID.MatchString(machine) {
		return empty, false, ErrInvalid
	}
	m := guestdesktop.Mode(mode)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = desktopPrincipal(ctx, tx, p, project, m); e != nil {
		return empty, false, e
	}
	// SEC-58: an unknown or foreign machine is refused like an unknown id
	// (403) before the idempotency record, so a reused key cannot turn the
	// refusal into a changed-request 409. Machine rows are never deleted or
	// moved, so a replay always passes.
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "desktop-project:"+project); e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "desktop-auth:"+p.SessionID); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(struct {
		Machine     string
		Mode        guestdesktop.Mode
		Orientation string `json:"Orientation,omitempty"`
	}{machine, m, viewOrientation})
	hash := sha256.Sum256(raw)
	var old string
	var oldHash []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM desktop_sessions WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&old, &oldHash)
	if e == nil {
		if !bytes.Equal(oldHash, hash[:]) {
			return empty, false, ErrConflict
		}
		r, e := desktopLoad(ctx, tx, p, project, machine, old, false)
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	if e = sessionKeyPruned(ctx, tx, "desktop", project, key); e != nil {
		return empty, false, e
	}
	c, e := execRuntime(ctx, tx, project, machine, "")
	if e != nil {
		return empty, false, e
	}
	// BRW-05: the project bound counts live sessions only.
	var projectLive, live, machineLive int
	if e = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM desktop_sessions WHERE project_id=$1 AND `+desktopLive+`),(SELECT count(*) FROM desktop_sessions WHERE auth_session_id=$2 AND `+desktopLive+`),(SELECT count(*) FROM desktop_sessions WHERE machine_id=$3 AND `+desktopLive+`)`, project, p.SessionID, machine).Scan(&projectLive, &live, &machineLive); e != nil {
		return empty, false, e
	}
	if projectLive >= MaxSessionProjectRecords || live >= 4 || machineLive >= 4 {
		return empty, false, ErrQuotaExceeded
	}
	id, e := id()
	if e != nil {
		return empty, false, e
	}
	challenge, e := randomDesktopID()
	if e != nil {
		return empty, false, e
	}
	d := guestdesktop.Discovery{Version: 1, Runtime: desktopRuntime(project, c), Policy: guestdesktop.FixedPolicy(), SessionID: id, ChallengeID: challenge, Mode: m}
	if androidRuntime(c) {
		d.Policy = guestdesktop.AndroidPolicy()
		if viewOrientation == "landscape" {
			d.Policy = guestdesktop.AndroidLandscapePolicy()
		}
	} else if viewOrientation != "" {
		return empty, false, ErrInvalid
	}
	if d.Validate() != nil {
		return empty, false, ErrConflict
	}
	data, _ := json.Marshal(d)
	r, e := scanDesktop(tx.QueryRowContext(ctx, `INSERT INTO desktop_sessions(id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,mode,discovery,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending_discovery',$11,$12,statement_timestamp(),LEAST(statement_timestamp()+interval '30 minutes',(SELECT expires_at FROM auth_sessions WHERE id=$5)),statement_timestamp()+interval '60 seconds') RETURNING `+desktopColumns, id, project, machine, p.User.ID, p.SessionID, c.NodeID, c.OperationID, c.AssignmentID, mode, string(data), key, hash[:]))
	if e != nil {
		return empty, false, e
	}
	return confirmedRelease(r, false, tx.Commit())
}
func randomDesktopID() (string, error) { return id() }
func (s *Store) GetDesktop(ctx context.Context, p auth.Principal, project, machine, id string) (DesktopSession, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return DesktopSession{}, e
	}
	defer tx.Rollback()
	r, e := desktopLoad(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return DesktopSession{}, e
	}
	return confirmedResult(r, tx.Commit())
}

// CompleteDesktopDiscovery is callable only with a transport-verified node certificate.
// It authenticates the current enrolled identity and rechecks the owning principal.
func (s *Store) CompleteDesktopDiscovery(ctx context.Context, leaf *x509.Certificate, result guestdesktop.DiscoveryResult) (DesktopSession, error) {
	var empty DesktopSession
	if !result.ValidFor(result.Discovery) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil || node != result.Discovery.NodeID {
		return empty, ErrUnauthorized
	}
	stored, e := scanDesktop(tx.QueryRowContext(ctx, `SELECT `+desktopColumns+` FROM desktop_sessions WHERE id=$1`, result.Discovery.SessionID))
	if e != nil {
		return empty, ErrUnauthorized
	}
	p := auth.Principal{User: auth.User{ID: stored.UserID}, SessionID: stored.AuthSessionID}
	r, e := desktopLoad(ctx, tx, p, stored.Discovery.ProjectID, stored.Discovery.MachineID, stored.ID, true)
	if e != nil {
		return empty, e
	}
	authenticated, e := enrollment.LockIdentity(ctx, tx, leaf)
	if e != nil || authenticated != node {
		return empty, ErrUnauthorized
	}
	var boot string
	e = tx.QueryRowContext(ctx, `SELECT report->'status'->>'guest_boot_id' FROM machine_runtime_observations WHERE operation_id=$1 AND COALESCE(report->'status'->>'guest_boot_id','')<>'' ORDER BY received_at,report_key LIMIT 1`, r.Discovery.StartOperationID).Scan(&boot)
	if e != nil || boot != result.GuestBootID {
		return empty, ErrConflict
	}
	var timely bool
	if e = tx.QueryRowContext(ctx, `SELECT discovery_authorized_at IS NOT NULL AND discovery_expires_at>clock_timestamp() FROM desktop_sessions WHERE id=$1`, r.ID).Scan(&timely); e != nil {
		return empty, e
	}
	if !timely || r.Discovery != result.Discovery {
		return empty, ErrConflict
	}
	if r.Result != nil {
		if *r.Result != result {
			return empty, ErrConflict
		}
		return confirmedResult(r, tx.Commit())
	}
	raw, _ := json.Marshal(result)
	r, e = scanDesktop(tx.QueryRowContext(ctx, `UPDATE desktop_sessions SET discovery_result=$2,phase='ready' WHERE id=$1 RETURNING `+desktopColumns, r.ID, string(raw)))
	if e != nil {
		return empty, e
	}
	return confirmedResult(r, tx.Commit())
}
func (s *Store) RevokeDesktop(ctx context.Context, p auth.Principal, project, machine, id string) (DesktopSession, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return DesktopSession{}, e
	}
	defer tx.Rollback()
	r, e := desktopLoad(ctx, tx, p, project, machine, id, false)
	if e != nil {
		return DesktopSession{}, e
	}
	if r.RevokedAt == nil {
		r, e = scanDesktop(tx.QueryRowContext(ctx, `UPDATE desktop_sessions SET phase='revoked',revoked_at=clock_timestamp() WHERE id=$1 RETURNING `+desktopColumns, id))
		if e != nil {
			return DesktopSession{}, e
		}
	}
	if _, e = tx.ExecContext(ctx, `UPDATE desktop_attachments SET revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE desktop_id=$1`, id); e != nil {
		return DesktopSession{}, e
	}
	return confirmedResult(r, tx.Commit())
}
