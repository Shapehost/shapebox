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
	"github.com/shapehost/shapebox/internal/guestpreview"
)

// PreviewRoute contains authority metadata, never application bytes.
// Discovery epochs are trusted enrolled-node reports, not root attestation.
type PreviewRoute struct {
	ExpectedHost       string                        `json:"expected_host"`
	ID                 string                        `json:"id"`
	UserID             string                        `json:"user_id"`
	AuthSessionID      string                        `json:"-"`
	Discovery          guestpreview.Discovery        `json:"discovery"`
	Result             *guestpreview.DiscoveryResult `json:"discovery_result,omitempty"`
	DiscoveryExpiresAt time.Time                     `json:"discovery_expires_at"`
	Phase              string                        `json:"phase"`
	CreatedAt          time.Time                     `json:"created_at"`
	ExpiresAt          time.Time                     `json:"expires_at"`
	RevokedAt          *time.Time                    `json:"revoked_at,omitempty"`
}

const previewColumns = `expected_host,id,user_id,auth_session_id,discovery,discovery_result,phase,created_at,expires_at,revoked_at,discovery_expires_at`

func previewDecode(raw []byte, v any) error {
	if len(raw) > guestpreview.MaxEnvelopeBytes {
		return ErrConflict
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		return ErrConflict
	}
	return nil
}
func scanPreview(row scanner) (PreviewRoute, error) {
	var r PreviewRoute
	var d, result []byte
	e := row.Scan(&r.ExpectedHost, &r.ID, &r.UserID, &r.AuthSessionID, &d, &result, &r.Phase, &r.CreatedAt, &r.ExpiresAt, &r.RevokedAt, &r.DiscoveryExpiresAt)
	if e != nil {
		return r, e
	}
	if !validPreviewHost(r.ExpectedHost) || previewDecode(d, &r.Discovery) != nil || r.Discovery.Validate() != nil || r.Discovery.RouteID != r.ID {
		return r, ErrConflict
	}
	if len(result) > 0 {
		r.Result = &guestpreview.DiscoveryResult{}
		if previewDecode(result, r.Result) != nil || !r.Result.ValidFor(r.Discovery) {
			return r, ErrConflict
		}
	}
	r.DiscoveryExpiresAt = r.DiscoveryExpiresAt.UTC()
	r.CreatedAt = r.CreatedAt.UTC()
	r.ExpiresAt = r.ExpiresAt.UTC()
	return r, nil
}
func previewRuntime(project string, c Command) guestpreview.Runtime {
	return guestpreview.Runtime{ProjectID: project, MachineID: c.MachineID, AssignmentID: c.AssignmentID, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, MachineGeneration: c.Generation, AssignmentEpoch: c.Epoch}
}
func previewLoad(ctx context.Context, tx *sql.Tx, p auth.Principal, project, machine, id string, fresh bool) (PreviewRoute, error) {
	return previewLoadBinding(ctx, tx, p, project, machine, id, fresh, sql.NullString{})
}

func previewLoadBinding(ctx context.Context, tx *sql.Tx, p auth.Principal, project, machine, id string, fresh bool, binding sql.NullString) (PreviewRoute, error) {
	var empty PreviewRoute
	if !commandID.MatchString(id) || !commandID.MatchString(machine) {
		return empty, ErrInvalid
	}
	r, e := scanPreview(tx.QueryRowContext(ctx, `SELECT `+previewColumns+` FROM preview_routes WHERE id=$1 AND project_id=$2 AND machine_id=$3`, id, project, machine))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	if r.UserID != p.User.ID || r.AuthSessionID != p.SessionID {
		return empty, ErrUnauthorized
	}
	if e = terminalPrincipal(ctx, tx, p, project); e != nil {
		return empty, e
	}
	if fresh {
		c, e := execRuntime(ctx, tx, project, machine, "")
		if e != nil {
			return empty, e
		}
		// Every live preview operation (read, discovery, bootstrap ticket
		// issuance and redemption, attach, check and renewal) re-checks the
		// Android gate; only revocation (fresh == false) stays available.
		if e = rawAndroidGate(c); e != nil {
			return empty, e
		}
		if previewRuntime(project, c) != r.Discovery.Runtime {
			return empty, ErrConflict
		}
	}
	initial := r
	r, e = scanPreview(tx.QueryRowContext(ctx, `SELECT `+previewColumns+` FROM preview_routes WHERE id=$1 FOR UPDATE`, id))
	if e != nil {
		return empty, e
	}
	if r.UserID != initial.UserID || r.AuthSessionID != initial.AuthSessionID || r.Discovery != initial.Discovery || r.ExpectedHost != initial.ExpectedHost {
		return empty, ErrConflict
	}
	if fresh {
		// Shared preview authority cannot admit a customer route. Revocation
		// remains available even when the customer binding is withdrawn.
		var live bool
		if e = tx.QueryRowContext(ctx, `SELECT customer_binding_id IS NOT DISTINCT FROM $2::text AND revoked_at IS NULL AND expires_at>clock_timestamp() FROM preview_routes WHERE id=$1`, id, binding).Scan(&live); e != nil {
			return empty, e
		}
		if !live {
			return empty, ErrConflict
		}
	}
	return r, nil
}

func previewRequestDigest(machine string, port uint16, expectedHost string) [32]byte {
	raw, _ := json.Marshal(struct {
		Machine string
		Port    uint16
		Host    string
	}{machine, port, expectedHost})
	return sha256.Sum256(raw)
}

func (s *Store) CreatePreview(ctx context.Context, p auth.Principal, project, machine, key string, port uint16, expectedHost string) (PreviewRoute, bool, error) {
	return s.createPreviewRoute(ctx, p, project, machine, key, port, expectedHost, nil)
}

func (s *Store) createPreviewRoute(ctx context.Context, p auth.Principal, project, machine, key string, port uint16, expectedHost string, proof *customerRouteProof) (PreviewRoute, bool, error) {
	var empty PreviewRoute
	if !text(key, 256) || !commandID.MatchString(machine) || port == 0 || !validPreviewHost(expectedHost) {
		return empty, false, ErrInvalid
	}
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
	if e = execLock(ctx, tx, "preview-project:"+project); e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "preview-auth:"+p.SessionID); e != nil {
		return empty, false, e
	}
	hash := previewRequestDigest(machine, port, expectedHost)
	var binding sql.NullString
	var deadline sql.NullTime
	if proof != nil {
		end, err := proof.deadline(ctx, tx, project)
		if err != nil {
			return empty, false, err
		}
		binding = sql.NullString{String: proof.reservation.BindingID, Valid: true}
		deadline = sql.NullTime{Time: end, Valid: true}
		hash = proof.digest(hash)
	}
	var old string
	var oldHash []byte
	var oldBinding sql.NullString
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256,customer_binding_id FROM preview_routes WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&old, &oldHash, &oldBinding)
	if e == nil {
		if oldBinding != binding || !bytes.Equal(oldHash, hash[:]) {
			return empty, false, ErrConflict
		}
		r, e := previewLoadBinding(ctx, tx, p, project, machine, old, proof != nil, binding)
		if e != nil {
			return empty, false, e
		}
		if proof != nil && (r.ExpectedHost != expectedHost || r.Discovery.Port != port || r.Discovery.ChallengeID != customerRouteChallenge(r.ID, hash)) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(r, true, commitPreviewRoute(ctx, tx, r, deadline))
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	if e = sessionKeyPruned(ctx, tx, "preview", project, key); e != nil {
		return empty, false, e
	}
	// SEC-08: a pruned route's host stays bound to it (its tombstone). The
	// host lock is the one migration 0088 takes on every bind and route
	// delete, so a prune of this host in another project has either
	// committed its tombstone before this check or not yet deleted the route.
	if e = execLock(ctx, tx, "preview-host:"+expectedHost); e != nil {
		return empty, false, e
	}
	var hostPruned bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM session_record_tombstones WHERE preview_host=$1)`, expectedHost).Scan(&hostPruned); e != nil {
		return empty, false, e
	}
	if hostPruned {
		return empty, false, ErrConflict
	}
	c, e := execRuntime(ctx, tx, project, machine, "")
	if e != nil {
		return empty, false, e
	}
	if e = rawAndroidGate(c); e != nil {
		return empty, false, e
	}
	// BRW-05: the project bound counts live routes only.
	var projectLive, live, machineLive int
	if e = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM preview_routes WHERE project_id=$1 AND `+previewLive+`),(SELECT count(*) FROM preview_routes WHERE auth_session_id=$2 AND `+previewLive+`),(SELECT count(*) FROM preview_routes WHERE machine_id=$3 AND `+previewLive+`)`, project, p.SessionID, machine).Scan(&projectLive, &live, &machineLive); e != nil {
		return empty, false, e
	}
	if projectLive >= MaxSessionProjectRecords || live >= 4 || machineLive >= 4 {
		return empty, false, ErrQuotaExceeded
	}
	id, e := id()
	if e != nil {
		return empty, false, e
	}
	var challenge string
	if proof != nil {
		challenge = customerRouteChallenge(id, hash)
	} else {
		challenge, e = randomPreviewID()
		if e != nil {
			return empty, false, e
		}
	}
	d := guestpreview.Discovery{Version: 1, Runtime: previewRuntime(project, c), Target: guestpreview.Target{Port: port, Protocol: guestpreview.ProtocolHTTP}, RouteID: id, ChallengeID: challenge}
	if d.Validate() != nil {
		return empty, false, ErrConflict
	}
	data, _ := json.Marshal(d)
	r, e := scanPreview(tx.QueryRowContext(ctx, `INSERT INTO preview_routes(
 id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,
 expected_host,discovery,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at,customer_binding_id)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending_discovery',$11,$12,statement_timestamp(),
 LEAST(statement_timestamp()+interval '30 minutes',(SELECT expires_at FROM auth_sessions WHERE id=$5),$13::timestamptz),
 LEAST(statement_timestamp()+interval '60 seconds',$13::timestamptz),$14
 WHERE $13::timestamptz IS NULL OR statement_timestamp() < $13
 RETURNING `+previewColumns, id, project, machine, p.User.ID, p.SessionID, c.NodeID, c.OperationID, c.AssignmentID, expectedHost, string(data), key, hash[:], deadline, binding))
	// The proof can expire while waiting for the host or runtime lock.
	if proof != nil && errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	}
	if e != nil {
		return empty, false, e
	}
	return confirmedRelease(r, false, commitPreviewRoute(ctx, tx, r, deadline))
}

// Customer discovery must still be usable when a pending route leaves the
// transaction. Ready routes no longer depend on the discovery window.
func commitPreviewRoute(ctx context.Context, tx *sql.Tx, r PreviewRoute, proofEnd sql.NullTime) error {
	if !proofEnd.Valid {
		return tx.Commit()
	}
	if r.ExpiresAt.After(proofEnd.Time) || r.DiscoveryExpiresAt.After(proofEnd.Time) {
		return ErrConflict
	}
	return commitLiveCustomerRoute(ctx, tx, r)
}

// Both creation and loadLivePreview have already checked that the locked
// route and discovery deadlines fit inside the proof window.
func commitLiveCustomerRoute(ctx context.Context, tx *sql.Tx, r PreviewRoute) error {
	start := time.Now()
	var now, deadline time.Time
	err := tx.QueryRowContext(ctx, `SELECT clock_timestamp(),
 LEAST(d.expires_at,s.expires_at,
       CASE WHEN d.phase='pending_discovery' THEN d.discovery_expires_at END)
 FROM preview_routes d JOIN auth_sessions s ON s.id=d.auth_session_id
 WHERE d.id=$1 AND s.id=$2 AND s.revoked_at IS NULL AND d.revoked_at IS NULL`,
		r.ID, r.AuthSessionID).Scan(&now, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return commitPreviewBefore(ctx, tx, start, deadline.Sub(now))
}
func randomPreviewID() (string, error) { return id() }
func (s *Store) GetPreview(ctx context.Context, p auth.Principal, project, machine, id string) (PreviewRoute, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return PreviewRoute{}, e
	}
	defer tx.Rollback()
	r, e := previewLoad(ctx, tx, p, project, machine, id, true)
	if e != nil {
		return PreviewRoute{}, e
	}
	return confirmedResult(r, tx.Commit())
}

// CompletePreviewDiscovery is callable only with a transport-verified node certificate.
// It authenticates the current enrolled identity and rechecks the owning principal.
func (s *Store) CompletePreviewDiscovery(ctx context.Context, leaf *x509.Certificate, result guestpreview.DiscoveryResult) (PreviewRoute, error) {
	return s.finishPreviewDiscovery(ctx, leaf, result, nil)
}

func (s *Store) finishPreviewDiscovery(ctx context.Context, leaf *x509.Certificate, result guestpreview.DiscoveryResult, proof *customerRouteProof) (PreviewRoute, error) {
	var empty PreviewRoute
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
	stored, e := scanPreview(tx.QueryRowContext(ctx, `SELECT `+previewColumns+` FROM preview_routes WHERE id=$1`, result.Discovery.RouteID))
	if e != nil {
		return empty, ErrUnauthorized
	}
	p := auth.Principal{User: auth.User{ID: stored.UserID}, SessionID: stored.AuthSessionID}
	r, e := loadLivePreview(ctx, tx, p, stored.Discovery.ProjectID, stored.Discovery.MachineID, stored.ID, proof)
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
	if e = tx.QueryRowContext(ctx, `SELECT discovery_authorized_at IS NOT NULL AND LEAST(discovery_expires_at,expires_at)>clock_timestamp() FROM preview_routes WHERE id=$1`, r.ID).Scan(&timely); e != nil {
		return empty, e
	}
	if !timely || r.Discovery != result.Discovery {
		return empty, ErrConflict
	}
	if r.Result != nil {
		if *r.Result != result {
			return empty, ErrConflict
		}
		return confirmedResult(r, commitPreviewDiscovery(ctx, tx, r, r.DiscoveryExpiresAt))
	}
	raw, _ := json.Marshal(result)
	r, e = scanPreview(tx.QueryRowContext(ctx, `UPDATE preview_routes SET discovery_result=$2,phase='ready' WHERE id=$1 RETURNING `+previewColumns, r.ID, string(raw)))
	if e != nil {
		return empty, e
	}
	return confirmedResult(r, commitPreviewDiscovery(ctx, tx, r, r.DiscoveryExpiresAt))
}

// Check after the write so a delay in the database cannot consume the
// remaining lease unnoticed. Include commit latency before releasing a grant.
func commitPreviewDiscovery(ctx context.Context, tx *sql.Tx, r PreviewRoute, until time.Time) error {
	start := time.Now()
	var now, deadline time.Time
	err := tx.QueryRowContext(ctx, `SELECT clock_timestamp(),
 LEAST(d.discovery_expires_at,d.expires_at,s.expires_at,$3::timestamptz)
 FROM preview_routes d JOIN auth_sessions s ON s.id=d.auth_session_id
 WHERE d.id=$1 AND s.id=$2 AND d.discovery_authorized_at IS NOT NULL
 AND s.revoked_at IS NULL AND d.revoked_at IS NULL`, r.ID, r.AuthSessionID, until).Scan(&now, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return commitPreviewBefore(ctx, tx, start, deadline.Sub(now))
}

func commitPreviewBefore(ctx context.Context, tx *sql.Tx, start time.Time, remaining time.Duration) error {
	if time.Since(start) >= remaining {
		return ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if time.Since(start) >= remaining {
		return ErrConflict
	}
	return ctx.Err()
}

func (s *Store) RevokePreview(ctx context.Context, p auth.Principal, project, machine, id string) (PreviewRoute, error) {
	return s.revokePreview(ctx, p, project, machine, id, sql.NullString{})
}

func (s *Store) revokePreview(ctx context.Context, p auth.Principal, project, machine, id string, binding sql.NullString) (PreviewRoute, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return PreviewRoute{}, e
	}
	defer tx.Rollback()
	r, e := previewLoad(ctx, tx, p, project, machine, id, false)
	if e != nil {
		return PreviewRoute{}, e
	}
	if binding.Valid {
		var matches bool
		if e = tx.QueryRowContext(ctx, "SELECT customer_binding_id IS NOT DISTINCT FROM $2::text FROM preview_routes WHERE id=$1", id, binding.String).Scan(&matches); e != nil {
			return PreviewRoute{}, e
		}
		if !matches {
			return PreviewRoute{}, ErrConflict
		}
	}
	if r.RevokedAt == nil {
		r, e = scanPreview(tx.QueryRowContext(ctx, `UPDATE preview_routes SET phase='revoked',revoked_at=clock_timestamp() WHERE id=$1 RETURNING `+previewColumns, id))
		if e != nil {
			return PreviewRoute{}, e
		}
	}
	if _, e = tx.ExecContext(ctx, `UPDATE preview_attachments SET revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE preview_id=$1`, id); e != nil {
		return PreviewRoute{}, e
	}
	return confirmedResult(r, tx.Commit())
}
