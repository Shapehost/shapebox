package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// PublicationBackend is trusted operator configuration supplied by an internal
// caller, never decoded from a tenant request. It contains no endpoint or secret.
// Scope labels placement intent only; neither label establishes remote durability.
type PublicationBackend struct {
	ID           string `json:"id"`
	ConfigSHA256 string `json:"config_sha256"`
	Scope        string `json:"scope"`
	Enabled      bool   `json:"-"`
}

func (b PublicationBackend) valid() bool {
	return publicationBackendPattern.MatchString(b.ID) && commandHash.MatchString(b.ConfigSHA256) && (b.Scope == "local" || b.Scope == "independent_unqualified")
}

var publicationBackendPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

const PublicationStagingMiB int64 = 40
const publicationLifetimeLimit = 1024

type PublicationQuota struct {
	RemoteMiB    int64 `json:"remote_mib"`
	PendingLimit int64 `json:"pending_limit"`
}
type SnapshotPublication struct {
	PublicationFormat     *hostruntime.PublicationFormat `json:"publication_format,omitempty"`
	ID                    string                         `json:"id"`
	OperationID           string                         `json:"operation_id"`
	ProjectID             string                         `json:"project_id"`
	SnapshotID            string                         `json:"snapshot_id"`
	NodeID                string                         `json:"node_id"`
	Backend               PublicationBackend             `json:"backend"`
	SourceManifestSHA256  string                         `json:"source_manifest_sha256"`
	Source                snapshotexport.SourceSpec      `json:"source"`
	RemoteMiB             int64                          `json:"remote_mib"`
	StagingMiB            int64                          `json:"staging_mib"`
	RemoteCleanupRequired bool                           `json:"remote_cleanup_required,omitempty"`
	State                 string                         `json:"state"`
	DispatchStartedAt     *time.Time                     `json:"dispatch_started_at,omitempty"`
	CreatedAt             time.Time                      `json:"created_at"`
	CanceledAt            *time.Time                     `json:"canceled_at,omitempty"`
	CancelOperationID     string                         `json:"cancel_operation_id,omitempty"`
	// GetPublication and SnapshotRecovery set CancellationRefusal when the node refuses to
	// journal this publication's cancellation (for example node_journal_full).
	CancellationRefusal *PublicationCancellationRefusal `json:"cancellation_refusal,omitempty"`
}

const publicationColumns = `id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,dispatch_started_at,created_at,canceled_at,COALESCE(cancel_operation_id,''),manifest_version,manifest_format,encoder_profile`

func scanPublication(row scanner) (SnapshotPublication, error) {
	var p SnapshotPublication
	var raw []byte
	var format hostruntime.PublicationFormat
	e := row.Scan(&p.ID, &p.OperationID, &p.ProjectID, &p.SnapshotID, &p.NodeID, &p.Backend.ID, &p.Backend.ConfigSHA256, &p.Backend.Scope, &p.SourceManifestSHA256, &raw, &p.RemoteMiB, &p.StagingMiB, &p.State, &p.DispatchStartedAt, &p.CreatedAt, &p.CanceledAt, &p.CancelOperationID, &format.Version, &format.Format, &format.EncoderProfile)
	if e != nil {
		return p, e
	}
	if format.Version != 1 || format.Format != "raw-zero-v1" || format.EncoderProfile != "" {
		if !format.Valid() {
			return SnapshotPublication{}, ErrConflict
		}
		p.PublicationFormat = &format
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > 65536 || d.Decode(&p.Source) != nil || p.Source.Validate() != nil || !p.Backend.valid() || !commandID.MatchString(p.ID) || !commandID.MatchString(p.OperationID) || !text(p.NodeID, 128) || p.Source.ProjectID != p.ProjectID || p.Source.SnapshotID != p.SnapshotID || p.Source.SourceManifestSHA256 != p.SourceManifestSHA256 || p.RemoteMiB != (p.Source.Root.Bytes+p.Source.Data.Bytes+(1<<20)-1)>>20 || p.StagingMiB != PublicationStagingMiB || p.CreatedAt.IsZero() {
		return SnapshotPublication{}, ErrConflict
	}
	if p.State == "pending" || p.State == "verified" || p.State == "released" {
		if p.CanceledAt != nil || p.CancelOperationID != "" || (p.State != "pending" && p.DispatchStartedAt == nil) {
			return SnapshotPublication{}, ErrConflict
		}
	} else if p.State == "canceling" || p.State == "canceled_dispatched" {
		if p.DispatchStartedAt == nil || !commandID.MatchString(p.CancelOperationID) || (p.State == "canceling" && p.CanceledAt != nil) || (p.State == "canceled_dispatched" && (p.CanceledAt == nil || p.CanceledAt.Before(p.CreatedAt))) {
			return SnapshotPublication{}, ErrConflict
		}
		p.RemoteCleanupRequired = true
	} else if p.State != "canceled" || p.CanceledAt == nil || p.CanceledAt.Before(p.CreatedAt) || !commandID.MatchString(p.CancelOperationID) || p.DispatchStartedAt != nil {
		return SnapshotPublication{}, ErrConflict
	}
	return p, nil
}
func publicationRequest(ctx context.Context, tx *sql.Tx, project, action, key string, request any) (string, []byte, []byte, error) {
	raw, e := json.Marshal(request)
	if e != nil {
		return "", nil, nil, e
	}
	h := sha256.Sum256(raw)
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, action+":"+project+":"+key); e != nil {
		return "", nil, nil, e
	}
	var op string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action=$2 AND idempotency_key=$3`, project, action, key).Scan(&op, &old)
	if e == nil {
		if !bytes.Equal(old, h[:]) {
			return "", nil, nil, ErrConflict
		}
		return op, raw, h[:], nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", nil, nil, e
	}
	return "", raw, h[:], nil
}
func publicationUsage(ctx context.Context, tx *sql.Tx, project string) (int64, int64, error) {
	var remote, pending int64
	e := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(remote_mib) FILTER (WHERE remote_released_at IS NULL),0),count(*) FILTER (WHERE staging_released_at IS NULL) FROM snapshot_publication_reservations WHERE project_id=$1`, project).Scan(&remote, &pending)
	return remote, pending, e
}
func (s *Store) ConfigurePublicationQuota(ctx context.Context, actor, project string, q PublicationQuota) error {
	if !text(actor, 128) || !text(project, 128) || q.RemoteMiB < 0 || q.RemoteMiB > 1<<40 || q.PendingLimit < 0 || q.PendingLimit > 64 {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return e
	}
	var existing string
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&existing); errors.Is(e, sql.ErrNoRows) {
		return ErrQuotaExceeded
	} else if e != nil {
		return e
	}
	// The machine quota row serializes first configuration and every admission.
	remote, pending, e := publicationUsage(ctx, tx, project)
	if e != nil {
		return e
	}
	if q.RemoteMiB < remote || q.PendingLimit < pending {
		return ErrConflict
	}
	var previous PublicationQuota
	e = tx.QueryRowContext(ctx, `SELECT remote_mib,pending_limit FROM snapshot_publication_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&previous.RemoteMiB, &previous.PendingLimit)
	existed := e == nil
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_publication_quotas(project_id,remote_mib,pending_limit) VALUES($1,$2,$3) ON CONFLICT(project_id) DO UPDATE SET remote_mib=EXCLUDED.remote_mib,pending_limit=EXCLUDED.pending_limit`, project, q.RemoteMiB, q.PendingLimit); e != nil {
		return e
	}
	// SEC-07: no actor and no previous value before.
	ev := audit.Admin(actor, "quota.publication.set", audit.OutcomeSucceeded).Target(project, project).With("remote_mib", q.RemoteMiB, "pending_limit", q.PendingLimit)
	if existed {
		ev = ev.With("previous_remote_mib", previous.RemoteMiB, "previous_pending_limit", previous.PendingLimit)
	}
	return audit.RecordAndCommit(ctx, tx, ev)
}
func (s *Store) GetPublication(ctx context.Context, actor, project, id string) (SnapshotPublication, error) {
	var empty SnapshotPublication
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(id) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND project_id=$2`, id, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	if p.State == "canceling" {
		if p.CancellationRefusal, e = publicationCancellationRefusal(ctx, tx, p.ID); e != nil {
			return empty, e
		}
	}
	return confirmedResult(p, tx.Commit())
}
func (s *Store) ListPublications(ctx context.Context, actor, project string) ([]SnapshotPublication, error) {
	if !text(actor, 128) || !text(project, 128) {
		return nil, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE project_id=$1 ORDER BY created_at,id LIMIT 1025`, project)
	if e != nil {
		return nil, e
	}
	out := []SnapshotPublication{}
	for rows.Next() {
		p, e := scanPublication(rows)
		if e != nil {
			rows.Close()
			return nil, e
		}
		out = append(out, p)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	if len(out) > publicationLifetimeLimit {
		return nil, ErrConflict
	}
	return confirmedResult(out, tx.Commit())
}

func clonePublicationFormat(f *hostruntime.PublicationFormat) *hostruntime.PublicationFormat {
	if f == nil {
		return nil
	}
	v := *f
	return &v
}
func samePublicationFormat(a, b *hostruntime.PublicationFormat) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// Fresh compressed work remains disabled until compatibility and process memory enforcement are qualified.
func publicationFormatAdmission(f *hostruntime.PublicationFormat) error {
	if f != nil {
		return ErrNoCapacity
	}
	return nil
}

func publicationFormatColumns(f *hostruntime.PublicationFormat) (int, string, string) {
	if f == nil {
		return 1, "raw-zero-v1", ""
	}
	return f.Version, f.Format, f.EncoderProfile
}
