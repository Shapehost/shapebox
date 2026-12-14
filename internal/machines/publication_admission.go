package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// CreatePublication records admission and holds charges/references only. There
// is deliberately no worker dispatch, network I/O or durability completion here.
func (s *Store) CreatePublication(ctx context.Context, actor, project, snapshot, key string, backend PublicationBackend) (_ SnapshotPublication, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	return s.CreatePublicationWithFormat(ctx, actor, project, snapshot, key, backend, nil)
}

// CreatePublicationWithFormat binds the requested format to idempotency. Fresh v2 work is not enabled.
func (s *Store) CreatePublicationWithFormat(ctx context.Context, actor, project, snapshot, key string, backend PublicationBackend, format *hostruntime.PublicationFormat) (SnapshotPublication, bool, error) {
	format = clonePublicationFormat(format)
	var empty SnapshotPublication
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(snapshot) || !text(key, 256) || !backend.valid() || (format != nil && !format.Valid()) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	// An unknown or foreign snapshot is refused like a non-member before the
	// idempotency record and any capability or quota answer, so its
	// existence is not observable through the order of refusals (finding F1)
	// and a reused key cannot turn the refusal into a changed-request 409
	// (SEC-58). Snapshot rows are never deleted or moved, so a replay always
	// passes. The locked lookup below still decides; this read takes no row
	// lock and keeps the admission lock order.
	var known bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM disk_snapshots WHERE id=$1 AND project_id=$2)`, snapshot, project).Scan(&known); e != nil {
		return empty, false, e
	}
	if !known {
		return empty, false, ErrUnauthorized
	}
	request := publicationAdmissionRequest{SnapshotID: snapshot, Backend: backend, PublicationFormat: format}
	old, raw, h, e := publicationRequest(ctx, tx, project, "snapshot.publish", key, request)
	if e != nil {
		return empty, false, e
	}
	if old != "" {
		p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE operation_id=$1 AND project_id=$2`, old, project))
		if e != nil {
			return empty, false, e
		}
		return confirmedAdmission(p, true, tx.Commit())
	}
	if e = publicationFormatAdmission(format); e != nil {
		return empty, false, e
	}
	if !backend.Enabled {
		return empty, false, ErrNoCapacity
	}
	var diskQuota int64
	if e = tx.QueryRowContext(ctx, `SELECT disk_mib FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&diskQuota); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrQuotaExceeded
	} else if e != nil {
		return empty, false, e
	}
	var quota PublicationQuota
	if e = tx.QueryRowContext(ctx, `SELECT remote_mib,pending_limit FROM snapshot_publication_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&quota.RemoteMiB, &quota.PendingLimit); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrQuotaExceeded
	} else if e != nil {
		return empty, false, e
	}
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM disk_snapshots WHERE id=$1 AND project_id=$2`, snapshot, project).Scan(&node); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	} else if e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); e != nil {
		return empty, false, e
	}
	var diskCapacity int64
	var maintenance, draining bool
	if e = tx.QueryRowContext(ctx, `SELECT disk_mib,maintenance,drain_only FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&diskCapacity, &maintenance, &draining); e != nil {
		return empty, false, e
	}
	if e = qualifiedResourceCapacity(ctx, tx, node); e != nil {
		return empty, false, e
	}
	// Publication moves a bound machine's disks off a draining host.
	if maintenance && !draining {
		return empty, false, ErrNoCapacity
	}
	source, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 AND project_id=$2 FOR UPDATE`, snapshot, project))
	if e != nil {
		return empty, false, e
	}
	if source.State != "ready" || source.Manifest == nil {
		return empty, false, ErrConflict
	}
	if e = requireSnapshotBacking(ctx, tx, source); e != nil {
		return empty, false, e
	}
	command, e := loadCommand(ctx, tx, node, source.Command.SourceStartOperationID)
	if e != nil {
		return empty, false, e
	}
	if command.SHA256() != source.Command.SourceStartCommandSHA256 || command.NodeGeneration != source.Command.SourceNodeGenerationSHA256 {
		return empty, false, ErrConflict
	}
	if e = snapshotNodeReady(ctx, tx, command); e != nil {
		return empty, false, e
	}
	spec := snapshotexport.SourceSpec{ProjectID: project, SnapshotID: snapshot, SourceManifestSHA256: source.ManifestSHA256, Root: snapshotexport.DiskSpec{Bytes: source.Manifest.Root.Bytes, SHA256: source.Manifest.Root.SHA256}, Data: snapshotexport.DiskSpec{Bytes: source.Manifest.Data.Bytes, SHA256: source.Manifest.Data.SHA256}}
	if e = spec.Validate(); e != nil {
		return empty, false, ErrConflict
	}
	remote := (spec.Root.Bytes + spec.Data.Bytes + (1 << 20) - 1) >> 20
	remoteUsed, pending, e := publicationUsage(ctx, tx, project)
	if e != nil {
		return empty, false, e
	}
	if remote > quota.RemoteMiB-remoteUsed || pending >= quota.PendingLimit {
		return empty, false, ErrQuotaExceeded
	}
	var nodePending, lifetime int64
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_reservations WHERE node_id=$1 AND staging_released_at IS NULL`, node).Scan(&nodePending); e != nil {
		return empty, false, e
	}
	if nodePending >= 1 {
		return empty, false, ErrNoCapacity
	}
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publications WHERE project_id=$1`, project).Scan(&lifetime); e != nil {
		return empty, false, e
	}
	if lifetime >= publicationLifetimeLimit {
		return empty, false, ErrQuotaExceeded
	}
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publications WHERE node_id=$1`, node).Scan(&lifetime); e != nil {
		return empty, false, e
	}
	if lifetime >= publicationLifetimeLimit {
		return empty, false, ErrNoCapacity
	}
	used, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return empty, false, e
	}
	if PublicationStagingMiB > diskQuota-used.DiskMiB {
		return empty, false, ErrQuotaExceeded
	}
	used, e = usage(ctx, tx, "node_id", node)
	if e != nil {
		return empty, false, e
	}
	if PublicationStagingMiB > diskCapacity-used.DiskMiB {
		return empty, false, ErrNoCapacity
	}
	publication, e := id()
	if e != nil {
		return empty, false, e
	}
	op, e := id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	sourceJSON, _ := json.Marshal(spec)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'snapshot.publish',$3,$4,$5)`, op, project, key, h, string(raw)); e != nil {
		return empty, false, e
	}
	version, manifestFormat, encoderProfile := publicationFormatColumns(format)
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,created_at,issuer_user_id,manifest_version,manifest_format,encoder_profile) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`, publication, op, project, snapshot, node, backend.ID, backend.ConfigSHA256, backend.Scope, spec.SourceManifestSHA256, string(sourceJSON), remote, PublicationStagingMiB, now, actor, version, manifestFormat, encoderProfile); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_publication_reservations(publication_id,project_id,node_id,remote_mib,staging_mib) VALUES($1,$2,$3,$4,$5)`, publication, project, node, remote, PublicationStagingMiB); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_transfer_references(publication_id,snapshot_id,node_id,project_id) VALUES($1,$2,$3,$4)`, publication, snapshot, node, project); e != nil {
		return empty, false, e
	}
	event, e := id()
	if e != nil {
		return empty, false, e
	}
	payload, _ := json.Marshal(map[string]string{"operation_id": op, "publication_id": publication})
	if _, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, event, op, string(payload)); e != nil {
		return empty, false, e
	}
	p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1`, publication))
	if e != nil {
		return empty, false, e
	}
	return confirmedAdmission(p, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "publication.create", audit.OutcomeAccepted).Target(project, publication).Operation(op).With("snapshot_id", snapshot)))
}

type publicationAdmissionRequest struct {
	SnapshotID        string                         `json:"snapshot_id"`
	Backend           PublicationBackend             `json:"backend"`
	PublicationFormat *hostruntime.PublicationFormat `json:"publication_format,omitempty"`
}
