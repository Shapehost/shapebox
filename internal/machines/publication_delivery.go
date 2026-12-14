package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type PublicationAuthorization struct {
	Grant executiongrant.Grant `json:"grant"`
}
type PublicationResult struct {
	Command        hostruntime.ExportCommand `json:"command"`
	ManifestSHA256 string                    `json:"manifest_sha256"`
}
type PublicationCompletion struct {
	PublicationID string                     `json:"publication_id"`
	OperationID   string                     `json:"operation_id"`
	CommandSHA256 string                     `json:"command_sha256"`
	State         string                     `json:"state"`
	Decision      hostruntime.ExportDecision `json:"decision"`
	CompletedAt   time.Time                  `json:"completed_at"`
	ReleasedAt    *time.Time                 `json:"released_at,omitempty"`
}

func (r PublicationResult) Valid() bool {
	return r.Command.Valid() && commandHash.MatchString(r.ManifestSHA256)
}
func (v PublicationCompletion) ValidFor(c hostruntime.ExportCommand) bool {
	return c.Valid() && v.PublicationID == c.PublicationID && v.OperationID == c.OperationID && v.CommandSHA256 == c.SHA256() && v.Decision.ValidFor(c) && v.Decision.Outcome == "verified" && !v.CompletedAt.IsZero() && ((v.State == "verified" && v.ReleasedAt == nil) || (v.State == "released" && v.ReleasedAt != nil && !v.ReleasedAt.Before(v.CompletedAt)))
}

// Resolve identity without acquiring node locks, then take quota -> node ->
// snapshot -> publication locks, matching admission/cancellation. Fresh authority
// first takes the same membership locks as user admission.
func publicationLock(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id string, fresh bool) (SnapshotPublication, error) {
	return publicationLockFor(ctx, tx, leaf, id, fresh, false)
}

// publicationLockFor takes the shared lock order. A publication whose node
// journal record is retired is refused (ErrConflict) unless allowRetired: the
// node has freed the record, so no node export request for it is valid.
func publicationLockFor(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id string, fresh, allowRetired bool) (SnapshotPublication, error) {
	var z SnapshotPublication
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return z, e
	}
	var project, snapshot, issuer string
	e = tx.QueryRowContext(ctx, `SELECT project_id,snapshot_id,COALESCE(issuer_user_id,'') FROM snapshot_publications WHERE id=$1 AND node_id=$2`, id, node).Scan(&project, &snapshot, &issuer)
	if errors.Is(e, sql.ErrNoRows) {
		return z, ErrUnauthorized
	}
	if e != nil {
		return z, e
	}
	if fresh {
		if issuer == "" {
			return z, ErrUnauthorized
		}
		if e = member(ctx, tx, issuer, project, true); e != nil {
			return z, e
		}
	}
	var locked string
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked); e != nil {
		return z, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM snapshot_publication_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked); e != nil {
		return z, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return z, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM disk_snapshots WHERE id=$1 FOR UPDATE`, snapshot).Scan(&locked); e != nil {
		return z, e
	}
	p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND node_id=$2 FOR UPDATE`, id, node))
	if e != nil || allowRetired {
		return p, e
	}
	retired, e := publicationRetired(ctx, tx, p.ID)
	if e != nil {
		return z, e
	}
	if retired {
		return z, ErrConflict
	}
	return p, nil
}
func publicationCommand(ctx context.Context, tx *sql.Tx, p SnapshotPublication) (hostruntime.ExportCommand, error) {
	var z hostruntime.ExportCommand
	source, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1`, p.SnapshotID))
	if e != nil {
		return z, e
	}
	if source.State != "ready" || source.Manifest == nil || source.ManifestSHA256 != p.SourceManifestSHA256 {
		return z, ErrConflict
	}
	c := hostruntime.ExportCommand{Version: 1, PublicationFormat: clonePublicationFormat(p.PublicationFormat), PublicationID: p.ID, OperationID: p.OperationID, ProjectID: p.ProjectID, SnapshotID: p.SnapshotID, SnapshotManifestSHA256: p.SourceManifestSHA256, NodeID: p.NodeID, NodeGenerationSHA256: source.Command.SourceNodeGenerationSHA256, QualifiedProfileSHA256: source.Command.QualifiedProfileSHA256, BackendID: p.Backend.ID, BackendConfigSHA256: p.Backend.ConfigSHA256, BackendScope: p.Backend.Scope, Source: p.Source, StagingMiB: p.StagingMiB, RemoteMiB: p.RemoteMiB}
	if p.PublicationFormat != nil {
		c.Version = 2
	}
	if !c.Valid() {
		return z, ErrConflict
	}
	return c, nil
}
func publicationFresh(ctx context.Context, tx *sql.Tx, p SnapshotPublication, backend PublicationBackend) error {
	if e := publicationFormatAdmission(p.PublicationFormat); e != nil {
		return e
	}
	if !backend.Enabled || !backend.valid() || backend.ID != p.Backend.ID || backend.ConfigSHA256 != p.Backend.ConfigSHA256 || backend.Scope != p.Backend.Scope {
		return ErrNoCapacity
	}
	if p.State != "pending" {
		return ErrConflict
	}
	if e := publicationCollectionIdle(ctx, tx, p.ProjectID); e != nil {
		return e
	}
	var operationState string
	var operationRevision int64
	if e := tx.QueryRowContext(ctx, `SELECT status,revision FROM operations WHERE id=$1 FOR SHARE`, p.OperationID).Scan(&operationState, &operationRevision); e != nil {
		return e
	}
	if p.DispatchStartedAt == nil {
		if operationState != "pending" || operationRevision != 0 {
			return ErrConflict
		}
	} else if operationState != "running" || operationRevision != 1 {
		return ErrConflict
	}
	var held bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_publication_reservations r JOIN snapshot_transfer_references f ON f.publication_id=r.publication_id WHERE r.publication_id=$1 AND r.remote_released_at IS NULL AND r.staging_released_at IS NULL AND f.released_at IS NULL)`, p.ID).Scan(&held); e != nil {
		return e
	}
	if !held {
		return ErrConflict
	}
	var maintenance, draining bool
	if e := tx.QueryRowContext(ctx, `SELECT maintenance,drain_only FROM node_capacities WHERE node_id=$1 FOR SHARE`, p.NodeID).Scan(&maintenance, &draining); e != nil {
		return e
	}
	if maintenance && !draining {
		return ErrNoCapacity
	}
	source, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1`, p.SnapshotID))
	if e != nil {
		return e
	}
	if source.State != "ready" || source.ManifestSHA256 != p.SourceManifestSHA256 {
		return ErrConflict
	}
	if e = requireSnapshotBacking(ctx, tx, source); e != nil {
		return e
	}
	command, e := loadCommand(ctx, tx, p.NodeID, source.Command.SourceStartOperationID)
	if e != nil {
		return e
	}
	if command.SHA256() != source.Command.SourceStartCommandSHA256 {
		return ErrConflict
	}
	return snapshotNodeReady(ctx, tx, command)
}
func loadPublicationCommand(ctx context.Context, tx *sql.Tx, p SnapshotPublication) (hostruntime.ExportCommand, error) {
	var c hostruntime.ExportCommand
	var raw []byte
	var hash string
	e := tx.QueryRowContext(ctx, `SELECT command,command_sha256 FROM snapshot_publication_dispatch WHERE publication_id=$1`, p.ID).Scan(&raw, &hash)
	if e != nil {
		return c, e
	}
	return decodePublicationCommand(p, raw, hash)
}
func decodePublicationCommand(p SnapshotPublication, raw []byte, hash string) (hostruntime.ExportCommand, error) {
	var c hostruntime.ExportCommand
	if len(raw) > 65536 || json.Unmarshal(raw, &c) != nil || !c.Valid() || c.SHA256() != hash || c.PublicationID != p.ID || c.OperationID != p.OperationID || c.ProjectID != p.ProjectID || c.NodeID != p.NodeID || c.SnapshotID != p.SnapshotID || c.Source != p.Source || c.SnapshotManifestSHA256 != p.SourceManifestSHA256 || !samePublicationFormat(c.PublicationFormat, p.PublicationFormat) || c.BackendID != p.Backend.ID || c.BackendConfigSHA256 != p.Backend.ConfigSHA256 || c.BackendScope != p.Backend.Scope || c.StagingMiB != p.StagingMiB || c.RemoteMiB != p.RemoteMiB {
		return hostruntime.ExportCommand{}, ErrConflict
	}
	return c, nil
}
func publicationTransition(ctx context.Context, tx *sql.Tx, op, target string, revision int64, raw []byte) error {
	var current string
	var rev int64
	if e := tx.QueryRowContext(ctx, `SELECT status,revision FROM operations WHERE id=$1 FOR UPDATE`, op).Scan(&current, &rev); e != nil {
		return e
	}
	want := "pending"
	if revision == 1 {
		want = "running"
	}
	if rev != revision || current != want {
		return ErrConflict
	}
	h := sha256.Sum256(raw)
	if _, e := tx.ExecContext(ctx, `UPDATE operations SET status=$2,revision=$3,observed_state=$4 WHERE id=$1`, op, target, revision+1, string(raw)); e != nil {
		return e
	}
	if _, e := tx.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,observed_state) VALUES($1,$2,$3,$4,$5,$6,$7)`, op, "publication:"+target, h[:], revision, revision+1, target, string(raw)); e != nil {
		return e
	}
	payload, _ := json.Marshal(map[string]any{"operation_id": op, "revision": revision + 1, "status": target})
	return observationEvent(ctx, tx, op, "operation.transitioned", revision+1, payload)
}
func (s *Store) NextPublication(ctx context.Context, leaf *x509.Certificate, backend PublicationBackend) (*hostruntime.ExportCommand, error) {
	// The unlocked discovery query grants no authority. Every selected identity is
	// re-read and authenticated under the shared lock order below.
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT id,state FROM snapshot_publications WHERE node_id=$1 AND state IN ('pending','verified') ORDER BY created_at,id LIMIT 1025`, node)
	if e != nil {
		return nil, e
	}
	type candidate struct{ id, state string }
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if e = rows.Scan(&c.id, &c.state); e != nil {
			rows.Close()
			return nil, e
		}
		candidates = append(candidates, c)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	if len(candidates) > 1024 {
		return nil, ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	if len(candidates) == 0 {
		check, e := s.db.BeginTx(ctx, nil)
		if e != nil {
			return nil, e
		}
		defer check.Rollback()
		if e = authenticate(ctx, check, leaf, node); e != nil {
			return nil, e
		}
		return nil, check.Commit()
	}
	for _, candidate := range candidates {
		command, e := s.dispatchPublication(ctx, leaf, candidate.id, backend, candidate.state == "pending")
		if e == nil {
			return &command, nil
		}
		if !errors.Is(e, ErrNoCapacity) && !errors.Is(e, ErrConflict) && !errors.Is(e, ErrUnauthorized) {
			return nil, e
		}
	}
	// Authenticate even when each candidate was denied on membership/backend.
	check, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer check.Rollback()
	if e = authenticate(ctx, check, leaf, node); e != nil {
		return nil, e
	}
	return nil, check.Commit()
}
func (s *Store) dispatchPublication(ctx context.Context, leaf *x509.Certificate, id string, backend PublicationBackend, fresh bool) (hostruntime.ExportCommand, error) {
	var z hostruntime.ExportCommand
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	p, e := publicationLock(ctx, tx, leaf, id, fresh)
	if e != nil {
		return z, e
	}
	if p.State == "verified" {
		c, e := loadPublicationCommand(ctx, tx, p)
		if e != nil {
			return z, e
		}
		return confirmedResult(c, tx.Commit())
	}
	if !fresh {
		return z, ErrConflict
	}
	if e = publicationFresh(ctx, tx, p, backend); e != nil {
		return z, e
	}
	if p.DispatchStartedAt != nil {
		c, e := loadPublicationCommand(ctx, tx, p)
		if e != nil {
			return z, e
		}
		return confirmedResult(c, tx.Commit())
	}
	c, e := publicationCommand(ctx, tx, p)
	if e != nil {
		return z, e
	}
	raw, _ := json.Marshal(c)
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256) VALUES($1,$2,$3)`, p.ID, string(raw), c.SHA256()); e != nil {
		return z, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publications SET dispatch_started_at=clock_timestamp() WHERE id=$1`, p.ID); e != nil {
		return z, e
	}
	if e = publicationTransition(ctx, tx, p.OperationID, "running", 0, raw); e != nil {
		return z, e
	}
	return confirmedResult(c, tx.Commit())
}
func (s *Store) AuthorizePublication(ctx context.Context, leaf *x509.Certificate, id, hash, scope string, backend PublicationBackend) (PublicationAuthorization, error) {
	var z PublicationAuthorization
	fresh := scope == executiongrant.SnapshotExportBeginScope || scope == executiongrant.SnapshotExportReadScope
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) || (!fresh && scope != executiongrant.SnapshotExportReleaseScope) {
		return z, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	p, e := publicationLock(ctx, tx, leaf, id, fresh)
	if e != nil {
		return z, e
	}
	c, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return z, e
	}
	if c.SHA256() != hash {
		return z, ErrConflict
	}
	signedHash := hash
	if fresh {
		if e = publicationFresh(ctx, tx, p, backend); e != nil {
			return z, e
		}
	} else {
		if p.State == "canceling" || p.State == "canceled_dispatched" {
			completion, e := loadPublicationCancellationCompletion(ctx, tx, p, c, false)
			if e != nil {
				return z, e
			}
			signedHash = completion.Decision.SHA256()
		} else {
			if p.State != "verified" && p.State != "released" {
				return z, ErrConflict
			}
			completion, e := loadPublicationCompletion(ctx, tx, p, c, false)
			if e != nil {
				return z, e
			}
			signedHash = completion.Decision.SHA256()
		}
	}
	var sourceMachine string
	if e = tx.QueryRowContext(ctx, `SELECT source_machine_id FROM disk_snapshots WHERE id=$1`, c.SnapshotID).Scan(&sourceMachine); e != nil {
		return z, e
	}
	if e = rebootUnfenced(ctx, tx, sourceMachine); e != nil {
		return z, e
	}
	g, e := s.signer.SignSnapshotExport(scope, signedHash, c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now().UTC())
	if e != nil {
		return z, e
	}
	return confirmedResult(PublicationAuthorization{Grant: g}, tx.Commit())
}
func loadPublicationCompletion(ctx context.Context, tx *sql.Tx, p SnapshotPublication, c hostruntime.ExportCommand, released bool) (PublicationCompletion, error) {
	var v PublicationCompletion
	var raw []byte
	column := "completion"
	if released {
		column = "released_completion"
	}
	if e := tx.QueryRowContext(ctx, `SELECT `+column+` FROM snapshot_publication_dispatch WHERE publication_id=$1`, p.ID).Scan(&raw); e != nil {
		return v, e
	}
	return decodePublicationCompletion(c, raw, released)
}
func decodePublicationCompletion(c hostruntime.ExportCommand, raw []byte, released bool) (PublicationCompletion, error) {
	var v PublicationCompletion
	if len(raw) > 65536 || json.Unmarshal(raw, &v) != nil || !v.ValidFor(c) || (released && v.State != "released") || (!released && v.State != "verified") {
		return PublicationCompletion{}, ErrConflict
	}
	return v, nil
}
func (s *Store) CompletePublication(ctx context.Context, leaf *x509.Certificate, result PublicationResult) (PublicationCompletion, bool, error) {
	var z PublicationCompletion
	if !result.Valid() {
		return z, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, false, e
	}
	defer tx.Rollback()
	p, e := publicationLock(ctx, tx, leaf, result.Command.PublicationID, false)
	if e != nil {
		return z, false, e
	}
	c, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return z, false, e
	}
	if c.SHA256() != result.Command.SHA256() {
		return z, false, ErrConflict
	}
	raw, _ := json.Marshal(result)
	hash := sha256.Sum256(raw)
	var old []byte
	if e = tx.QueryRowContext(ctx, `SELECT result_sha256 FROM snapshot_publication_dispatch WHERE publication_id=$1 FOR UPDATE`, p.ID).Scan(&old); e != nil {
		return z, false, e
	}
	if old != nil {
		if !bytes.Equal(old, hash[:]) {
			return z, false, ErrConflict
		}
		v, e := loadPublicationCompletion(ctx, tx, p, c, false)
		if e != nil {
			return z, false, e
		}
		return confirmedRelease(v, true, tx.Commit())
	}
	if p.State != "pending" || p.DispatchStartedAt == nil {
		return z, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return z, false, e
	}
	v := PublicationCompletion{PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), State: "verified", Decision: hostruntime.ExportDecision{Version: 1, PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), Outcome: "verified", ManifestSHA256: result.ManifestSHA256}, CompletedAt: now.UTC()}
	completion, _ := json.Marshal(v)
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_dispatch SET result=$2,result_sha256=$3,completion=$4 WHERE publication_id=$1`, p.ID, string(raw), hash[:], string(completion)); e != nil {
		return z, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publications SET state='verified' WHERE id=$1`, p.ID); e != nil {
		return z, false, e
	}
	if e = publicationTransition(ctx, tx, p.OperationID, "succeeded", 1, completion); e != nil {
		return z, false, e
	}
	return confirmedRelease(v, false, audit.RecordAndCommit(ctx, tx, completionEvent(leaf, p.NodeID, "publication.create", p.ProjectID, p.ID, p.OperationID, hash[:])))
}
func (s *Store) CompletePublicationRelease(ctx context.Context, leaf *x509.Certificate, status hostruntime.ExportStatus) (PublicationCompletion, bool, error) {
	var z PublicationCompletion
	c := status.Command
	if !status.ValidFor(c) || status.State != "released" || status.Decision == nil || status.Decision.Outcome != "verified" {
		return z, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, false, e
	}
	defer tx.Rollback()
	p, e := publicationLock(ctx, tx, leaf, c.PublicationID, false)
	if e != nil {
		return z, false, e
	}
	stored, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return z, false, e
	}
	if stored.SHA256() != c.SHA256() {
		return z, false, ErrConflict
	}
	v, e := loadPublicationCompletion(ctx, tx, p, c, false)
	if e != nil {
		return z, false, e
	}
	if v.Decision.SHA256() != status.Decision.SHA256() {
		return z, false, ErrConflict
	}
	raw, _ := json.Marshal(status)
	hash := sha256.Sum256(raw)
	var old []byte
	if e = tx.QueryRowContext(ctx, `SELECT release_sha256 FROM snapshot_publication_dispatch WHERE publication_id=$1 FOR UPDATE`, p.ID).Scan(&old); e != nil {
		return z, false, e
	}
	if old != nil {
		if !bytes.Equal(old, hash[:]) {
			return z, false, ErrConflict
		}
		v, e = loadPublicationCompletion(ctx, tx, p, c, true)
		if e != nil {
			return z, false, e
		}
		return confirmedRelease(v, true, tx.Commit())
	}
	if p.State != "verified" {
		return z, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return z, false, e
	}
	now = now.UTC()
	v.State = "released"
	v.ReleasedAt = &now
	for _, q := range []string{`UPDATE snapshot_publication_reservations SET staging_released_at=$2 WHERE publication_id=$1 AND staging_released_at IS NULL AND remote_released_at IS NULL`, `UPDATE snapshot_transfer_references SET released_at=$2 WHERE publication_id=$1 AND released_at IS NULL`} {
		r, e := tx.ExecContext(ctx, q, p.ID, now)
		if e != nil {
			return z, false, e
		}
		n, e := r.RowsAffected()
		if e != nil {
			return z, false, e
		}
		if n != 1 {
			return z, false, ErrConflict
		}
	}
	completion, _ := json.Marshal(v)
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_dispatch SET release_receipt=$2,release_sha256=$3,released_completion=$4 WHERE publication_id=$1`, p.ID, string(raw), hash[:], string(completion)); e != nil {
		return z, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publications SET state='released' WHERE id=$1`, p.ID); e != nil {
		return z, false, e
	}
	return confirmedRelease(v, false, tx.Commit())
}
