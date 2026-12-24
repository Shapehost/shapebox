package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Retention bounds are trusted control-plane policy, never tenant input.
const (
	MinPublicationRetentionGrace     = time.Hour
	MaxPublicationRetentionGrace     = 365 * 24 * time.Hour
	DefaultPublicationRetentionGrace = 7 * 24 * time.Hour
	publicationCollectionRecheck     = time.Minute
	// PublicationCollectionLease is how long a hand-out of a started collection
	// fences reassignment. Nodes bound one collection run to
	// PublicationCollectionRunLimit, measured from before they request the
	// plan, so a previous collector's run has ended before the lease expires.
	PublicationCollectionLease    = time.Hour
	PublicationCollectionRunLimit = 15 * time.Minute
	// PublicationCollectionReportReserve is the tail of a run kept for
	// reporting progress: deletions stop this long before the run limit.
	PublicationCollectionReportReserve = time.Minute
)

// PublicationTombstone is the durable deletion record. A live tombstone fences
// new restore admission immediately; remote objects remain, and remain charged,
// until a fenced collection is reported after GraceUntil. RevokedAt is only
// possible before collection starts.
type PublicationTombstone struct {
	PublicationID       string                       `json:"publication_id"`
	OperationID         string                       `json:"operation_id"`
	ProjectID           string                       `json:"project_id"`
	NodeID              string                       `json:"node_id"`
	CollectorNodeID     string                       `json:"collector_node_id"`
	RequestedBy         string                       `json:"requested_by"`
	TombstonedAt        time.Time                    `json:"tombstoned_at"`
	GraceUntil          time.Time                    `json:"grace_until"`
	DeferredReason      string                       `json:"deferred_reason,omitempty"`
	RevokedAt           *time.Time                   `json:"revoked_at,omitempty"`
	RevokeOperationID   string                       `json:"revoke_operation_id,omitempty"`
	CollectionStartedAt *time.Time                   `json:"collection_started_at,omitempty"`
	CollectionAttempts  int                          `json:"collection_attempts"`
	CollectionLease     *time.Time                   `json:"collection_lease_until,omitempty"`
	CollectedAt         *time.Time                   `json:"collected_at,omitempty"`
	Collection          *PublicationCollectionResult `json:"collection,omitempty"`
	// StrandedReason says why a due tombstone is not handed out although it
	// records no deferred_reason (one of PublicationStrandedReasons). It is
	// derived when read from the collector's last collection request; it is
	// set only by GetPublicationTombstone and is never stored.
	StrandedReason string `json:"stranded_reason,omitempty"`
	// Credential holder evidence (SNP-06/SNP-13 S1), also set only by
	// GetPublicationTombstone: the collector's live holder role for the
	// publication's identity, the role it last reported from its own backend
	// file, and the number of live collector holders of that identity on
	// non-revoked nodes of the project's pool. None of them changes selection.
	CollectorHolderRole   string `json:"collector_holder_role,omitempty"`
	CollectorReportedRole string `json:"collector_reported_role,omitempty"`
	CollectorHolders      *int   `json:"collector_holders,omitempty"`
}

// PublicationCollection is node work. It names objects only through publication
// identities; the node derives keys inside its configured namespace. NodeID is
// the assigned collector, which is the source node unless an administrator
// reassigned collection after that node was revoked or declared lost.
type PublicationCollection struct {
	PublicationID        string                             `json:"publication_id"`
	TombstoneOperationID string                             `json:"tombstone_operation_id"`
	ProjectID            string                             `json:"project_id"`
	NodeID               string                             `json:"node_id"`
	Backend              PublicationBackend                 `json:"backend"`
	Plan                 snapshotpublication.CollectionPlan `json:"plan"`
	PlanSHA256           string                             `json:"plan_sha256"`
}
type PublicationCollectionResult struct {
	PublicationID        string                               `json:"publication_id"`
	TombstoneOperationID string                               `json:"tombstone_operation_id"`
	PlanSHA256           string                               `json:"plan_sha256"`
	Report               snapshotpublication.CollectionReport `json:"report"`
}

func planDigest(p snapshotpublication.CollectionPlan) string {
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Valid binds a collection to its own plan digest and target.
func (c PublicationCollection) Valid() bool {
	return commandID.MatchString(c.PublicationID) && commandID.MatchString(c.TombstoneOperationID) && text(c.ProjectID, 128) && text(c.NodeID, 128) && c.Backend.valid() && c.Plan.Valid() && c.Plan.Target.ID == c.PublicationID && c.Plan.Target.Source.ProjectID == c.ProjectID && c.PlanSHA256 == planDigest(c.Plan)
}

// ValidFor requires the report to describe a completed collection of exactly
// this collection's target: manifest deleted last (or already absent) and its
// absence verified by readback. A sweep report carries the digest of the
// manifest it found, if any, because a sweep target is never pinned.
func (r PublicationCollectionResult) ValidFor(c PublicationCollection) bool {
	report := r.Report
	if !c.Valid() || r.PublicationID != c.PublicationID || r.TombstoneOperationID != c.TombstoneOperationID || r.PlanSHA256 != c.PlanSHA256 || report.PublicationID != c.PublicationID || report.Sweep != c.Plan.Sweep || !report.ManifestAbsenceChecked || report.ManifestDeleted == report.ManifestAbsentBefore {
		return false
	}
	// Bound the total first. Adding two node-supplied counts could wrap
	// and release the charge on a report with impossible accounting.
	if report.TargetChunks < 0 || report.TargetChunks > snapshotpublication.MaxCollectionCount ||
		report.DeletedChunks < 0 || report.DeletedChunks > report.TargetChunks ||
		report.RetainedSharedChunks != report.TargetChunks-report.DeletedChunks {
		return false
	}
	if !c.Plan.Sweep {
		if report.ManifestSHA256 != c.Plan.Target.ManifestSHA256 || report.TargetChunks > snapshotexport.MaxChunks || report.ForeignManifests != 0 {
			return false
		}
		// After a lost completion the ordinary collector can return at
		// the initial lookup. A sweep must still account for orphan chunks.
		if report.ManifestAbsentBefore {
			return report.TargetChunks == 0 && report.ProtectorsRead == 0 && report.ProtectorsAbsent == 0
		}
	} else if report.ManifestAbsentBefore != (report.ManifestSHA256 == "") || (report.ManifestSHA256 != "" && !commandHash.MatchString(report.ManifestSHA256)) {
		return false
	}
	// Every planned protector is either read or absent. Only unpinned
	// publications can be absent, even on a resumed sweep.
	unpinned := 0
	for _, ref := range c.Plan.Protectors {
		if ref.ManifestSHA256 == "" {
			unpinned++
		}
	}
	if report.ProtectorsAbsent < 0 || report.ProtectorsAbsent > unpinned ||
		report.ProtectorsRead != len(c.Plan.Protectors)-report.ProtectorsAbsent {
		return false
	}
	if report.Sweep {
		remaining := snapshotpublication.MaxSweepManifests - report.ProtectorsRead
		if report.ManifestDeleted {
			remaining-- // The target was also in the listing.
		}
		if report.ForeignManifests < 0 || report.ForeignManifests > remaining {
			return false
		}
	}
	return report.RetainedSharedChunks == 0 || report.ProtectorsRead > 0 || report.ForeignManifests > 0
}

const tombstoneColumns = `publication_id,operation_id,project_id,node_id,collector_node_id,requested_by,tombstoned_at,grace_until,COALESCE(deferred_reason,''),revoked_at,COALESCE(revoke_operation_id,''),collection_started_at,collection_attempts,collection_lease_until,collected_at,collection`

func scanTombstone(row scanner) (PublicationTombstone, error) {
	var t PublicationTombstone
	var raw []byte
	e := row.Scan(&t.PublicationID, &t.OperationID, &t.ProjectID, &t.NodeID, &t.CollectorNodeID, &t.RequestedBy, &t.TombstonedAt, &t.GraceUntil, &t.DeferredReason, &t.RevokedAt, &t.RevokeOperationID, &t.CollectionStartedAt, &t.CollectionAttempts, &t.CollectionLease, &t.CollectedAt, &raw)
	if e != nil {
		return t, e
	}
	if raw != nil {
		var r PublicationCollectionResult
		if len(raw) > 65536 || json.Unmarshal(raw, &r) != nil {
			return PublicationTombstone{}, ErrConflict
		}
		t.Collection = &r
	}
	return t, nil
}

func lockPublicationProject(ctx context.Context, tx *sql.Tx, project string) error {
	var locked string
	if e := tx.QueryRowContext(ctx, `SELECT project_id FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked); e != nil {
		return e
	}
	return tx.QueryRowContext(ctx, `SELECT project_id FROM snapshot_publication_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked)
}

// publicationNotTombstoned fences restore ADMISSION only. Restores admitted
// before a tombstone keep their authority; their reference defers collection.
func publicationNotTombstoned(ctx context.Context, tx *sql.Tx, publication string) error {
	var tombstoned bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NULL)`, publication).Scan(&tombstoned); e != nil {
		return e
	}
	if tombstoned {
		return ErrConflict
	}
	return nil
}

// publicationCollectionIdle fences fresh export authority (dispatch and every
// chunk read) while a project collection is active, so no upload can write or
// re-verify a shared chunk that the collector has judged unreferenced.
func publicationCollectionIdle(ctx context.Context, tx *sql.Tx, project string) error {
	var active bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_publication_tombstones WHERE project_id=$1 AND collection_started_at IS NOT NULL AND collected_at IS NULL)`, project).Scan(&active); e != nil {
		return e
	}
	if active {
		return ErrNoCapacity
	}
	return nil
}

// publicationRebootFenced reports whether the publication's source machine is
// under a reboot recovery fence (migration 47). The machine row is locked FOR
// SHARE, so the answer serializes with reboot admission, which locks it FOR
// UPDATE and refuses while a collection of that machine's publications is
// started and uncollected. A fenced machine's publications are retained-graph
// export holds: they are neither tombstoned, revoked, reassigned nor collected
// until a typed recovery action supports them.
func publicationRebootFenced(ctx context.Context, tx *sql.Tx, publication string) (bool, error) {
	var machine string
	if e := tx.QueryRowContext(ctx, `SELECT d.source_machine_id FROM snapshot_publications p JOIN disk_snapshots d ON d.id=p.snapshot_id WHERE p.id=$1`, publication).Scan(&machine); e != nil {
		return false, e
	}
	e := rebootUnfenced(ctx, tx, machine)
	if errors.Is(e, ErrConflict) {
		return true, nil
	}
	return false, e
}

func syncOperation(ctx context.Context, tx *sql.Tx, op, project, action, key string, h, raw []byte, requested any, result any) error {
	if _, e := tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,$3,$4,$5,$6)`, op, project, action, key, h, string(raw)); e != nil {
		return e
	}
	event, e := id()
	if e != nil {
		return e
	}
	payload, _ := json.Marshal(requested)
	if _, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, event, op, string(payload)); e != nil {
		return e
	}
	encoded, e := json.Marshal(result)
	if e != nil {
		return e
	}
	sum := sha256.Sum256(encoded)
	return snapshotCompleteOperation(ctx, tx, op, encoded, sum[:])
}

// TombstonePublication records a durable deletion request for a verified
// publication. It is allowed while restores are in progress; those restores
// keep their authority and their references defer remote collection.
//
// A publication canceled after dispatch (canceled_dispatched) still holds its
// remote charge because the upload may have written objects. Tombstoning it
// makes that debt collectable through the same fenced path, as a sweep: its
// chunk keys are unknown, so collection deletes only project chunk keys that
// no present manifest references.
func (s *Store) TombstonePublication(ctx context.Context, actor, project, publication, key string, grace time.Duration) (_ PublicationTombstone, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty PublicationTombstone
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(publication) || !text(key, 256) || grace < MinPublicationRetentionGrace || grace > MaxPublicationRetentionGrace {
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
	// An unknown publication, or one of another project, is refused like
	// an unknown id (403) before the idempotency record, so reusing a key
	// cannot turn the refusal into a changed-request 409 (SEC-58).
	// Publication rows are never deleted or moved, so a replay always
	// passes.
	if e = publicationInProject(ctx, tx, project, publication); e != nil {
		return empty, false, e
	}
	old, raw, h, e := publicationRequest(ctx, tx, project, "snapshot.publication.delete", key, map[string]any{"publication_id": publication, "grace_seconds": int64(grace / time.Second)})
	if e != nil {
		return empty, false, e
	}
	if old != "" {
		t, e := scanTombstone(tx.QueryRowContext(ctx, `SELECT `+tombstoneColumns+` FROM snapshot_publication_tombstones WHERE operation_id=$1 AND project_id=$2`, old, project))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(t, true, tx.Commit())
	}
	if e = lockPublicationProject(ctx, tx, project); e != nil {
		return empty, false, e
	}
	p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND project_id=$2 FOR UPDATE`, publication, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	}
	if e != nil {
		return empty, false, e
	}
	if p.State != "verified" && p.State != "released" && p.State != "canceled_dispatched" {
		return empty, false, ErrConflict
	}
	// canceled_dispatched is reached only after the node drained its worker and
	// the helper released the export, so no writer remains for that upload.
	var eligible bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_publication_reservations WHERE publication_id=$1 AND remote_released_at IS NULL) AND (($2 AND EXISTS(SELECT 1 FROM snapshot_publication_cancellations WHERE publication_id=$1 AND cancel_operation_id=$3 AND release_receipt IS NOT NULL)) OR (NOT $2 AND NOT EXISTS(SELECT 1 FROM snapshot_publication_cancellations WHERE publication_id=$1))) AND NOT EXISTS(SELECT 1 FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NULL)`, p.ID, p.State == "canceled_dispatched", p.CancelOperationID).Scan(&eligible); e != nil {
		return empty, false, e
	}
	if !eligible {
		return empty, false, ErrConflict
	}
	if fenced, e := publicationRebootFenced(ctx, tx, p.ID); e != nil {
		return empty, false, e
	} else if fenced {
		return empty, false, ErrConflict
	}
	op, e := id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	// The first collector is the source node, unless "enforce" picks an
	// eligible collector holder because the source is not one (S4).
	collector := p.NodeID
	if s.collectorHoldersEnforce {
		if collector, e = initialCollector(ctx, tx, p, project); e != nil {
			return empty, false, e
		}
	}
	t := PublicationTombstone{PublicationID: p.ID, OperationID: op, ProjectID: project, NodeID: p.NodeID, CollectorNodeID: collector, RequestedBy: actor, TombstonedAt: now, GraceUntil: now.Add(grace)}
	if e = syncOperation(ctx, tx, op, project, "snapshot.publication.delete", key, h, raw, map[string]string{"operation_id": op, "publication_id": p.ID}, t); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_publication_tombstones(operation_id,publication_id,project_id,node_id,collector_node_id,requested_by,tombstoned_at,grace_until,next_check_at) VALUES($1,$2,$3,$4,$8,$5,$6,$7,$7)`, op, p.ID, project, p.NodeID, actor, t.TombstonedAt, t.GraceUntil, collector); e != nil {
		return empty, false, e
	}
	if collector != p.NodeID {
		// The pick is recorded once, with the delete request's operation.
		if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_publication_collection_assignments(`+assignmentColumns+`) VALUES($1,$1,$2,$3,$4,$5,$6,false,$7,$8)`, op, p.ID, project, p.NodeID, collector, CollectionSourceNotCollector, actor, now); e != nil {
			return empty, false, e
		}
	}
	return confirmedRelease(t, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "publication.tombstone", audit.OutcomeSucceeded).Target(project, p.ID).Operation(op).With("grace_seconds", int64(grace/time.Second), "publication_state", p.State)))
}

// RevokePublicationTombstone cancels a deletion request during its grace
// period. Once collection has started, objects may already be gone and the
// tombstone is irrevocable.
func (s *Store) RevokePublicationTombstone(ctx context.Context, actor, project, publication, key string) (PublicationTombstone, bool, error) {
	return s.revokePublicationTombstone(ctx, actor, project, publication, key, "")
}

// RevokeReviewedPublicationTombstone targets the exact deletion observed by
// the caller. A newer deletion of the same publication must remain intact.
func (s *Store) RevokeReviewedPublicationTombstone(ctx context.Context, actor, project, publication, key, operation string) (PublicationTombstone, bool, error) {
	if !commandID.MatchString(operation) {
		return PublicationTombstone{}, false, ErrInvalid
	}
	return s.revokePublicationTombstone(ctx, actor, project, publication, key, operation)
}

func (s *Store) revokePublicationTombstone(ctx context.Context, actor, project, publication, key, operation string) (_ PublicationTombstone, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty PublicationTombstone
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(publication) || !text(key, 256) {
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
	// An unknown publication, or one of another project, is refused exactly
	// like GetPublicationTombstone refuses it (403), before the idempotency
	// lookup and the quota locks, so its answer cannot depend on this
	// project's quota rows or tombstone state. A publication of this project
	// without a live tombstone is a state conflict (409) below.
	if e = publicationInProject(ctx, tx, project, publication); e != nil {
		return empty, false, e
	}
	request := map[string]string{"publication_id": publication}
	if operation != "" {
		request["tombstone_operation_id"] = operation
	}
	old, raw, h, e := publicationRequest(ctx, tx, project, "snapshot.publication.delete.revoke", key, request)
	if e != nil {
		return empty, false, e
	}
	if old != "" {
		t, e := scanTombstone(tx.QueryRowContext(ctx, `SELECT `+tombstoneColumns+` FROM snapshot_publication_tombstones WHERE revoke_operation_id=$1 AND project_id=$2`, old, project))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(t, true, tx.Commit())
	}
	if e = lockPublicationProject(ctx, tx, project); e != nil {
		return empty, false, e
	}
	t, e := scanTombstone(tx.QueryRowContext(ctx, `SELECT `+tombstoneColumns+` FROM snapshot_publication_tombstones WHERE publication_id=$1 AND project_id=$2 AND revoked_at IS NULL FOR UPDATE`, publication, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	}
	if e != nil {
		return empty, false, e
	}
	if t.CollectionStartedAt != nil || (operation != "" && t.OperationID != operation) {
		return empty, false, ErrConflict
	}
	if fenced, e := publicationRebootFenced(ctx, tx, publication); e != nil {
		return empty, false, e
	} else if fenced {
		return empty, false, ErrConflict
	}
	op, e := id()
	if e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	t.RevokedAt, t.RevokeOperationID, t.DeferredReason = &now, op, ""
	if e = syncOperation(ctx, tx, op, project, "snapshot.publication.delete.revoke", key, h, raw, map[string]string{"operation_id": op, "publication_id": publication}, t); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET revoked_at=$2,revoke_operation_id=$3,deferred_reason=NULL WHERE operation_id=$1`, t.OperationID, now, op); e != nil {
		return empty, false, e
	}
	return confirmedRelease(t, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "publication.tombstone_revoke", audit.OutcomeSucceeded).Target(project, publication).Operation(op).With("tombstone_operation_id", t.OperationID)))
}

// publicationInProject answers ErrUnauthorized unless publication is a
// publication of project. Publication rows are never deleted, so an id that
// passed once keeps passing (idempotent replays stay answerable).
func publicationInProject(ctx context.Context, tx *sql.Tx, project, publication string) error {
	var found string
	e := tx.QueryRowContext(ctx, `SELECT id FROM snapshot_publications WHERE id=$1 AND project_id=$2`, publication, project).Scan(&found)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	return e
}

// GetPublicationTombstone returns the most recent tombstone, or nil if none.
func (s *Store) GetPublicationTombstone(ctx context.Context, actor, project, publication string) (*PublicationTombstone, error) {
	var empty *PublicationTombstone
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(publication) {
		return empty, ErrInvalid
	}
	// Reassignment can change the collector while reading its stranded
	// reason and holder evidence. Return all three from the same snapshot.
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, false); e != nil {
		return empty, e
	}
	if e = publicationInProject(ctx, tx, project, publication); e != nil {
		return empty, e
	}
	t, e := scanTombstone(tx.QueryRowContext(ctx, `SELECT `+tombstoneColumns+` FROM snapshot_publication_tombstones WHERE publication_id=$1 AND project_id=$2 ORDER BY tombstoned_at DESC,operation_id LIMIT 1`, publication, project))
	if errors.Is(e, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if e != nil {
		return empty, e
	}
	var reason sql.NullString
	if e = tx.QueryRowContext(ctx, `SELECT `+s.strandedReasonSQL()+` FROM snapshot_publication_tombstones t`+tombstoneStrandedJoinSQL+` WHERE t.operation_id=$1`, t.OperationID).Scan(&reason); e != nil {
		return empty, e
	}
	t.StrandedReason = reason.String
	if e = tombstoneHolders(ctx, tx, &t); e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &t, nil
}

func publicationVersion(p SnapshotPublication) int {
	if p.PublicationFormat == nil {
		return 1
	}
	return p.PublicationFormat.Version
}

// pinnedPublicationRef pins a verified publication to its CP-recorded manifest.
func pinnedPublicationRef(ctx context.Context, tx *sql.Tx, p SnapshotPublication) (snapshotpublication.ManifestRef, error) {
	ref := snapshotpublication.ManifestRef{ID: p.ID, Version: publicationVersion(p), Source: p.Source}
	if p.State != "verified" && p.State != "released" {
		return ref, nil // e.g. canceled_dispatched: possibly partial, never pinned.
	}
	export, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return ref, e
	}
	completion, e := loadPublicationCompletion(ctx, tx, p, export, false)
	if e != nil {
		return ref, e
	}
	ref.ManifestSHA256 = completion.Decision.ManifestSHA256
	return ref, nil
}

// collectionFence returns a deferral reason, or "" when the target may be
// collected. Callers hold the project quota locks taken by every publication
// admission, dispatch, cancellation, restore admission and tombstone mutation.
func collectionFence(ctx context.Context, tx *sql.Tx, t PublicationTombstone, p SnapshotPublication) (string, error) {
	checks := []struct {
		reason, query string
		args          []any
	}{
		{"restore_reference", `SELECT EXISTS(SELECT 1 FROM publication_restore_references WHERE publication_id=$1 AND released_at IS NULL)`, []any{t.PublicationID}},
		// The source node's export reference must be released, unless collection
		// was reassigned away from a source node that is now revoked: a revoked
		// node cannot authenticate to obtain export authority or report again.
		{"transfer_reference", `SELECT (EXISTS(SELECT 1 FROM snapshot_transfer_references WHERE publication_id=$1 AND released_at IS NULL) OR EXISTS(SELECT 1 FROM snapshot_publications WHERE id=$1 AND state NOT IN ('released','canceled_dispatched'))) AND NOT ($2::text<>$3::text AND EXISTS(SELECT 1 FROM nodes WHERE id=$3 AND (revoked_at IS NOT NULL OR state='Revoked')))`, []any{t.PublicationID, t.CollectorNodeID, t.NodeID}},
		{"upload_in_flight", `SELECT EXISTS(SELECT 1 FROM snapshot_publications WHERE project_id=$1 AND ((state='pending' AND dispatch_started_at IS NOT NULL) OR state='canceling'))`, []any{t.ProjectID}},
		{"collection_active", `SELECT EXISTS(SELECT 1 FROM snapshot_publication_tombstones WHERE project_id=$1 AND publication_id<>$2 AND collection_started_at IS NOT NULL AND collected_at IS NULL)`, []any{t.ProjectID, t.PublicationID}},
		// Another destination identity may alias the same objects under a new
		// endpoint name; collection cannot prove otherwise, so it waits.
		{"foreign_backend", `SELECT EXISTS(SELECT 1 FROM snapshot_publications s WHERE s.project_id=$1 AND s.state IN ('pending','verified','released','canceling','canceled_dispatched') AND (s.backend_id<>$2 OR s.backend_config_sha256<>$3) AND NOT EXISTS(SELECT 1 FROM snapshot_publication_tombstones c WHERE c.publication_id=s.id AND c.collected_at IS NOT NULL))`, []any{t.ProjectID, p.Backend.ID, p.Backend.ConfigSHA256}},
	}
	for _, check := range checks {
		var blocked bool
		if e := tx.QueryRowContext(ctx, check.query, check.args...).Scan(&blocked); e != nil {
			return "", e
		}
		if blocked {
			return check.reason, nil
		}
	}
	return "", nil
}

// collectionPlan lists every other uncollected publication in the project that
// may hold a manifest. Pinned refs must verify; unpinned refs protect if found.
func collectionPlan(ctx context.Context, tx *sql.Tx, t PublicationTombstone, p SnapshotPublication) (PublicationCollection, error) {
	var z PublicationCollection
	target, e := pinnedPublicationRef(ctx, tx, p)
	if e != nil {
		return z, e
	}
	sweep := p.State == "canceled_dispatched"
	if (target.ManifestSHA256 == "") != sweep {
		return z, ErrConflict
	}
	rows, e := tx.QueryContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications s WHERE s.project_id=$1 AND s.id<>$2 AND s.state IN ('verified','released','canceled_dispatched') AND s.backend_id=$3 AND s.backend_config_sha256=$4 AND NOT EXISTS(SELECT 1 FROM snapshot_publication_tombstones c WHERE c.publication_id=s.id AND c.collected_at IS NOT NULL) ORDER BY s.id LIMIT $5`, t.ProjectID, p.ID, p.Backend.ID, p.Backend.ConfigSHA256, snapshotpublication.MaxCollectionProtectors+1)
	if e != nil {
		return z, e
	}
	var others []SnapshotPublication
	for rows.Next() {
		other, e := scanPublication(rows)
		if e != nil {
			rows.Close()
			return z, e
		}
		others = append(others, other)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return z, e
	}
	if len(others) > snapshotpublication.MaxCollectionProtectors {
		return z, ErrConflict
	}
	plan := snapshotpublication.CollectionPlan{Target: target, Protectors: []snapshotpublication.ManifestRef{}, Sweep: sweep}
	for _, other := range others {
		ref, e := pinnedPublicationRef(ctx, tx, other)
		if e != nil {
			return z, e
		}
		plan.Protectors = append(plan.Protectors, ref)
	}
	c := PublicationCollection{PublicationID: p.ID, TombstoneOperationID: t.OperationID, ProjectID: t.ProjectID, NodeID: t.CollectorNodeID, Backend: p.Backend, Plan: plan, PlanSHA256: planDigest(plan)}
	if !c.Valid() {
		return z, ErrConflict
	}
	return c, nil
}

// errCollectorChanged reports that collection was reassigned to another node
// while this request waited for the project lock. A work request then gets no
// work; a completion is unauthorized.
var errCollectorChanged = errors.Join(ErrUnauthorized, errors.New("publication collector changed"))

// lockCollection takes project quota -> node identity -> publication ->
// tombstone locks, matching the publication delivery order. Only the assigned
// collector may fetch or complete a collection. Under "enforce" (S3) the
// collector of an uncollected tombstone must also hold a live collector
// holder row for the publication's identity (eligibility conditions 1 and
// 3), taken FOR SHARE last; otherwise errCollectorNotHolder.
func (s *Store) lockCollection(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, node, publication string) (PublicationTombstone, SnapshotPublication, error) {
	t, p, e := lockCollectionRows(ctx, tx, leaf, node, publication)
	if e != nil || !s.collectorHoldersEnforce || t.CollectedAt != nil {
		return t, p, e
	}
	holder, e := lockCollectorHolder(ctx, tx, node, t.ProjectID, p.Backend)
	if e != nil {
		return t, p, e
	}
	if !holder {
		return t, p, errCollectorNotHolder
	}
	return t, p, nil
}

func lockCollectionRows(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, node, publication string) (PublicationTombstone, SnapshotPublication, error) {
	var t PublicationTombstone
	var p SnapshotPublication
	var project string
	e := tx.QueryRowContext(ctx, `SELECT project_id FROM snapshot_publication_tombstones WHERE publication_id=$1 AND collector_node_id=$2 AND revoked_at IS NULL`, publication, node).Scan(&project)
	if errors.Is(e, sql.ErrNoRows) {
		return t, p, errCollectorChanged
	}
	if e != nil {
		return t, p, e
	}
	if e = lockPublicationProject(ctx, tx, project); e != nil {
		return t, p, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return t, p, e
	}
	if p, e = scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND project_id=$2 FOR UPDATE`, publication, project)); e != nil {
		return t, p, e
	}
	t, e = scanTombstone(tx.QueryRowContext(ctx, `SELECT `+tombstoneColumns+` FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NULL FOR UPDATE`, publication))
	if errors.Is(e, sql.ErrNoRows) {
		return t, p, ErrConflict
	}
	if e == nil && t.CollectorNodeID != node {
		// Reassigned between the unlocked lookup and the lock.
		return t, p, errCollectorChanged
	}
	return t, p, e
}

// NextPublicationCollection hands the authenticated collector node at most
// one fenced collection. A target that is not yet collectible records its
// deferral reason and is rechecked later; deferral never deletes or releases.
func (s *Store) NextPublicationCollection(ctx context.Context, leaf *x509.Certificate, backend PublicationBackend) (*PublicationCollection, error) {
	return s.NextPublicationCollectionFor(ctx, leaf, backend, nil)
}

// NextPublicationCollectionFor also takes the destination identity the node
// reports for itself. A reported identity that differs from the publication's
// gets no work. A reassigned collector must report one: it is the only CP-side
// evidence that the node can reach the same destination identity. Every
// hand-out renews the collection lease that fences reassignment.
func (s *Store) NextPublicationCollectionFor(ctx context.Context, leaf *x509.Certificate, backend PublicationBackend, reported *PublicationBackend) (*PublicationCollection, error) {
	_, c, e := s.handOutPublicationCollection(ctx, leaf, backend, reported, "", "", 0)
	return c, e
}

// CompletePublicationCollection accepts a report only for the current plan of
// a started collection, then releases the remote charge. Exact replay returns
// the recorded result; a different report after completion conflicts.
func (s *Store) CompletePublicationCollection(ctx context.Context, leaf *x509.Certificate, result PublicationCollectionResult) (PublicationTombstone, bool, error) {
	var empty PublicationTombstone
	if !commandID.MatchString(result.PublicationID) || !commandID.MatchString(result.TombstoneOperationID) || !commandHash.MatchString(result.PlanSHA256) {
		return empty, false, ErrInvalid
	}
	raw, _ := json.Marshal(result)
	hash := sha256.Sum256(raw)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, false, e
	}
	t, p, e := s.lockCollection(ctx, tx, leaf, node, result.PublicationID)
	if e != nil {
		return empty, false, e
	}
	if t.OperationID != result.TombstoneOperationID {
		return empty, false, ErrConflict
	}
	if t.CollectedAt != nil {
		var old []byte
		if e = tx.QueryRowContext(ctx, `SELECT collection_sha256 FROM snapshot_publication_tombstones WHERE operation_id=$1`, t.OperationID).Scan(&old); e != nil {
			return empty, false, e
		}
		if !bytes.Equal(old, hash[:]) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(t, true, tx.Commit())
	}
	if t.CollectionStartedAt == nil {
		return empty, false, ErrConflict
	}
	// Unreachable while reboot admission refuses started collections; a fenced
	// source keeps its remote charge and objects rather than accept a report.
	if fenced, e := publicationRebootFenced(ctx, tx, p.ID); e != nil {
		return empty, false, e
	} else if fenced {
		return empty, false, ErrConflict
	}
	c, e := collectionPlan(ctx, tx, t, p)
	if e != nil {
		return empty, false, e
	}
	if !result.ValidFor(c) {
		return empty, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	// A completion must account for at least the durable progress recorded
	// for the same plan; the stored plan bytes are then dropped.
	if e = completeCollectionRun(ctx, tx, t, result, now); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET collected_at=$2,collection=$3,collection_sha256=$4 WHERE operation_id=$1`, t.OperationID, now, string(raw), hash[:]); e != nil {
		return empty, false, e
	}
	update, e := tx.ExecContext(ctx, `UPDATE snapshot_publication_reservations SET remote_released_at=$2 WHERE publication_id=$1 AND remote_released_at IS NULL`, p.ID, now)
	if e != nil {
		return empty, false, e
	}
	if n, e := update.RowsAffected(); e != nil || n != 1 {
		return empty, false, errors.Join(e, ErrConflict)
	}
	t.CollectedAt, t.Collection = &now, &result
	return confirmedRelease(t, false, tx.Commit())
}
