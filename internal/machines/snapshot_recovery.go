package machines

import (
	"context"
	"database/sql"
	"slices"
	"time"
)

// Eligibility describes current state only. Mutation admission remains authoritative.
type RecoveryAction struct {
	Eligible bool   `json:"eligible"`
	Reason   string `json:"reason"`
}
type SnapshotRecoveryItem struct {
	LocalReleasedAt    *time.Time                `json:"local_released_at,omitempty"`
	Snapshot           Snapshot                  `json:"snapshot"`
	Consistency        string                    `json:"consistency"`
	Durability         string                    `json:"durability"`
	ManifestInvalid    bool                      `json:"manifest_invalid,omitempty"`
	LocalAvailable     bool                      `json:"local_available"`
	LocalReservedMiB   int64                     `json:"local_reserved_mib"`
	RestoreReferences  int64                     `json:"restore_references"`
	TransferReferences int64                     `json:"transfer_references"`
	Actions            map[string]RecoveryAction `json:"actions"`
}
type PublicationRecoveryItem struct {
	RemoteReleasedAt     *time.Time          `json:"remote_released_at,omitempty"`
	StagingReleasedAt    *time.Time          `json:"staging_released_at,omitempty"`
	Publication          SnapshotPublication `json:"publication"`
	StorageLabel         string              `json:"storage_label"`
	OffHostDurable       bool                `json:"off_host_durable"`
	RemoteReservedMiB    int64               `json:"remote_reserved_mib"`
	StagingReservedMiB   int64               `json:"staging_reserved_mib"`
	SourceReferenceHeld  bool                `json:"source_reference_held"`
	RestoreReferences    int64               `json:"restore_references"`
	TombstoneOperationID string              `json:"tombstone_operation_id,omitempty"`
	// Retention is empty without a live tombstone, else tombstoned, collecting
	// or collected. It is additive and does not alter existing fields.
	Retention string                    `json:"retention,omitempty"`
	Actions   map[string]RecoveryAction `json:"actions"`
}
type ImportRecoveryItem struct {
	ReleasedAt         *time.Time `json:"released_at,omitempty"`
	MachineID          string     `json:"machine_id"`
	OperationID        string     `json:"operation_id"`
	PublicationID      string     `json:"publication_id"`
	State              string     `json:"state"`
	StagingReservedMiB int64      `json:"staging_reserved_mib"`
	ReferenceHeld      bool       `json:"reference_held"`
	// Failure is the class-level record of the restore's failed imports
	// (SNP-56): the last class, the counted terminal-class failures and, once
	// terminal, the terminal class. Never error text or store details.
	// Absent until a node reports a failure.
	Failure *PublicationRestoreFailureState `json:"failure,omitempty"`
	Actions map[string]RecoveryAction       `json:"actions"`
}
type SnapshotRecoveryView struct {
	ProjectID         string                    `json:"project_id"`
	ObservedAt        time.Time                 `json:"observed_at"`
	EligibilityScope  string                    `json:"eligibility_scope"`
	RetentionPolicy   string                    `json:"retention_policy"`
	Snapshots         []SnapshotRecoveryItem    `json:"snapshots"`
	Publications      []PublicationRecoveryItem `json:"publications"`
	Restores          []ImportRecoveryItem      `json:"restores"`
	NextRestoreBefore string                    `json:"next_restore_before,omitempty"`
}

type recoveryScan struct {
	scanner
	extra []any
}

func (r recoveryScan) Scan(dest ...any) error { return r.scanner.Scan(append(dest, r.extra...)...) }
func recoveryAction(eligible bool, reason string) RecoveryAction {
	if eligible {
		reason = "Current state permits requesting this action; admission rechecks authority, capacity and readiness."
	}
	return RecoveryAction{eligible, reason}
}

const missingSnapshotInitramfs = "This snapshot cannot be restored. Capture a new snapshot from a profile with a pinned immutable initramfs."
const unexpectedPublicationCancellation = "The publication has an unexpected cancellation record. Ask an operator to check the publication."

func snapshotRecoveryActions(v SnapshotRecoveryItem, backend PublicationBackend) map[string]RecoveryAction {
	ready := v.LocalAvailable
	if v.ManifestInvalid {
		blocked := recoveryAction(false, "The snapshot manifest failed validation. Ask an administrator to check the snapshot.")
		return map[string]RecoveryAction{"restore": blocked, "publish": blocked, "delete": blocked}
	}
	if !ready && v.Snapshot.State == "ready" {
		blocked := recoveryAction(false, "The local disk reservation or capture receipt is missing or inconsistent. Ask an administrator to check the snapshot.")
		return map[string]RecoveryAction{"restore": blocked, "publish": blocked, "delete": blocked}
	}
	restore := recoveryAction(ready, "The local snapshot is not ready.")
	if ready && v.Snapshot.Command.InitrdSHA256 == "" {
		restore = recoveryAction(false, missingSnapshotInitramfs)
	}
	return map[string]RecoveryAction{
		"restore": restore,
		"delete": recoveryAction(ready && v.RestoreReferences == 0 && v.TransferReferences == 0, func() string {
			if !ready {
				return "The local snapshot is not ready."
			}
			return "Active restore or publication references retain this snapshot."
		}()),
		"publish": recoveryAction(ready && backend.Enabled && backend.valid(), func() string {
			if !ready {
				return "The local snapshot is not ready."
			}
			return "No enabled publication backend is configured."
		}()),
	}
}

// SnapshotRecovery reads all state in one repeatable-read transaction. Charges
// come from release columns, never inferred from publication display states.
func (s *Store) SnapshotRecovery(ctx context.Context, actor, project string, backend PublicationBackend) (SnapshotRecoveryView, error) {
	return s.snapshotRecovery(ctx, actor, project, backend, "", false)
}

// SnapshotRecoveryPage returns the newest restore window strictly before the
// given operation, or the latest window when before is empty. Each request
// reads a fresh catalog and all reference counts, independent of the window.
func (s *Store) SnapshotRecoveryPage(ctx context.Context, actor, project string, backend PublicationBackend, before string) (SnapshotRecoveryView, error) {
	return s.snapshotRecovery(ctx, actor, project, backend, before, true)
}

const restorePageSize = 1024

func (s *Store) snapshotRecovery(ctx context.Context, actor, project string, backend PublicationBackend, before string, paged bool) (SnapshotRecoveryView, error) {
	out := SnapshotRecoveryView{ProjectID: project, EligibilityScope: "state_only_admission_rechecked", RetentionPolicy: "manual_no_automatic_expiry", Snapshots: []SnapshotRecoveryItem{}, Publications: []PublicationRecoveryItem{}, Restores: []ImportRecoveryItem{}}
	if !text(actor, 128) || !text(project, 128) {
		return SnapshotRecoveryView{}, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if e != nil {
		return SnapshotRecoveryView{}, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return SnapshotRecoveryView{}, e
	}
	var beforeTime time.Time
	if before != "" {
		if !commandID.MatchString(before) {
			return SnapshotRecoveryView{}, ErrInvalid
		}
		e = tx.QueryRowContext(ctx, `SELECT created_at FROM publication_restore_references WHERE project_id=$1 AND operation_id=$2`, project, before).Scan(&beforeTime)
		if e == sql.ErrNoRows {
			return SnapshotRecoveryView{}, ErrInvalid
		}
		if e != nil {
			return SnapshotRecoveryView{}, e
		}
	}
	if e = tx.QueryRowContext(ctx, `SELECT transaction_timestamp()`).Scan(&out.ObservedAt); e != nil {
		return SnapshotRecoveryView{}, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT d.*,CASE WHEN q.released_at IS NULL THEN COALESCE(q.disk_mib,0) ELSE 0 END,
 (SELECT count(*) FROM snapshot_restore_references r WHERE r.snapshot_id=d.id AND r.released_at IS NULL),
 (SELECT count(*) FROM snapshot_transfer_references r WHERE r.snapshot_id=d.id AND r.released_at IS NULL),
 q.released_at,COALESCE(o.command_sha256,'')
 FROM (SELECT `+snapshotColumns+` FROM disk_snapshots WHERE project_id=$1 ORDER BY created_at,id LIMIT 1025) d
 LEFT JOIN snapshot_reservations q ON q.snapshot_id=d.id AND q.project_id=d.project_id AND q.node_id=d.node_id
 LEFT JOIN snapshot_operations o ON `+snapshotCaptureMatch+` ORDER BY d.created_at,d.id`, project)
	if e != nil {
		return SnapshotRecoveryView{}, e
	}
	for rows.Next() {
		var item SnapshotRecoveryItem
		var captureHash string
		v, raw, e := scanSnapshotIdentity(recoveryScan{rows, []any{&item.LocalReservedMiB, &item.RestoreReferences, &item.TransferReferences, &item.LocalReleasedAt, &captureHash}})
		if e != nil {
			rows.Close()
			return SnapshotRecoveryView{}, e
		}
		item.Consistency = "unknown"
		item.Durability = "not_ready"
		if !v.decodeManifest(raw) {
			item.ManifestInvalid = true
			item.Durability = "unknown"
			v.ManifestSHA256 = ""
		} else if v.Manifest != nil {
			item.Consistency = v.Manifest.Consistency
			item.Durability = v.Manifest.Durability
		}
		item.Snapshot = v
		item.LocalAvailable = v.State == "ready" && v.backedBy(item.LocalReservedMiB, captureHash)
		out.Snapshots = append(out.Snapshots, item)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return SnapshotRecoveryView{}, e
	}
	if len(out.Snapshots) > 1024 {
		return SnapshotRecoveryView{}, ErrConflict
	}
	// Publication restore also requires a matching, validated source
	// manifest, even after the local disks have been deleted.
	sources := make(map[string]*Snapshot, len(out.Snapshots))
	for i := range out.Snapshots {
		v := &out.Snapshots[i]
		if v.Snapshot.Manifest != nil {
			sources[v.Snapshot.ID] = &v.Snapshot
		}
		v.Actions = snapshotRecoveryActions(*v, backend)
	}
	rows, e = tx.QueryContext(ctx, `SELECT p.*,CASE WHEN q.remote_released_at IS NULL THEN q.remote_mib ELSE 0 END,CASE WHEN q.staging_released_at IS NULL THEN q.staging_mib ELSE 0 END,EXISTS(SELECT 1 FROM snapshot_transfer_references r WHERE r.publication_id=q.publication_id AND r.released_at IS NULL),(SELECT count(*) FROM publication_restore_references r WHERE r.publication_id=q.publication_id AND r.released_at IS NULL),q.remote_released_at,q.staging_released_at,CASE WHEN t.collected_at IS NOT NULL THEN 'collected' WHEN t.collection_started_at IS NOT NULL THEN 'collecting' WHEN t.operation_id IS NOT NULL THEN 'tombstoned' ELSE '' END, COALESCE(t.operation_id,''),
 c.cancel_operation_id,c.release_receipt IS NOT NULL,
 EXISTS(SELECT 1 FROM disk_snapshots d JOIN machine_reboot_retirements f ON f.machine_id=d.source_machine_id WHERE d.id=p.snapshot_id),
 CASE WHEN octet_length(d.command::text)<=65536 THEN d.command END,COALESCE(d.command_sha256,''),
 CASE WHEN octet_length(d.completion::text)<=65536 THEN d.completion END,
 COALESCE(r.cancel_operation_id,''),COALESCE(r.reason,''),COALESCE(r.journal_records,0),
 COALESCE(r.refusals,0),r.first_refused_at,r.last_refused_at
 FROM (SELECT `+publicationColumns+` FROM snapshot_publications WHERE project_id=$1 ORDER BY created_at,id LIMIT 1025) p LEFT JOIN snapshot_publication_reservations q ON q.publication_id=p.id AND q.project_id=p.project_id
 LEFT JOIN snapshot_publication_tombstones t ON t.publication_id=p.id AND t.project_id=p.project_id AND t.revoked_at IS NULL
 LEFT JOIN snapshot_publication_dispatch d ON d.publication_id=p.id AND p.state IN ('verified','released')
 LEFT JOIN snapshot_publication_cancellations c ON c.publication_id=p.id
 LEFT JOIN snapshot_publication_cancellation_refusals r ON r.publication_id=c.publication_id AND p.state='canceling' AND c.drained_completion IS NULL AND r.node_id=p.node_id AND r.cancel_operation_id=c.cancel_operation_id
 ORDER BY p.created_at,p.id`, project)
	if e != nil {
		return SnapshotRecoveryView{}, e
	}
	// A publication whose source machine is reboot fenced is a retained-graph
	// export hold: tombstoning and revocation are refused (publicationRebootFenced).
	for rows.Next() {
		var v PublicationRecoveryItem
		var command, completion []byte
		var hash string
		var cancellationID sql.NullString
		var cancellationReleased, fenced bool
		var refusal PublicationCancellationRefusal
		var first, last sql.NullTime
		p, e := scanPublication(recoveryScan{rows, []any{
			&v.RemoteReservedMiB, &v.StagingReservedMiB, &v.SourceReferenceHeld, &v.RestoreReferences,
			&v.RemoteReleasedAt, &v.StagingReleasedAt, &v.Retention, &v.TombstoneOperationID, &cancellationID, &cancellationReleased, &fenced, &command, &hash, &completion,
			&refusal.CancelOperationID, &refusal.Reason, &refusal.JournalRecords, &refusal.Refusals, &first, &last,
		}})
		if e != nil {
			rows.Close()
			return SnapshotRecoveryView{}, e
		}
		// Draining ends a refusal even while the export still holds staging.
		if first.Valid && last.Valid && refusal.CancelOperationID == p.CancelOperationID {
			refusal.PublicationID, refusal.NodeID = p.ID, p.NodeID
			refusal.FirstRefusedAt, refusal.LastRefusedAt = first.Time.UTC(), last.Time.UTC()
			p.CancellationRefusal = &refusal
		}
		v.Publication = p
		v.StorageLabel = "Independent storage — unqualified"
		if p.Backend.Scope == "local" {
			v.StorageLabel = "Local storage — not off-host durable"
		}
		matching := backend.Enabled && backend.valid() && backend.ID == p.Backend.ID && backend.ConfigSHA256 == p.Backend.ConfigSHA256 && backend.Scope == p.Backend.Scope
		restore := (p.State == "verified" || p.State == "released") && v.RemoteReservedMiB > 0 && !p.RemoteCleanupRequired && matching && p.PublicationFormat == nil && v.Retention == ""
		reason := "The publication has not completed verification."
		if v.Retention != "" {
			reason = "A deletion tombstone fences new restores."
		} else if p.PublicationFormat != nil {
			reason = "Compressed managed restore is not enabled."
		} else if p.RemoteCleanupRequired {
			reason = "Canceled publication objects require cleanup; restoration is unavailable."
		} else if !matching {
			reason = "The matching publication backend is not enabled."
		} else if v.RemoteReservedMiB == 0 {
			reason = "The remote reservation has been released."
		}
		if restore && cancellationID.Valid {
			restore = false
			reason = unexpectedPublicationCancellation
		}
		if restore {
			source := sources[p.SnapshotID]
			switch {
			case source == nil || source.ManifestSHA256 != p.SourceManifestSHA256:
				restore = false
				reason = "The source snapshot manifest is unavailable or does not match the publication."
			case source.Command.InitrdSHA256 == "":
				restore = false
				reason = missingSnapshotInitramfs
			default:
				// Use the admission checks on the original verified receipt.
				// Release of staging is a separate event.
				var receipt PublicationCompletion
				export, err := decodePublicationCommand(p, command, hash)
				if err == nil {
					receipt, err = decodePublicationCompletion(export, completion, false)
				}
				if err == nil {
					_, err = verifiedRestoreSource(p, source.Manifest, receipt)
				}
				if err != nil {
					restore = false
					reason = "The publication verification record is missing or inconsistent."
				}
			}
		}
		// Delete records a revocable tombstone; remote objects stay charged until
		// fenced collection. A dispatched-canceled upload's remote debt is
		// collectable the same way. Admission rechecks every condition.
		deletable := (p.State == "verified" || p.State == "released" || p.State == "canceled_dispatched") && v.RemoteReservedMiB > 0 && v.Retention == ""
		deleteReason := "Only a verified or dispatched-canceled publication with a remote reservation and no live tombstone can be deleted."
		cancellationReady := !cancellationID.Valid
		if p.State == "canceled_dispatched" {
			cancellationReady = cancellationReleased && cancellationID.Valid && cancellationID.String == p.CancelOperationID
		}
		if deletable && !cancellationReady {
			deletable = false
			deleteReason = "The cancellation release record is missing or inconsistent. Ask an operator to check the publication."
		}
		revocable := v.Retention == "tombstoned"
		revokeReason := "Only a tombstone whose collection has not started can be revoked."
		if fenced {
			deletable, revocable = false, false
			deleteReason = "The source machine is under a reboot recovery fence; its publication is retained until a typed recovery action supports it."
			revokeReason = deleteReason
		}
		cancel := recoveryAction(p.State == "pending", "Only a pending publication can be canceled.")
		if cancel.Eligible && cancellationID.Valid {
			cancel = recoveryAction(false, unexpectedPublicationCancellation)
		}
		v.Actions = map[string]RecoveryAction{
			"restore":       recoveryAction(restore, reason),
			"cancel":        cancel,
			"delete":        recoveryAction(deletable, deleteReason),
			"delete-revoke": recoveryAction(revocable, revokeReason),
		}
		out.Publications = append(out.Publications, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return SnapshotRecoveryView{}, e
	}
	if len(out.Publications) > 1024 {
		return SnapshotRecoveryView{}, ErrConflict
	}
	if before == "" {
		rows, e = tx.QueryContext(ctx, restoreHistorySQL(false), project)
	} else {
		rows, e = tx.QueryContext(ctx, restoreHistorySQL(true), project, beforeTime, before)
	}
	if e != nil {
		return SnapshotRecoveryView{}, e
	}
	for rows.Next() {
		var v ImportRecoveryItem
		var eligible, consistent bool
		var failure PublicationRestoreFailureState
		var lastClass sql.NullString
		if e = rows.Scan(&v.MachineID, &v.OperationID, &v.PublicationID, &v.State, &v.StagingReservedMiB, &v.ReferenceHeld, &eligible, &v.ReleasedAt, &lastClass, &failure.TerminalFailures, &failure.TerminalClass, &failure.Terminal, &consistent); e != nil {
			rows.Close()
			return SnapshotRecoveryView{}, e
		}
		if !consistent {
			rows.Close()
			return SnapshotRecoveryView{}, ErrConflict
		}
		if lastClass.Valid {
			failure.LastClass = lastClass.String
			v.Failure = &failure
		}
		v.Actions = map[string]RecoveryAction{"abort": recoveryAction(eligible, "The import is no longer an unstarted pending restore, or an abort is already recorded.")}
		out.Restores = append(out.Restores, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return SnapshotRecoveryView{}, e
	}
	if len(out.Restores) > restorePageSize {
		if !paged {
			return SnapshotRecoveryView{}, ErrConflict
		}
		out.Restores = out.Restores[:restorePageSize]
		out.NextRestoreBefore = out.Restores[restorePageSize-1].OperationID
	}
	// Keep the original display order within each bounded window.
	slices.Reverse(out.Restores)
	if e = tx.Commit(); e != nil {
		return SnapshotRecoveryView{}, e
	}
	return out, nil
}

// Keep the cursor comparison in the index condition even when PostgreSQL
// reuses a generic plan. Bound references before joining, and keep broken
// links visible so they cannot silently shorten a page or hide a successor.
func restoreHistorySQL(older bool) string {
	bound := ""
	if older {
		bound = " AND (created_at,operation_id) < ($2,$3)"
	}
	return `SELECT r.machine_id,r.operation_id,r.publication_id,
 CASE WHEN a.released_at IS NOT NULL AND f.abort_operation_id=a.abort_operation_id THEN 'failed'
      WHEN a.released_at IS NOT NULL THEN 'aborted'
      WHEN a.superseded_at IS NOT NULL THEN 'abort_superseded'
      WHEN f.terminal_at IS NOT NULL THEN 'failed_releasing'
      WHEN a.drained_at IS NOT NULL THEN 'abort_drained'
      WHEN a.operation_id IS NOT NULL THEN 'abort_requested'
      WHEN r.released_at IS NOT NULL THEN 'reference_released'
      ELSE COALESCE(m.observed_state,'') END,
 CASE WHEN r.released_at IS NULL THEN r.staging_mib ELSE 0 END,r.released_at IS NULL,
 (r.released_at IS NULL AND a.operation_id IS NULL AND m.current_operation_id=r.operation_id
  AND m.generation=1 AND m.desired_state='running' AND m.observed_state='pending'
  AND m.runtime_started_at IS NULL AND o.status='pending' AND o.revision=0
  AND EXISTS(SELECT 1 FROM machine_reservations q WHERE q.machine_id=r.machine_id
             AND q.released_at IS NULL AND q.compute_released_at IS NULL)) IS TRUE,
 r.released_at,f.last_class,COALESCE(f.terminal_failures,0),COALESCE(f.terminal_class,''),f.terminal_at IS NOT NULL,
 (m.id IS NOT NULL AND o.id IS NOT NULL AND p.id IS NOT NULL
  AND (a.operation_id IS NULL OR a.machine_id=r.machine_id)
  AND (f.operation_id IS NULL OR f.machine_id=r.machine_id))
 FROM (SELECT machine_id,operation_id,publication_id,project_id,created_at,released_at,staging_mib
       FROM publication_restore_references WHERE project_id=$1` + bound + `
       ORDER BY created_at DESC,operation_id DESC LIMIT 1025) r
 LEFT JOIN machines m ON m.id=r.machine_id AND m.project_id=r.project_id AND m.operation_id=r.operation_id
 LEFT JOIN operations o ON o.id=r.operation_id AND o.project_id=r.project_id
 LEFT JOIN snapshot_publications p ON p.id=r.publication_id AND p.project_id=r.project_id
 LEFT JOIN publication_restore_aborts a ON a.operation_id=r.operation_id
 LEFT JOIN publication_restore_failures f ON f.operation_id=r.operation_id
 ORDER BY r.created_at DESC,r.operation_id DESC`
}
