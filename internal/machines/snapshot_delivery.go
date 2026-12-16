package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

type SnapshotOperation struct {
	OperationID   string                      `json:"operation_id"`
	SnapshotID    string                      `json:"snapshot_id"`
	NodeID        string                      `json:"node_id"`
	Action        string                      `json:"action"`
	Command       hostruntime.SnapshotCommand `json:"command"`
	CommandSHA256 string                      `json:"command_sha256"`
	RequestedAt   time.Time                   `json:"requested_at"`
}
type SnapshotAuthorization struct {
	Grant executiongrant.Grant `json:"grant"`
}
type SnapshotCompletion struct {
	ManifestSHA256      string    `json:"manifest_sha256"`
	OperationID         string    `json:"operation_id"`
	SnapshotID          string    `json:"snapshot_id"`
	CommandSHA256       string    `json:"command_sha256"`
	State               string    `json:"state"`
	DiskReservationHeld bool      `json:"disk_reservation_held"`
	CompletedAt         time.Time `json:"completed_at"`
}

const snapshotOperationColumns = `operation_id,snapshot_id,node_id,action,command,command_sha256,requested_at`

func scanSnapshotOperation(row scanner) (SnapshotOperation, error) {
	var r SnapshotOperation
	var raw []byte
	e := row.Scan(&r.OperationID, &r.SnapshotID, &r.NodeID, &r.Action, &raw, &r.CommandSHA256, &r.RequestedAt)
	if e != nil {
		return r, e
	}
	if len(raw) > 65536 || json.Unmarshal(raw, &r.Command) != nil || !r.Command.Valid() || r.Command.SHA256() != r.CommandSHA256 || r.Command.OperationID != r.OperationID || r.Command.SnapshotID != r.SnapshotID || r.Command.SourceNodeID != r.NodeID || r.Command.Action != r.Action {
		return r, ErrConflict
	}
	return r, nil
}
func (s *Store) DeleteSnapshot(ctx context.Context, actor, project, snapshot, key string) (SnapshotOperation, bool, error) {
	var empty SnapshotOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(snapshot) || !text(key, 256) {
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
	if e = snapshotInProject(ctx, tx, project, snapshot); e != nil {
		return empty, false, e
	}
	old, raw, h, e := snapshotRequest(ctx, tx, project, "snapshot.delete", key, snapshot)
	if e != nil {
		return empty, false, e
	}
	if old != "" {
		r, e := scanSnapshotOperation(tx.QueryRowContext(ctx, `SELECT `+snapshotOperationColumns+` FROM snapshot_operations WHERE operation_id=$1`, old))
		if e != nil {
			return empty, false, e
		}
		pair, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 AND project_id=$2`, snapshot, project))
		if e != nil {
			return empty, false, e
		}
		if pair.deleteCommand(old, r.Command.IssuedAt).SHA256() != r.CommandSHA256 {
			return empty, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	// Restore locks the node before the snapshot. Take the key-share lock
	// required by the snapshot_operations foreign key in that same order,
	// so inserting the delete command cannot wait on a competing restore.
	var node string
	e = tx.QueryRowContext(ctx, `SELECT n.id FROM disk_snapshots d JOIN nodes n ON n.id=d.node_id
 WHERE d.id=$1 AND d.project_id=$2 FOR KEY SHARE OF n`, snapshot, project).Scan(&node)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	}
	if e != nil {
		return empty, false, e
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 AND project_id=$2 FOR UPDATE`, snapshot, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	}
	if e != nil {
		return empty, false, e
	}
	if r.NodeID != node || r.State != "ready" {
		return empty, false, ErrConflict
	}
	if e = requireSnapshotBacking(ctx, tx, r); e != nil {
		return empty, false, e
	}
	var refs bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_restore_references WHERE snapshot_id=$1 AND released_at IS NULL) OR EXISTS(SELECT 1 FROM snapshot_transfer_references WHERE snapshot_id=$1 AND released_at IS NULL)`, snapshot).Scan(&refs); e != nil {
		return empty, false, e
	}
	if refs {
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
	c := r.deleteCommand(op, now)
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'snapshot.delete',$3,$4,$5)`, op, project, key, h, string(raw)); e != nil {
		return empty, false, e
	}
	if e = insertSnapshotOperation(ctx, tx, c); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE disk_snapshots SET state='deleting' WHERE id=$1`, snapshot); e != nil {
		return empty, false, e
	}
	result, e := scanSnapshotOperation(tx.QueryRowContext(ctx, `SELECT `+snapshotOperationColumns+` FROM snapshot_operations WHERE operation_id=$1`, op))
	if e != nil {
		return empty, false, e
	}
	return confirmedRelease(result, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "snapshot.delete", audit.OutcomeAccepted).Target(project, snapshot).Operation(op)))
}

// Only the action, operation, manifest pin and issuance time change.
// Preserve the complete captured source even if the machine has moved.
func (r Snapshot) deleteCommand(op string, now time.Time) hostruntime.SnapshotCommand {
	c := r.Command
	c.Action = "delete"
	c.OperationID = op
	c.SnapshotManifestSHA256 = r.ManifestSHA256
	c.IssuedAt = now.UTC()
	return c
}

// Called with authenticated node and snapshot row locked. Capture never follows
// a changed incarnation; delete is independent of the source machine's lifetime.
func snapshotAuthority(ctx context.Context, tx *sql.Tx, o SnapshotOperation, r Snapshot, dispatch bool) error {
	if o.Action == "delete" && r.deleteCommand(o.OperationID, o.Command.IssuedAt).SHA256() != o.CommandSHA256 {
		return ErrConflict
	}
	if e := rebootUnfenced(ctx, tx, r.SourceMachineID); e != nil {
		return e
	}
	if o.Action == "delete" {
		if r.State != "deleting" {
			return ErrConflict
		}
		if err := requireSnapshotBacking(ctx, tx, r); err != nil {
			return err
		}
		var refs bool
		if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_restore_references WHERE snapshot_id=$1 AND released_at IS NULL) OR EXISTS(SELECT 1 FROM snapshot_transfer_references WHERE snapshot_id=$1 AND released_at IS NULL)`, r.ID).Scan(&refs); e != nil {
			return e
		}
		if refs {
			return ErrConflict
		}
		return nil
	}
	if r.State != "capturing" || r.Command.SHA256() != o.CommandSHA256 {
		return ErrConflict
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR SHARE`, r.SourceMachineID))
	if e != nil {
		return e
	}
	q := o.Command
	if m.CurrentOperationID != q.SourceStartOperationID || m.Generation != q.SourceGeneration || m.AssignmentID != q.SourceAssignmentID || m.AssignmentEpoch != q.SourceAssignmentEpoch || m.NodeID != q.SourceNodeID || m.NodeGenerationSHA256 != q.SourceNodeGenerationSHA256 || m.DesiredState != "stopped" || m.ObservedState != "stopped" {
		return ErrConflict
	}
	c, e := loadCommand(ctx, tx, o.NodeID, q.SourceStartOperationID)
	if e != nil {
		return e
	}
	if c.SHA256() != q.SourceStartCommandSHA256 {
		return ErrConflict
	}
	stop, e := snapshotStopped(ctx, tx, m, c)
	if e != nil {
		return e
	}
	if stop.StopOperationID != q.StopOperationID || hostruntime.ShutdownEvidenceSHA256(*stop.Status.Shutdown) != q.ShutdownEvidenceSHA256 {
		return ErrConflict
	}
	// A capture may have waited since admission. Check its independent
	// paired-disk charge before delivery, grant issuance and completion.
	proof := stop.Status.Shutdown
	expected := (proof.RootFilesystem.FilesystemBytes + proof.DataFilesystem.FilesystemBytes + (1 << 20) - 1) >> 20
	var reserved int64
	e = tx.QueryRowContext(ctx, `SELECT disk_mib FROM snapshot_reservations
 WHERE snapshot_id=$1 AND project_id=$2 AND node_id=$3 AND released_at IS NULL FOR SHARE`,
		r.ID, r.ProjectID, r.NodeID).Scan(&reserved)
	if errors.Is(e, sql.ErrNoRows) || (e == nil && reserved != expected) {
		return ErrConflict
	}
	if e != nil {
		return e
	}
	if dispatch {
		if e = snapshotNodeReady(ctx, tx, c); e != nil {
			return e
		}
		profile, e := snapshotQualifiedProfile(ctx, tx, c)
		if e != nil {
			return e
		}
		if profile != q.QualifiedProfileSHA256 {
			return ErrConflict
		}
	}
	return nil
}
func (s *Store) NextSnapshot(ctx context.Context, leaf *x509.Certificate) (*SnapshotOperation, error) {
	return s.NextSnapshotOutside(ctx, leaf, nil)
}

// NextSnapshotOutside skips busy sources for one poll only. The hint cannot
// grant authority, change an operation, release a charge or reorder work
// within a single source. Conflicts block only their own source for this poll.
func (s *Store) NextSnapshotOutside(ctx context.Context, leaf *x509.Certificate, busy []string) (*SnapshotOperation, error) {
	if len(busy) > 1024 {
		return nil, ErrInvalid
	}
	for _, id := range busy {
		if !commandID.MatchString(id) {
			return nil, ErrInvalid
		}
	}
	// Never append a skipped source into the caller's backing array.
	busy = busy[:len(busy):len(busy)]
	// Fetch just one command on the normal path. After a conflict read
	// bounded pages so malformed rows do not each cost a transaction.
	limit := 1
	for skipped := 0; skipped < 512; {
		op, blocked, err := s.nextSnapshotCandidate(ctx, leaf, busy, limit)
		if err != nil || op != nil {
			return op, err
		}
		if len(blocked) == 0 {
			if skipped > 0 {
				return nil, ErrConflict
			}
			return nil, nil
		}
		busy = append(busy, blocked...)
		// Admission caps each node at 512 lifetime snapshot identities.
		skipped += len(blocked)
		limit = min(32, 512-skipped)
	}
	return nil, ErrConflict
}

// Release all locks on a conflicting source before trying another one.
// Authentication, database and commit errors stop the poll immediately.
func (s *Store) nextSnapshotCandidate(ctx context.Context, leaf *x509.Certificate, busy []string, limit int) (*SnapshotOperation, []string, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, nil, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return nil, nil, e
	}
	// The stored source identity stays authoritative if a command cannot
	// be decoded. Keep only the oldest pending operation for each source.
	rows, e := tx.QueryContext(ctx, `SELECT `+snapshotOperationColumns+`,source_machine_id FROM (
 SELECT DISTINCT ON (d.source_machine_id) o.*,d.source_machine_id
 FROM snapshot_operations o JOIN disk_snapshots d ON d.id=o.snapshot_id
 WHERE o.node_id=$1 AND o.completed_at IS NULL
 AND NOT (d.source_machine_id=ANY(COALESCE($2::text[],'{}')))
 ORDER BY d.source_machine_id,o.requested_at,o.operation_id
 ) heads ORDER BY requested_at,operation_id LIMIT $3`, node, busy, limit)
	if e != nil {
		return nil, nil, e
	}
	defer rows.Close()
	var blocked []string
	var source string
	var candidate *SnapshotOperation
	for rows.Next() {
		o, e := scanSnapshotOperation(recoveryScan{rows, []any{&source}})
		if errors.Is(e, ErrConflict) {
			blocked = append(blocked, source)
			continue
		}
		if e != nil {
			return nil, nil, e
		}
		candidate = &o
		break
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if candidate == nil {
		if len(blocked) > 0 {
			return nil, blocked, nil
		}
		return nil, nil, tx.Commit()
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 FOR SHARE`, candidate.SnapshotID))
	if e == nil {
		e = snapshotAuthority(ctx, tx, *candidate, r, false)
	}
	if errors.Is(e, ErrConflict) {
		return nil, append(blocked, source), nil
	}
	if e != nil {
		return nil, nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, nil, e
	}
	return candidate, nil, nil
}
func (s *Store) AuthorizeSnapshot(ctx context.Context, leaf *x509.Certificate, operation, hash string) (SnapshotAuthorization, error) {
	var empty SnapshotAuthorization
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) || s.signer == nil {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, e
	}
	o, e := scanSnapshotOperation(tx.QueryRowContext(ctx, `SELECT `+snapshotOperationColumns+` FROM snapshot_operations WHERE operation_id=$1 AND node_id=$2 AND completed_at IS NULL`, operation, node))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrConflict
	}
	if e != nil {
		return empty, e
	}
	if o.CommandSHA256 != hash {
		return empty, ErrConflict
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 FOR SHARE`, o.SnapshotID))
	if e != nil {
		return empty, e
	}
	if e = snapshotAuthority(ctx, tx, o, r, true); e != nil {
		return empty, e
	}
	scope := executiongrant.SnapshotCreateScope
	if o.Action == "delete" {
		scope = executiongrant.SnapshotDeleteScope
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, e
	}
	g, e := s.signer.SignSnapshot(scope, hash, node, o.Command.SourceNodeGenerationSHA256, operation, now)
	if e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return SnapshotAuthorization{Grant: g}, nil
}
func (s *Store) CompleteSnapshot(ctx context.Context, leaf *x509.Certificate, result hostruntime.SnapshotResult) (SnapshotCompletion, bool, error) {
	var empty SnapshotCompletion
	if !commandID.MatchString(result.OperationID) || !commandHash.MatchString(result.CommandSHA256) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, false, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, false, e
	}
	o, e := scanSnapshotOperation(tx.QueryRowContext(ctx, `SELECT `+snapshotOperationColumns+` FROM snapshot_operations WHERE operation_id=$1 AND node_id=$2`, result.OperationID, node))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	}
	if e != nil {
		return empty, false, e
	}
	if result.ValidateFor(o.Command) != nil {
		return empty, false, ErrInvalid
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 FOR UPDATE`, o.SnapshotID))
	if e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(result)
	hash := sha256.Sum256(raw)
	completionAt := func(now time.Time) SnapshotCompletion {
		return SnapshotCompletion{ManifestSHA256: result.ManifestSHA256, OperationID: o.OperationID, SnapshotID: r.ID, CommandSHA256: o.CommandSHA256, State: result.State, DiskReservationHeld: o.Action == "create", CompletedAt: now}
	}
	var previous, completion []byte
	var at sql.NullTime
	var exact bool
	if e = tx.QueryRowContext(ctx, `SELECT result_sha256,completion,completed_at,
 COALESCE(result=$2::jsonb AND completion->'disk_reservation_held'=to_jsonb(action='create'),false)
 FROM snapshot_operations WHERE operation_id=$1 FOR UPDATE`, o.OperationID, string(raw)).Scan(&previous, &completion, &at, &exact); e != nil {
		return empty, false, e
	}
	if previous != nil {
		// A capture receipt remains historical after deletion. Compare it
		// with its own transition, independent of the current disk hold.
		// Both receipts must still identify the retained immutable pair.
		if result.ManifestSHA256 != r.ManifestSHA256 {
			return empty, false, ErrConflict
		}
		transition := r.ReadyAt
		if o.Action == "delete" {
			transition = r.DeletedAt
		}
		var prior SnapshotCompletion
		if !bytes.Equal(previous, hash[:]) || !exact || !at.Valid || transition == nil || !at.Time.Equal(*transition) ||
			len(completion) > 65536 || decodeStrictJSON(completion, &prior) != nil || prior != completionAt(at.Time.UTC()) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(prior, true, tx.Commit())
	}
	if e = snapshotAuthority(ctx, tx, o, r, false); e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	if o.Action == "create" {
		m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1`, r.SourceMachineID))
		if e != nil {
			return empty, false, e
		}
		c, e := loadCommand(ctx, tx, node, o.Command.SourceStartOperationID)
		if e != nil {
			return empty, false, e
		}
		stop, e := snapshotStopped(ctx, tx, m, c)
		if e != nil {
			return empty, false, e
		}
		if result.Manifest.Root.Bytes != stop.Status.Shutdown.RootFilesystem.FilesystemBytes || result.Manifest.Data.Bytes != stop.Status.Shutdown.DataFilesystem.FilesystemBytes {
			return empty, false, ErrConflict
		}
		manifest, _ := json.Marshal(result.Manifest)
		_, e = tx.ExecContext(ctx, `UPDATE disk_snapshots SET state='ready',manifest=$2,manifest_sha256=$3,ready_at=$4 WHERE id=$1`, r.ID, string(manifest), result.ManifestSHA256, now)
	} else {
		_, e = tx.ExecContext(ctx, `UPDATE disk_snapshots SET state='deleted',deleted_at=$2 WHERE id=$1`, r.ID, now)
		if e == nil {
			_, e = tx.ExecContext(ctx, `UPDATE snapshot_reservations SET released_at=$2 WHERE snapshot_id=$1 AND released_at IS NULL`, r.ID, now)
		}
	}
	if e != nil {
		return empty, false, e
	}
	receipt := completionAt(now)
	encoded, _ := json.Marshal(receipt)
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_operations SET completed_at=$2,result=$3,result_sha256=$4,completion=$5 WHERE operation_id=$1`, o.OperationID, now, string(raw), hash[:], string(encoded)); e != nil {
		return empty, false, e
	}
	if e = snapshotCompleteOperation(ctx, tx, o.OperationID, raw, hash[:]); e != nil {
		return empty, false, e
	}
	action := "snapshot.delete"
	if o.Action == "create" {
		action = "snapshot.create"
	}
	return confirmedRelease(receipt, false, audit.RecordAndCommit(ctx, tx, completionEvent(leaf, node, action, r.ProjectID, r.ID, o.OperationID, hash[:])))
}
func snapshotCompleteOperation(ctx context.Context, tx *sql.Tx, op string, raw, hash []byte) error {
	var state string
	var revision int64
	if e := tx.QueryRowContext(ctx, `SELECT status,revision FROM operations WHERE id=$1 FOR UPDATE`, op).Scan(&state, &revision); e != nil {
		return e
	}
	if state != "pending" || revision != 0 {
		return ErrConflict
	}
	for _, target := range []string{"running", "succeeded"} {
		next := revision + 1
		if _, e := tx.ExecContext(ctx, `UPDATE operations SET status=$2,revision=$3,observed_state=$4 WHERE id=$1`, op, target, next, string(raw)); e != nil {
			return e
		}
		if _, e := tx.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,observed_state) VALUES($1,$2,$3,$4,$5,$6,$7)`, op, "snapshot:"+target, hash, revision, next, target, string(raw)); e != nil {
			return e
		}
		payload, _ := json.Marshal(map[string]any{"operation_id": op, "revision": next, "status": target})
		if e := observationEvent(ctx, tx, op, "operation.transitioned", next, payload); e != nil {
			return e
		}
		revision = next
	}
	return nil
}
