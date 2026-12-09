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
		return r, true, tx.Commit()
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 AND project_id=$2 FOR UPDATE`, snapshot, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	}
	if e != nil {
		return empty, false, e
	}
	if r.State != "ready" {
		return empty, false, ErrConflict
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
	c := r.Command
	c.Action = "delete"
	c.OperationID = op
	c.SnapshotManifestSHA256 = r.ManifestSHA256
	c.IssuedAt = now.UTC()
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
	return result, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "snapshot.delete", audit.OutcomeAccepted).Target(project, snapshot).Operation(op))
}

// Called with authenticated node and snapshot row locked. Capture never follows
// a changed incarnation; delete is independent of the source machine's lifetime.
func snapshotAuthority(ctx context.Context, tx *sql.Tx, o SnapshotOperation, r Snapshot, dispatch bool) error {
	if e := rebootUnfenced(ctx, tx, o.Command.SourceMachineID); e != nil {
		return e
	}
	if o.Action == "delete" {
		if r.State != "deleting" || r.ManifestSHA256 != o.Command.SnapshotManifestSHA256 {
			return ErrConflict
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
	if r.State != "capturing" {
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
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return nil, e
	}
	o, e := scanSnapshotOperation(tx.QueryRowContext(ctx, `SELECT `+snapshotOperationColumns+` FROM snapshot_operations WHERE node_id=$1 AND completed_at IS NULL ORDER BY requested_at,operation_id LIMIT 1`, node))
	if errors.Is(e, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if e != nil {
		return nil, e
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 FOR SHARE`, o.SnapshotID))
	if e != nil {
		return nil, e
	}
	if e = snapshotAuthority(ctx, tx, o, r, false); e != nil {
		return nil, e
	}
	return &o, tx.Commit()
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
	return SnapshotAuthorization{Grant: g}, tx.Commit()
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
	var previous, completion []byte
	if e = tx.QueryRowContext(ctx, `SELECT result_sha256,completion FROM snapshot_operations WHERE operation_id=$1 FOR UPDATE`, o.OperationID).Scan(&previous, &completion); e != nil {
		return empty, false, e
	}
	if previous != nil {
		if !bytes.Equal(previous, hash[:]) || json.Unmarshal(completion, &empty) != nil {
			return empty, false, ErrConflict
		}
		return empty, true, tx.Commit()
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
		var reserved int64
		if e = tx.QueryRowContext(ctx, `SELECT disk_mib FROM snapshot_reservations WHERE snapshot_id=$1 AND released_at IS NULL`, r.ID).Scan(&reserved); e != nil {
			return empty, false, e
		}
		if (result.Manifest.Root.Bytes+result.Manifest.Data.Bytes+(1<<20)-1)>>20 != reserved {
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
	empty = SnapshotCompletion{ManifestSHA256: result.ManifestSHA256, OperationID: o.OperationID, SnapshotID: r.ID, CommandSHA256: o.CommandSHA256, State: result.State, DiskReservationHeld: o.Action == "create", CompletedAt: now}
	encoded, _ := json.Marshal(empty)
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
	return empty, false, audit.RecordAndCommit(ctx, tx, completionEvent(leaf, node, action, r.ProjectID, r.ID, o.OperationID, hash[:]))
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
