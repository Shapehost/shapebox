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

type PublicationRestoreAbort struct {
	SupersededAt *time.Time                                 `json:"superseded_at,omitempty"`
	Command      Command                                    `json:"command"`
	Abort        hostruntime.PublicationImportAbort         `json:"abort"`
	State        string                                     `json:"state"`
	DrainedAt    *time.Time                                 `json:"drained_at,omitempty"`
	ReleasedAt   *time.Time                                 `json:"released_at,omitempty"`
	Receipt      *hostruntime.PublicationImportAbortReceipt `json:"receipt,omitempty"`
}

func (v PublicationRestoreAbort) ValidFor(c Command) bool {
	spec, e := c.PublicationRestoreSpec()
	if e != nil || !v.Command.Valid() || v.Command.SHA256() != c.SHA256() || !v.Abort.ValidFor(spec) {
		return false
	}
	if v.State != "superseded" && v.SupersededAt != nil {
		return false
	}
	switch v.State {
	case "superseded":
		return v.SupersededAt != nil && !v.SupersededAt.Before(v.Abort.RequestedAt) && v.ReleasedAt == nil && v.Receipt == nil && (v.DrainedAt == nil || !v.DrainedAt.Before(v.Abort.RequestedAt))
	case "requested":
		return v.DrainedAt == nil && v.ReleasedAt == nil && v.Receipt == nil
	case "drained":
		return v.DrainedAt != nil && !v.DrainedAt.Before(v.Abort.RequestedAt) && v.ReleasedAt == nil && v.Receipt == nil
	case "released":
		return v.DrainedAt != nil && !v.DrainedAt.Before(v.Abort.RequestedAt) && v.ReleasedAt != nil && !v.ReleasedAt.Before(*v.DrainedAt) && v.Receipt != nil && v.Receipt.ValidFor(v.Abort)
	}
	return false
}
func publicationRestoreAbortAbsent(ctx context.Context, tx *sql.Tx, c Command) error {
	if c.Version != 4 {
		return nil
	}
	var exists bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM publication_restore_aborts WHERE operation_id=$1)`, c.OperationID).Scan(&exists); e != nil {
		return e
	}
	if exists {
		return ErrConflict
	}
	return nil
}
func loadPublicationRestoreAbort(ctx context.Context, tx *sql.Tx, c Command) (PublicationRestoreAbort, error) {
	var v PublicationRestoreAbort
	var raw, receipt []byte
	var hash string
	e := tx.QueryRowContext(ctx, `SELECT abort,abort_sha256,drained_at,released_at,receipt,superseded_at FROM publication_restore_aborts WHERE operation_id=$1 AND machine_id=$2`, c.OperationID, c.MachineID).Scan(&raw, &hash, &v.DrainedAt, &v.ReleasedAt, &receipt, &v.SupersededAt)
	if e != nil {
		return v, e
	}
	if len(raw) > 65536 || json.Unmarshal(raw, &v.Abort) != nil || v.Abort.SHA256() != hash {
		return v, ErrConflict
	}
	if len(receipt) > 0 {
		if len(receipt) > 65536 || json.Unmarshal(receipt, &v.Receipt) != nil {
			return v, ErrConflict
		}
	}
	v.Command = c
	v.State = "requested"
	if v.DrainedAt != nil {
		v.State = "drained"
	}
	if v.ReleasedAt != nil {
		v.State = "released"
	}
	if v.SupersededAt != nil {
		v.State = "superseded"
	}
	if !v.ValidFor(c) {
		return PublicationRestoreAbort{}, ErrConflict
	}
	return v, nil
}
func publicationAbortNodeLock(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, operation, hash string) (Command, Machine, error) {
	var c Command
	var m Machine
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return c, m, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return c, m, e
	}
	c, e = loadCommand(ctx, tx, node, operation)
	if e != nil {
		return c, m, e
	}
	if c.Version != 4 || c.SHA256() != hash {
		return c, m, ErrConflict
	}
	m, e = scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND node_id=$2 FOR UPDATE`, c.MachineID, node))
	return c, m, e
}
func publicationAbortUnstarted(ctx context.Context, tx *sql.Tx, c Command, m Machine) error {
	if m.CurrentOperationID != c.OperationID || m.Generation != 1 || m.AssignmentID != c.AssignmentID || m.AssignmentEpoch != c.Epoch || m.NodeGenerationSHA256 != c.NodeGeneration || m.DesiredState != "running" || m.ObservedState != "pending" || m.RuntimeStartedAt != nil {
		return ErrConflict
	}
	var state string
	var revision int64
	if e := tx.QueryRowContext(ctx, `SELECT status,revision FROM operations WHERE id=$1 FOR UPDATE`, c.OperationID).Scan(&state, &revision); e != nil {
		return e
	}
	if state != "pending" || revision != 0 {
		return ErrConflict
	}
	// Keep the exact target charge and staging reference locked through
	// cleanup authorization or settlement. Neither depends on source liveness.
	if c.PublicationRestore == nil || m.ProjectID != c.RestoreProjectID {
		return ErrConflict
	}
	var held string
	err := tx.QueryRowContext(ctx, `SELECT r.machine_id FROM machine_reservations r
 JOIN publication_restore_references f ON f.machine_id=r.machine_id AND f.project_id=r.project_id AND f.node_id=r.node_id
 WHERE r.machine_id=$1 AND r.node_id=$2 AND r.project_id=$3
 AND r.released_at IS NULL AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL
 AND r.vcpus=$4 AND r.memory_mib=$5 AND r.disk_mib=$6
 AND f.operation_id=$7 AND f.publication_id=$8 AND f.staging_mib=$9 AND f.released_at IS NULL
 FOR UPDATE OF r,f`, c.MachineID, c.NodeID, c.RestoreProjectID, c.ReservedVCPUs, c.ReservedMemoryMiB, c.ReservedDiskMiB,
		c.OperationID, c.PublicationRestore.PublicationID, PublicationStagingMiB).Scan(&held)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return nil
}
func (s *Store) AbortPublicationRestore(ctx context.Context, actor, project, machine, key string) (_ PublicationRestoreAbort, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var z PublicationRestoreAbort
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return z, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return z, false, e
	}
	// An unknown machine, or one of another project, is refused like an
	// unknown id (403) before the idempotency record, so reusing a key cannot
	// turn the refusal into a changed-request 409 (SEC-58). Machine rows are
	// never deleted or moved, so a replay always passes.
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return z, false, e
	}
	prior, raw, hash, e := publicationRequest(ctx, tx, project, "machine.restore.abort", key, map[string]string{"machine_id": machine})
	if e != nil {
		return z, false, e
	}
	if prior != "" {
		var node, op string
		if e = tx.QueryRowContext(ctx, `SELECT i.node_id,i.operation_id FROM publication_restore_aborts a JOIN machine_incarnations i ON i.operation_id=a.operation_id WHERE a.abort_operation_id=$1 AND a.machine_id=$2`, prior, machine).Scan(&node, &op); e != nil {
			return z, false, e
		}
		c, e := loadCommand(ctx, tx, node, op)
		if e != nil {
			return z, false, e
		}
		v, e := loadPublicationRestoreAbort(ctx, tx, c)
		if e != nil {
			return z, false, e
		}
		return confirmedRelease(v, true, tx.Commit())
	}
	var locked, node string
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked); e != nil {
		return z, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); errors.Is(e, sql.ErrNoRows) {
		return z, false, ErrUnauthorized
	} else if e != nil {
		return z, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&locked); e != nil {
		return z, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project))
	if e != nil {
		return z, false, e
	}
	c, e := loadCommand(ctx, tx, node, m.CurrentOperationID)
	if e != nil {
		return z, false, e
	}
	spec, e := c.PublicationRestoreSpec()
	if e != nil {
		return z, false, ErrConflict
	}
	if e = publicationAbortUnstarted(ctx, tx, c, m); e != nil {
		return z, false, e
	}
	if e = publicationRestoreAbortAbsent(ctx, tx, c); e != nil {
		return z, false, e
	}
	v, e := requestPublicationRestoreAbort(ctx, tx, project, machine, key, raw, hash, c, spec, false)
	if e != nil {
		return z, false, e
	}
	return confirmedRelease(v, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "publication.restore.abort", audit.OutcomeAccepted).Target(project, machine).Operation(v.Abort.AbortOperationID).With("restore_operation_id", c.OperationID)))
}

// requestPublicationRestoreAbort records an abort of the unstarted restore c
// as the operation project/key with the request raw/hash: the abort intent,
// its operations row and its delivery event. The caller has locked the
// machine, checked publicationAbortUnstarted and publicationRestoreAbortAbsent,
// and records the audit event. The terminal failure of SNP-56 (a) requests
// its abort through this same function, so the drain, helper receipt and
// completion that release the holds are the user abort's.
func requestPublicationRestoreAbort(ctx context.Context, tx *sql.Tx, project, machine, key string, raw, hash []byte, c Command, spec hostruntime.PublicationRestoreSpec, terminal bool) (PublicationRestoreAbort, error) {
	var z PublicationRestoreAbort
	op, e := id()
	if e != nil {
		return z, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return z, e
	}
	abort := hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: op, RequestedAt: now.UTC()}
	encoded, _ := json.Marshal(abort)
	// An operator can have used the derived key for another restore.
	// Keep that operation intact. Only an internal terminal abort may
	// choose another key, bound to its fresh abort operation ID.
	const insert = `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.restore.abort',$3,$4,$5)
 ON CONFLICT (project_id,action,idempotency_key) DO NOTHING RETURNING id`
	var inserted string
	e = tx.QueryRowContext(ctx, insert, op, project, key, hash, string(raw)).Scan(&inserted)
	if errors.Is(e, sql.ErrNoRows) && terminal {
		e = tx.QueryRowContext(ctx, insert, op, project, key+":"+op, hash, string(raw)).Scan(&inserted)
	}
	if errors.Is(e, sql.ErrNoRows) {
		return z, ErrConflict
	}
	if e != nil {
		return z, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO publication_restore_aborts(operation_id,abort_operation_id,machine_id,abort,abort_sha256,requested_at) VALUES($1,$2,$3,$4,$5,$6)`, c.OperationID, op, machine, string(encoded), abort.SHA256(), abort.RequestedAt); e != nil {
		return z, e
	}
	event, e := id()
	if e != nil {
		return z, e
	}
	payload, _ := json.Marshal(map[string]string{"operation_id": op, "machine_id": machine})
	if _, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, event, op, string(payload)); e != nil {
		return z, e
	}
	return PublicationRestoreAbort{Command: c, Abort: abort, State: "requested"}, nil
}
func (s *Store) GetPublicationRestoreAbort(ctx context.Context, leaf *x509.Certificate, operation, hash string) (*PublicationRestoreAbort, error) {
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return nil, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	c, m, e := publicationAbortNodeLock(ctx, tx, leaf, operation, hash)
	if e != nil {
		return nil, e
	}
	v, e := loadPublicationRestoreAbort(ctx, tx, c)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if e != nil {
		return nil, e
	}
	if v.State != "released" && v.State != "superseded" && (m.CurrentOperationID != c.OperationID || m.RuntimeStartedAt != nil) {
		if e = supersedePublicationRestoreAbort(ctx, tx, c); e != nil {
			return nil, e
		}
		v, e = loadPublicationRestoreAbort(ctx, tx, c)
		if e != nil {
			return nil, e
		}
	}
	return confirmedResult(&v, tx.Commit())
}
func (s *Store) DrainPublicationRestoreAbort(ctx context.Context, leaf *x509.Certificate, abort hostruntime.PublicationImportAbort) (PublicationRestoreAbort, error) {
	var z PublicationRestoreAbort
	if !abort.ValidFor(abort.Spec) {
		return z, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	c, m, e := publicationAbortNodeLock(ctx, tx, leaf, abort.Spec.Restore.OperationID, abort.Spec.Restore.CommandSHA256)
	if e != nil {
		return z, e
	}
	v, e := loadPublicationRestoreAbort(ctx, tx, c)
	if errors.Is(e, sql.ErrNoRows) {
		return z, ErrConflict
	}
	if e != nil {
		return z, e
	}
	if v.Abort.SHA256() != abort.SHA256() {
		return z, ErrConflict
	}
	if v.State != "requested" {
		return confirmedResult(v, tx.Commit())
	}
	if e = publicationAbortUnstarted(ctx, tx, c, m); e != nil {
		return z, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return z, e
	}
	now = now.UTC()
	if _, e = tx.ExecContext(ctx, `UPDATE publication_restore_aborts SET drained_at=$2 WHERE operation_id=$1`, c.OperationID, now); e != nil {
		return z, e
	}
	v.State = "drained"
	v.DrainedAt = &now
	return confirmedResult(v, tx.Commit())
}
func (s *Store) AuthorizePublicationRestoreAbort(ctx context.Context, leaf *x509.Certificate, abort hostruntime.PublicationImportAbort) (executiongrant.Grant, error) {
	var z executiongrant.Grant
	if !abort.ValidFor(abort.Spec) {
		return z, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	c, m, e := publicationAbortNodeLock(ctx, tx, leaf, abort.Spec.Restore.OperationID, abort.Spec.Restore.CommandSHA256)
	if e != nil {
		return z, e
	}
	v, e := loadPublicationRestoreAbort(ctx, tx, c)
	if errors.Is(e, sql.ErrNoRows) {
		return z, ErrConflict
	}
	if e != nil {
		return z, e
	}
	if v.Abort.SHA256() != abort.SHA256() || (v.State == "requested" || v.State == "superseded") {
		return z, ErrConflict
	}
	if v.State != "released" {
		if e = publicationAbortUnstarted(ctx, tx, c, m); e != nil {
			return z, e
		}
	}
	if e := rebootUnfenced(ctx, tx, c.MachineID); e != nil {
		return z, e
	}
	// Certificate overlap may have ended while waiting for cleanup locks.
	if e = authenticate(ctx, tx, leaf, c.NodeID); e != nil {
		return z, e
	}
	grant, e := s.signer.SignPublicationRestoreAbort(abort.SHA256(), c.NodeID, c.NodeGeneration, abort.AbortOperationID, time.Now().UTC())
	if e != nil {
		return z, e
	}
	return confirmedResult(grant, tx.Commit())
}
func (s *Store) CompletePublicationRestoreAbort(ctx context.Context, leaf *x509.Certificate, receipt hostruntime.PublicationImportAbortReceipt) (PublicationRestoreAbort, error) {
	var z PublicationRestoreAbort
	abort := receipt.Abort
	if !receipt.ValidFor(abort) {
		return z, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	c, m, e := publicationAbortNodeLock(ctx, tx, leaf, abort.Spec.Restore.OperationID, abort.Spec.Restore.CommandSHA256)
	if e != nil {
		return z, e
	}
	v, e := loadPublicationRestoreAbort(ctx, tx, c)
	if errors.Is(e, sql.ErrNoRows) {
		return z, ErrConflict
	}
	if e != nil {
		return z, e
	}
	if v.Abort.SHA256() != abort.SHA256() || v.State == "requested" {
		return z, ErrConflict
	}
	if v.State == "superseded" {
		if e = tx.Commit(); e != nil {
			return z, e
		}
		return v, nil
	}
	raw, _ := json.Marshal(receipt)
	sum := sha256.Sum256(raw)
	if v.State == "released" {
		var old []byte
		if e = tx.QueryRowContext(ctx, `SELECT receipt_sha256 FROM publication_restore_aborts WHERE operation_id=$1`, c.OperationID).Scan(&old); e != nil {
			return z, e
		}
		if !bytes.Equal(old, sum[:]) {
			return z, ErrConflict
		}
		if e = tx.Commit(); e != nil {
			return z, e
		}
		return v, nil
	}
	if e = publicationAbortUnstarted(ctx, tx, c, m); e != nil {
		return z, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return z, e
	}
	now = now.UTC()
	if receipt.RemovedAt.After(now.Add(5*time.Second)) || receipt.RemovedAt.Before(*v.DrainedAt) {
		return z, ErrInvalid
	}
	v.State = "released"
	v.ReleasedAt = &now
	v.Receipt = &receipt
	// An abort requested by a terminal restore failure (SNP-56 (a)) settles
	// the restore as failed with its class; any other abort as canceled.
	// The release below is the same either way.
	failure, e := publicationRestoreTerminalFailureOf(ctx, tx, c.OperationID, abort.AbortOperationID)
	if e != nil {
		return z, e
	}
	status, reason := "canceled", "publication_import_aborted"
	completion, _ := json.Marshal(v)
	if failure != nil {
		status, reason = "failed", "publication_import_failed"
		completion, _ = json.Marshal(publicationRestoreFailedCompletion{PublicationRestoreAbort: v, Failure: *failure})
	}
	hash := sha256.Sum256(completion)
	if e = publicationTransition(ctx, tx, c.OperationID, status, 0, completion); e != nil {
		return z, e
	}
	if e = snapshotCompleteOperation(ctx, tx, abort.AbortOperationID, completion, hash[:]); e != nil {
		return z, e
	}
	for _, q := range []string{`UPDATE machine_reservations SET released_at=$2,compute_released_at=$2 WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL`, `UPDATE publication_restore_references SET released_at=$2 WHERE machine_id=$1 AND released_at IS NULL`} {
		r, e := tx.ExecContext(ctx, q, c.MachineID, now)
		if e != nil {
			return z, e
		}
		n, e := r.RowsAffected()
		if e != nil {
			return z, e
		}
		if n != 1 {
			return z, ErrConflict
		}
	}
	if _, e = tx.ExecContext(ctx, `UPDATE publication_restore_aborts SET receipt=$2,receipt_sha256=$3,released_at=$4 WHERE operation_id=$1`, c.OperationID, string(raw), sum[:], now); e != nil {
		return z, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='deleted',desired_revision=desired_revision+1,observed_state='deleted',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, c.MachineID, receipt.RemovedAt); e != nil {
		return z, e
	}
	observation := map[string]any{"machine_id": m.ID, "operation_id": abort.AbortOperationID, "observed_state": "deleted", "observed_revision": m.ObservedRevision + 1, "reservations_held": false, "reason": reason}
	if failure != nil {
		observation["failure_class"] = failure.Class
	}
	payload, _ := json.Marshal(observation)
	if e = observationEvent(ctx, tx, abort.AbortOperationID, "machine.runtime_observed", m.ObservedRevision+1, payload); e != nil {
		return z, e
	}
	if e = tx.Commit(); e != nil {
		return z, e
	}
	return v, nil
}

// Authenticated runtime evidence wins over an abort request. Supersession never
// frees reservations: normal runtime success or verified deletion owns release.
func supersedePublicationRestoreAbort(ctx context.Context, tx *sql.Tx, c Command) error {
	if c.Version != 4 {
		return nil
	}
	v, e := loadPublicationRestoreAbort(ctx, tx, c)
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	if v.State == "released" || v.State == "superseded" {
		return nil
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return e
	}
	now = now.UTC()
	raw, _ := json.Marshal(map[string]any{"reason": "runtime_won", "machine_id": c.MachineID, "operation_id": v.Abort.AbortOperationID})
	if e = publicationTransition(ctx, tx, v.Abort.AbortOperationID, "failed", 0, raw); e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `UPDATE publication_restore_aborts SET superseded_at=$2 WHERE operation_id=$1`, c.OperationID, now)
	return e
}
