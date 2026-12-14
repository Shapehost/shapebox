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

type OrdinaryDisposalRepairAdmission struct {
	DisposalOperationID  string `json:"disposal_operation_id"`
	PriorExecutionSHA256 string `json:"prior_execution_sha256"`
}
type OrdinaryDisposalRepairOperation struct {
	Command  hostruntime.OrdinaryResumeDisposalCommand `json:"command"`
	Repair   hostruntime.OrdinaryResumeDisposalRepair  `json:"repair"`
	IssuerID string                                    `json:"-"`
	Outcome  string                                    `json:"outcome,omitempty"`
}

func readOrdinaryDisposalRepair(ctx context.Context, tx *sql.Tx, id string) (OrdinaryDisposalRepairOperation, OrdinaryResumeDisposalOperation, error) {
	var r OrdinaryDisposalRepairOperation
	var operation, hash string
	var outcome sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT disposal_operation_id,generation,issuer_id,prior_execution_sha256,command_sha256,outcome FROM checkpoint_ordinary_disposal_repairs WHERE repair_id=$1`, id).Scan(&operation, &r.Repair.Generation, &r.IssuerID, &r.Repair.PriorExecutionSHA256, &hash, &outcome)
	if err != nil {
		return r, OrdinaryResumeDisposalOperation{}, err
	}
	r.Repair.OperationID = id
	r.Outcome = outcome.String
	d, err := readOrdinaryResumeDisposal(ctx, tx, operation)
	if err != nil {
		return r, d, err
	}
	r.Command = d.Command
	if !r.Repair.ValidFor(d.Command) || r.Repair.IsZero() || hash != d.Command.SHA256() {
		return r, d, ErrConflict
	}
	return r, d, nil
}
func ordinaryDisposalInitialAvailable(ctx context.Context, tx *sql.Tx, operation string) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_disposal_repairs WHERE disposal_operation_id=$1)`, operation).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrConflict
	}
	return nil
}
func ordinaryDisposalGrantValid(public string, c hostruntime.OrdinaryResumeDisposalCommand, qRaw, eRaw, gRaw []byte) (hostruntime.OrdinaryResumeDisposalExecution, executiongrant.Grant, bool) {
	var q hostruntime.OrdinaryResumeDisposalPreparationRequest
	var e hostruntime.OrdinaryResumeDisposalExecution
	var g executiongrant.Grant
	if json.Unmarshal(qRaw, &q) != nil {
		return e, g, false
	}
	operation := c.OperationID
	if !q.Repair.IsZero() {
		operation = q.Repair.OperationID
	}
	valid := json.Unmarshal(qRaw, &q) == nil && json.Unmarshal(eRaw, &e) == nil && json.Unmarshal(gRaw, &g) == nil && q.Valid() && e.Valid() && q.Command.SHA256() == c.SHA256() && e.Command.SHA256() == c.SHA256() && e.Preparation.Repair == q.Repair && e.Preparation.RequestSHA256 == q.SHA256() && !e.Preparation.PreparedAt.Before(q.IssuedAt) && !e.Preparation.ExpiresAt.After(q.ExpiresAt) && q.ValidAt(g.Payload.IssuedAt) && !e.Preparation.PreparedAt.After(g.Payload.IssuedAt.Add(5*time.Second)) && !g.Payload.ExpiresAt.After(e.Preparation.ExpiresAt) && executiongrant.VerifyCheckpointFor(public, g, executiongrant.OrdinaryResumeDisposalScope, e.SHA256(), c.Recovery.Command.Resume.Manifest.Source.NodeID, c.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation, g.Payload.IssuedAt) == nil
	return e, g, valid
}
func (s *Store) RepairOrdinaryResumeDisposal(ctx context.Context, actor, project, machine, key string, in OrdinaryDisposalRepairAdmission) (_ OrdinaryDisposalRepairOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero OrdinaryDisposalRepairOperation
	if !text(actor, 128) || !text(project, 128) || !text(key, 256) || !commandID.MatchString(machine) || !commandID.MatchString(in.DisposalOperationID) || !commandHash.MatchString(in.PriorExecutionSHA256) {
		return zero, false, ErrInvalid
	}
	if s.signer == nil {
		return zero, false, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return zero, false, err
	}
	if err = member(ctx, tx, actor, project, true); err != nil {
		return zero, false, err
	}
	raw, _ := json.Marshal(struct {
		Machine string `json:"machine_id"`
		OrdinaryDisposalRepairAdmission
	}{machine, in})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "ordinary-disposal-repair:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var existing string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.ordinary-disposal-repair' AND idempotency_key=$2`, project, key).Scan(&existing, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		r, _, e := readOrdinaryDisposalRepair(ctx, tx, existing)
		if e != nil {
			return zero, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, false, err
	}
	var pool, node string
	if err = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); err != nil {
		return zero, false, ErrUnauthorized
	}
	if err = lockAdmissionNode(ctx, tx, node); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); err != nil {
		return zero, false, err
	}
	if err = bodyRecordOwned(ctx, tx, ownedOrdinaryDisposal, in.DisposalOperationID, machine, project); err != nil {
		return zero, false, err
	}
	d, err := readOrdinaryResumeDisposal(ctx, tx, in.DisposalOperationID)
	if err != nil {
		return zero, false, err
	}
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND project_id=$2 AND machine_id=$3 FOR UPDATE`, d.CheckpointID, project, machine))
	if err != nil {
		return zero, false, ErrConflict
	}
	if err = ordinaryDisposalCurrent(ctx, tx, d, cp); err != nil {
		return zero, false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT request,execution,grant_body FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1 AND execution_sha256=$2`, in.DisposalOperationID, in.PriorExecutionSHA256)
	if err != nil {
		return zero, false, err
	}
	issued := false
	for rows.Next() {
		var q, e, g []byte
		if err = rows.Scan(&q, &e, &g); err != nil {
			rows.Close()
			return zero, false, err
		}
		if s.verifyRetainedGrant(func(key string) bool {
			execution, _, valid := ordinaryDisposalGrantValid(key, d.Command, q, e, g)
			return valid && execution.SHA256() == in.PriorExecutionSHA256
		}) {
			issued = true
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, false, err
	}
	if !issued {
		return zero, false, ErrConflict
	}
	var generation, grants int
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(max(generation),0)+1 FROM checkpoint_ordinary_disposal_repairs WHERE disposal_operation_id=$1`, in.DisposalOperationID).Scan(&generation); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1`, in.DisposalOperationID).Scan(&grants); err != nil {
		return zero, false, err
	}
	if generation > 16 || grants >= 16 {
		return zero, false, ErrConflict
	}
	repairID, err := id()
	if err != nil {
		return zero, false, err
	}
	r := OrdinaryDisposalRepairOperation{Command: d.Command, Repair: hostruntime.OrdinaryResumeDisposalRepair{Generation: generation, OperationID: repairID, PriorExecutionSHA256: in.PriorExecutionSHA256}, IssuerID: actor}
	if !r.Repair.ValidFor(d.Command) {
		return zero, false, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.ordinary-disposal-repair',$3,$4,$5)`, repairID, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_disposal_repairs(repair_id,disposal_operation_id,generation,issuer_id,prior_execution_sha256,command_sha256) VALUES($1,$2,$3,$4,$5,$6)`, repairID, in.DisposalOperationID, generation, actor, in.PriorExecutionSHA256, d.Command.SHA256()); err != nil {
		return zero, false, err
	}
	body, _ := json.Marshal(r)
	if err = observationEvent(ctx, tx, repairID, "operation.requested", 0, body); err != nil {
		return zero, false, err
	}
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.repair", "machine.checkpoint.ordinary-disposal-repair", project, machine, repairID)))
}

func ordinaryDisposalRepairNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, repairID string) (OrdinaryDisposalRepairOperation, OrdinaryResumeDisposalOperation, CheckpointOperation, error) {
	r, d, err := readOrdinaryDisposalRepair(ctx, tx, repairID)
	if err != nil {
		return r, d, CheckpointOperation{}, nodeRecord(err)
	}
	cp, err := checkpointNode(ctx, tx, leaf, d.CheckpointID)
	return r, d, cp, err
}
func ordinaryDisposalRepairFresh(ctx context.Context, tx *sql.Tx, r OrdinaryDisposalRepairOperation, d OrdinaryResumeDisposalOperation, cp CheckpointOperation) error {
	if err := ordinaryDisposalCurrent(ctx, tx, d, cp); err != nil {
		return err
	}
	if r.Outcome != "" {
		return ErrConflict
	}
	var latest int
	if err := tx.QueryRowContext(ctx, `SELECT max(generation) FROM checkpoint_ordinary_disposal_repairs WHERE disposal_operation_id=$1`, d.Command.OperationID).Scan(&latest); err != nil {
		return err
	}
	if latest != r.Repair.Generation {
		return ErrConflict
	}
	if err := admin(ctx, tx, r.IssuerID); err != nil {
		return err
	}
	return member(ctx, tx, r.IssuerID, cp.ProjectID, true)
}
func (s *Store) NextOrdinaryDisposalRepair(ctx context.Context, leaf *x509.Certificate, repairID, hash string) (OrdinaryDisposalRepairOperation, error) {
	var zero OrdinaryDisposalRepairOperation
	if !commandID.MatchString(repairID) || !commandHash.MatchString(hash) {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	r, _, _, err := ordinaryDisposalRepairNode(ctx, tx, leaf, repairID)
	if err != nil {
		return zero, err
	}
	if r.Command.SHA256() != hash {
		return zero, ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return r, nil
}
func (s *Store) PrepareOrdinaryDisposalRepair(ctx context.Context, leaf *x509.Certificate, repairID, hash string) (hostruntime.OrdinaryResumeDisposalPreparationRequest, executiongrant.Grant, error) {
	var q hostruntime.OrdinaryResumeDisposalPreparationRequest
	var g executiongrant.Grant
	if !commandID.MatchString(repairID) || !commandHash.MatchString(hash) {
		return q, g, ErrInvalid
	}
	if s.signer == nil {
		return q, g, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return q, g, err
	}
	defer tx.Rollback()
	r, d, cp, err := ordinaryDisposalRepairNode(ctx, tx, leaf, repairID)
	if err != nil {
		return q, g, err
	}
	if d.Command.SHA256() != hash {
		return q, g, ErrConflict
	}
	if err = ordinaryDisposalRepairFresh(ctx, tx, r, d, cp); err != nil {
		return q, g, err
	}
	var now time.Time
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp(),preparation_request FROM checkpoint_ordinary_disposal_repairs WHERE repair_id=$1`, repairID).Scan(&now, &raw); err != nil {
		return q, g, err
	}
	now = now.UTC()
	if len(raw) > 0 && (json.Unmarshal(raw, &q) != nil || !q.Valid() || q.Command.SHA256() != hash || q.Repair != r.Repair) {
		return hostruntime.OrdinaryResumeDisposalPreparationRequest{}, executiongrant.Grant{}, ErrConflict
	}
	if !q.ValidAt(now) {
		q = hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: d.Command, Repair: r.Repair, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
		if !q.Valid() {
			return hostruntime.OrdinaryResumeDisposalPreparationRequest{}, executiongrant.Grant{}, ErrConflict
		}
		body, _ := json.Marshal(q)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_disposal_repairs SET preparation_request=$2 WHERE repair_id=$1`, repairID, string(body)); err != nil {
			return hostruntime.OrdinaryResumeDisposalPreparationRequest{}, executiongrant.Grant{}, err
		}
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeDisposalPrepareScope, q.SHA256(), cp.NodeID, d.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, r.Repair.OperationID, now, q.ExpiresAt)
	if err != nil {
		return hostruntime.OrdinaryResumeDisposalPreparationRequest{}, executiongrant.Grant{}, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.OrdinaryResumeDisposalPreparationRequest{}, executiongrant.Grant{}, err
	}
	return q, g, nil
}
func (s *Store) AuthorizeOrdinaryDisposalRepair(ctx context.Context, leaf *x509.Certificate, input hostruntime.OrdinaryResumeDisposalExecution) (executiongrant.Grant, error) {
	var g executiongrant.Grant
	if !input.Valid() || input.Preparation.Repair.IsZero() {
		return g, ErrInvalid
	}
	if s.signer == nil {
		return g, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return g, err
	}
	defer tx.Rollback()
	r, d, cp, err := ordinaryDisposalRepairNode(ctx, tx, leaf, input.Preparation.Repair.OperationID)
	if err != nil {
		return g, err
	}
	if r.Repair != input.Preparation.Repair || d.Command.SHA256() != input.Command.SHA256() {
		return g, ErrConflict
	}
	if err = ordinaryDisposalRepairFresh(ctx, tx, r, d, cp); err != nil {
		return g, err
	}
	var raw []byte
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp(),preparation_request FROM checkpoint_ordinary_disposal_repairs WHERE repair_id=$1`, r.Repair.OperationID).Scan(&now, &raw); err != nil {
		return g, err
	}
	now = now.UTC()
	var q hostruntime.OrdinaryResumeDisposalPreparationRequest
	p := input.Preparation
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || q.Command.SHA256() != d.Command.SHA256() || q.Repair != r.Repair || p.RequestSHA256 != q.SHA256() || p.PreparedAt.Before(q.IssuedAt) || p.PreparedAt.After(now.Add(5*time.Second)) || !p.ExpiresAt.After(now) || p.ExpiresAt.After(q.ExpiresAt) {
		return g, ErrConflict
	}
	// The initial command and every repair share the disposal ledger.
	// Only the current repair may replay its own still-valid grant.
	var count int
	var previous []byte
	if err = tx.QueryRowContext(ctx, `SELECT count(*),
 (SELECT grant_body FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1 AND execution_sha256=$2 ORDER BY sequence DESC LIMIT 1)
 FROM checkpoint_ordinary_disposal_grants WHERE operation_id=$1`, d.Command.OperationID, input.SHA256()).Scan(&count, &previous); err != nil {
		return g, err
	}
	var recorded executiongrant.Grant
	if len(previous) > 0 && json.Unmarshal(previous, &recorded) == nil && !recorded.Payload.ExpiresAt.After(p.ExpiresAt) &&
		executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), recorded, executiongrant.OrdinaryResumeDisposalScope, input.SHA256(), cp.NodeID, cp.ResumeCommand.NodeGeneration, r.Repair.OperationID, now) == nil {
		if err = tx.Commit(); err != nil {
			return g, err
		}
		return recorded, nil
	}
	if count >= 16 {
		return g, ErrConflict
	}
	until := now.Add(30 * time.Second)
	if p.ExpiresAt.Before(until) {
		until = p.ExpiresAt
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeDisposalScope, input.SHA256(), cp.NodeID, cp.ResumeCommand.NodeGeneration, r.Repair.OperationID, now, until)
	if err != nil {
		return executiongrant.Grant{}, err
	}
	body, _ := json.Marshal(input)
	gbody, _ := json.Marshal(g)
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_disposal_grants(operation_id,sequence,execution_sha256,request,execution,grant_body) VALUES($1,$2,$3,$4,$5,$6)`, d.Command.OperationID, count+1, input.SHA256(), string(raw), string(body), string(gbody)); err != nil {
		return executiongrant.Grant{}, err
	}
	if err = tx.Commit(); err != nil {
		return executiongrant.Grant{}, err
	}
	return g, nil
}

// Completion records repair outcomes without rewriting any issued intent. A
// prior terminal receipt wins even if a later explicit repair was admitted.
func finishOrdinaryDisposalRepairs(ctx context.Context, tx *sql.Tx, result hostruntime.OrdinaryResumeDisposalResult) error {
	rows, err := tx.QueryContext(ctx, `SELECT repair_id FROM checkpoint_ordinary_disposal_repairs WHERE disposal_operation_id=$1 AND outcome IS NULL ORDER BY generation`, result.Command.OperationID)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		outcome, status := "superseded", "canceled"
		if id == result.Preparation.Repair.OperationID {
			outcome, status = "completed", "succeeded"
		}
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_disposal_repairs SET outcome=$2,terminal_result_sha256=$3 WHERE repair_id=$1 AND outcome IS NULL`, id, outcome, result.SHA256()); err != nil {
			return err
		}
		body, _ := json.Marshal(map[string]string{"outcome": outcome, "disposal_operation_id": result.Command.OperationID, "terminal_result_sha256": result.SHA256()})
		var revision int64
		if err = tx.QueryRowContext(ctx, `UPDATE operations SET status=$2,revision=revision+1,observed_state=$3 WHERE id=$1 RETURNING revision`, id, status, string(body)).Scan(&revision); err != nil {
			return err
		}
		if err = observationEvent(ctx, tx, id, "operation.transitioned", revision, body); err != nil {
			return err
		}
	}
	return nil
}
