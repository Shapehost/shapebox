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

type OrdinaryResumeRecoveryRepairAdmission struct {
	RecoveryOperationID   string `json:"recovery_operation_id"`
	RecoveryCommandSHA256 string `json:"recovery_command_sha256"`
	PriorExecutionSHA256  string `json:"prior_execution_sha256"`
	PriorRepairID         string `json:"prior_repair_id,omitempty"`
}
type OrdinaryResumeRecoveryRepairOperation struct {
	CheckpointID string                                          `json:"checkpoint_id"`
	Command      hostruntime.OrdinaryResumeRecoveryRepairCommand `json:"command"`
	Result       *hostruntime.OrdinaryResumeRecoveryRepairResult `json:"result,omitempty"`
	Terminal     *hostruntime.OrdinaryResumeRecoveryResult       `json:"terminal,omitempty"`
	IssuerID     string                                          `json:"-"`
	Sequence     int                                             `json:"-"`
}

func readOrdinaryRecoveryRepair(ctx context.Context, tx *sql.Tx, id string) (out OrdinaryResumeRecoveryRepairOperation, err error) {
	var raw, result []byte
	var hash string
	err = tx.QueryRowContext(ctx, `SELECT c.checkpoint_id,p.issuer_id,p.sequence,p.command_sha256,p.command,p.result FROM checkpoint_ordinary_recovery_repairs p JOIN checkpoint_ordinary_resume_recoveries c ON c.operation_id=p.recovery_operation_id WHERE p.repair_id=$1`, id).Scan(&out.CheckpointID, &out.IssuerID, &out.Sequence, &hash, &raw, &result)
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out.Command) != nil || !out.Command.Valid() || out.Command.RepairID != id || out.Command.SHA256() != hash || out.Command.Sequence != out.Sequence || out.CheckpointID != out.Command.Command.Resume.Manifest.CheckpointID {
		return out, ErrConflict
	}
	if len(result) > 0 {
		if json.Unmarshal(result, &out.Result) != nil || out.Result == nil || !out.Result.ValidFor(out.Command) {
			return out, ErrConflict
		}
	}
	return out, nil
}
func ordinaryRepairNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id string) (p OrdinaryResumeRecoveryRepairOperation, o OrdinaryResumeRecoveryOperation, r CheckpointOperation, err error) {
	p, err = readOrdinaryRecoveryRepair(ctx, tx, id)
	if err != nil {
		err = nodeRecord(err)
		return
	}
	o, r, err = ordinaryRecoveryNode(ctx, tx, leaf, p.Command.Command.OperationID)
	if err != nil {
		return
	}
	if p.Command.Command.SHA256() != o.Command.SHA256() {
		err = ErrConflict
		return
	}
	p.Terminal = o.Result
	return
}
func ordinaryRepairCurrent(ctx context.Context, tx *sql.Tx, p OrdinaryResumeRecoveryRepairOperation, o OrdinaryResumeRecoveryOperation, r CheckpointOperation) error {
	if err := ordinaryRecoveryCurrent(ctx, tx, o, r); err != nil {
		return err
	}
	var latest string
	if err := tx.QueryRowContext(ctx, `SELECT repair_id FROM checkpoint_ordinary_recovery_repairs WHERE recovery_operation_id=$1 ORDER BY sequence DESC LIMIT 1`, o.Command.OperationID).Scan(&latest); err != nil {
		return err
	}
	if latest != p.Command.RepairID {
		return ErrConflict
	}
	if err := admin(ctx, tx, p.IssuerID); err != nil {
		return err
	}
	return member(ctx, tx, p.IssuerID, r.ProjectID, true)
}
func ordinaryRecoveryNoRepair(ctx context.Context, tx *sql.Tx, id string) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_recovery_repairs WHERE recovery_operation_id=$1)`, id).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrConflict
	}
	return nil
}
func (s *Store) RequestOrdinaryResumeRecoveryRepair(ctx context.Context, actor, project, machine, key string, in OrdinaryResumeRecoveryRepairAdmission) (out OrdinaryResumeRecoveryRepairOperation, replayed bool, err error) {
	defer unknownIsUnauthorized(&err)
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) || !commandID.MatchString(in.RecoveryOperationID) || !commandHash.MatchString(in.RecoveryCommandSHA256) || !commandHash.MatchString(in.PriorExecutionSHA256) || (in.PriorRepairID != "" && !commandID.MatchString(in.PriorRepairID)) {
		return out, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return
	}
	if err = member(ctx, tx, actor, project, true); err != nil {
		return
	}
	raw, _ := json.Marshal(struct {
		Machine string `json:"machine_id"`
		OrdinaryResumeRecoveryRepairAdmission
	}{machine, in})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "ordinary-recovery-repair:"+project+":"+key); err != nil {
		return
	}
	var old string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.ordinary-resume-recovery-repair' AND idempotency_key=$2`, project, key).Scan(&old, &oldHash)
	if err == nil {
		if !bytes.Equal(oldHash, hash[:]) {
			return out, false, ErrConflict
		}
		out, err = readOrdinaryRecoveryRepair(ctx, tx, old)
		if err != nil {
			return OrdinaryResumeRecoveryRepairOperation{}, false, err
		}
		return confirmedRelease(out, true, tx.Commit())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err = bodyRecordOwned(ctx, tx, ownedOrdinaryRecovery, in.RecoveryOperationID, machine, project); err != nil {
		return out, false, err
	}
	o, err := readOrdinaryResumeRecovery(ctx, tx, in.RecoveryOperationID)
	if err != nil {
		return out, false, err
	}
	if o.Command.SHA256() != in.RecoveryCommandSHA256 || o.Command.Resume.Manifest.Source.MachineID != machine {
		return out, false, ErrConflict
	}
	var pool, node string
	if err = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); err != nil {
		return out, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); err != nil {
		return out, false, ErrUnauthorized
	}
	if err = lockAdmissionNode(ctx, tx, node); err != nil {
		return out, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); err != nil {
		return out, false, err
	}
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND project_id=$3 FOR UPDATE`, o.CheckpointID, machine, project))
	if err != nil {
		return out, false, err
	}
	if err = ordinaryRecoveryCurrent(ctx, tx, o, r); err != nil {
		return out, false, err
	}
	var count int
	var latest sql.NullString
	if err = tx.QueryRowContext(ctx, `SELECT count(*),(array_agg(repair_id ORDER BY sequence DESC))[1] FROM checkpoint_ordinary_recovery_repairs WHERE recovery_operation_id=$1`, o.Command.OperationID).Scan(&count, &latest); err != nil {
		return out, false, err
	}
	if count >= 16 || latest.String != in.PriorRepairID {
		return out, false, ErrConflict
	}
	var exists bool
	if count == 0 {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_recovery_grants WHERE operation_id=$1 AND execution_sha256=$2)`, o.Command.OperationID, in.PriorExecutionSHA256).Scan(&exists)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_repair_grants WHERE repair_id=$1 AND execution_sha256=$2)`, in.PriorRepairID, in.PriorExecutionSHA256).Scan(&exists)
	}
	if err != nil {
		return out, false, err
	}
	if !exists {
		return out, false, ErrConflict
	}
	repairID, err := id()
	if err != nil {
		return out, false, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, false, err
	}
	now = now.UTC()
	command := hostruntime.OrdinaryResumeRecoveryRepairCommand{Version: 1, Sequence: count + 1, RepairID: repairID, Command: o.Command, PriorExecutionSHA256: in.PriorExecutionSHA256, PriorRepairID: in.PriorRepairID, IssuedAt: now, NotBefore: now.Add(hostruntime.OrdinaryResumeRecoveryGrantDrain)}
	if !command.Valid() {
		return out, false, ErrConflict
	}
	body, _ := json.Marshal(command)
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.ordinary-resume-recovery-repair',$3,$4,$5)`, repairID, project, key, hash[:], string(raw)); err != nil {
		return out, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_recovery_repairs(repair_id,recovery_operation_id,sequence,issuer_id,prior_execution_sha256,prior_repair_id,command_sha256,command) VALUES($1,$2,$3,$4,$5,NULLIF($6,''),$7,$8)`, repairID, o.Command.OperationID, count+1, actor, in.PriorExecutionSHA256, in.PriorRepairID, command.SHA256(), string(body)); err != nil {
		return out, false, err
	}
	if err = observationEvent(ctx, tx, repairID, "operation.requested", 0, body); err != nil {
		return out, false, err
	}
	out = OrdinaryResumeRecoveryRepairOperation{CheckpointID: o.CheckpointID, Command: command, IssuerID: actor, Sequence: count + 1}
	return confirmedRelease(out, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.repair", "machine.checkpoint.ordinary-resume-recovery-repair", project, machine, repairID)))
}
func (s *Store) NextOrdinaryResumeRecoveryRepair(ctx context.Context, leaf *x509.Certificate, id, hash string) (out OrdinaryResumeRecoveryRepairOperation, err error) {
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) {
		return out, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	out, _, _, err = ordinaryRepairNode(ctx, tx, leaf, id)
	if err != nil {
		return OrdinaryResumeRecoveryRepairOperation{}, err
	}
	if out.Command.SHA256() != hash {
		return OrdinaryResumeRecoveryRepairOperation{}, ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return OrdinaryResumeRecoveryRepairOperation{}, err
	}
	return out, nil
}
func (s *Store) PrepareOrdinaryResumeRecoveryRepair(ctx context.Context, leaf *x509.Certificate, id, hash string) (q hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest, g executiongrant.Grant, err error) {
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) {
		return q, g, ErrInvalid
	}
	if s.signer == nil {
		return q, g, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	p, o, r, err := ordinaryRepairNode(ctx, tx, leaf, id)
	if err != nil {
		return q, g, err
	}
	if p.Command.SHA256() != hash {
		return q, g, ErrConflict
	}
	if err = ordinaryRepairCurrent(ctx, tx, p, o, r); err != nil {
		return q, g, err
	}
	var now time.Time
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp(),preparation_request FROM checkpoint_ordinary_recovery_repairs WHERE repair_id=$1`, id).Scan(&now, &raw); err != nil {
		return
	}
	now = now.UTC()
	if now.Before(p.Command.NotBefore) {
		return q, g, ErrConflict
	}
	if len(raw) > 0 && (json.Unmarshal(raw, &q) != nil || !q.Valid() || q.Repair.SHA256() != p.Command.SHA256()) {
		return hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{}, executiongrant.Grant{}, ErrConflict
	}
	if !q.ValidAt(now) {
		q = hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: p.Command, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: o.Command, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}}
		if !q.Valid() {
			return hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{}, executiongrant.Grant{}, ErrConflict
		}
		body, _ := json.Marshal(q)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_recovery_repairs SET preparation_request=$2 WHERE repair_id=$1`, id, string(body)); err != nil {
			return hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{}, executiongrant.Grant{}, err
		}
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, q.SHA256(), r.NodeID, o.Command.Resume.Identity.NodeGenerationSHA256, id, now, q.Request.ExpiresAt)
	if err != nil {
		return hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{}, executiongrant.Grant{}, err
	}
	if err = tx.Commit(); err != nil {
		return hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{}, executiongrant.Grant{}, err
	}
	return q, g, nil
}
func (s *Store) AuthorizeOrdinaryResumeRecoveryRepair(ctx context.Context, leaf *x509.Certificate, e hostruntime.OrdinaryResumeRecoveryRepairExecution) (g executiongrant.Grant, err error) {
	if !e.Valid() {
		return g, ErrInvalid
	}
	if s.signer == nil {
		return g, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	p, o, r, err := ordinaryRepairNode(ctx, tx, leaf, e.Repair.RepairID)
	if err != nil {
		return g, err
	}
	if p.Command.SHA256() != e.Repair.SHA256() {
		return g, ErrConflict
	}
	if err = ordinaryRepairCurrent(ctx, tx, p, o, r); err != nil {
		return g, err
	}
	var now time.Time
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp(),preparation_request FROM checkpoint_ordinary_recovery_repairs WHERE repair_id=$1`, p.Command.RepairID).Scan(&now, &raw); err != nil {
		return
	}
	now = now.UTC()
	var q hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest
	prep := e.Preparation.Preparation
	if json.Unmarshal(raw, &q) != nil || !q.ValidAt(now) || q.Repair.SHA256() != p.Command.SHA256() || e.Preparation.RequestSHA256 != q.SHA256() || prep.RequestSHA256 != q.Request.SHA256() || prep.PreparedAt.Before(q.Request.IssuedAt) || prep.PreparedAt.After(now.Add(5*time.Second)) || !prep.ExpiresAt.Equal(q.Request.ExpiresAt) {
		return g, ErrConflict
	}
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_ordinary_repair_grants WHERE repair_id=$1`, p.Command.RepairID).Scan(&count); err != nil {
		return
	}
	if count >= 16 {
		return g, ErrConflict
	}
	until := now.Add(30 * time.Second)
	if prep.ExpiresAt.Before(until) {
		until = prep.ExpiresAt
	}
	g, err = s.signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryRepairScope, e.SHA256(), r.NodeID, o.Command.Resume.Identity.NodeGenerationSHA256, p.Command.RepairID, now, until)
	if err != nil {
		return executiongrant.Grant{}, err
	}
	body, _ := json.Marshal(e)
	grant, _ := json.Marshal(g)
	_, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_ordinary_repair_grants(repair_id,sequence,execution_sha256,request,execution,grant_body) VALUES($1,$2,$3,$4,$5,$6)`, p.Command.RepairID, count+1, e.SHA256(), string(raw), string(body), string(grant))
	if err != nil {
		return executiongrant.Grant{}, err
	}
	if err = tx.Commit(); err != nil {
		return executiongrant.Grant{}, err
	}
	return g, nil
}

func ordinaryRepairIssuedResult(public string, c hostruntime.OrdinaryResumeRecoveryCommand, qRaw, eRaw, gRaw []byte, r hostruntime.OrdinaryResumeRecoveryResult) (hostruntime.OrdinaryResumeRecoveryRepairResult, bool) {
	var q hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest
	var e hostruntime.OrdinaryResumeRecoveryRepairExecution
	var g executiongrant.Grant
	zero := hostruntime.OrdinaryResumeRecoveryRepairResult{}
	if json.Unmarshal(qRaw, &q) != nil || json.Unmarshal(eRaw, &e) != nil || json.Unmarshal(gRaw, &g) != nil || !q.Valid() || !e.Valid() || q.Repair.SHA256() != e.Repair.SHA256() || e.Repair.Command.SHA256() != c.SHA256() || !e.OrdinaryExecution().AcceptsResult(r) || e.Preparation.RequestSHA256 != q.SHA256() || e.Preparation.Preparation.RequestSHA256 != q.Request.SHA256() || !e.Preparation.Preparation.ExpiresAt.Equal(q.Request.ExpiresAt) || e.Preparation.Preparation.PreparedAt.Before(q.Request.IssuedAt) || e.Preparation.Preparation.PreparedAt.After(g.Payload.IssuedAt.Add(5*time.Second)) || g.Payload.ExpiresAt.After(e.Preparation.Preparation.ExpiresAt) || !q.ValidAt(g.Payload.IssuedAt) || r.CompletedAt.Before(g.Payload.IssuedAt) || !r.CompletedAt.Before(g.Payload.ExpiresAt) {
		return zero, false
	}
	if executiongrant.VerifyCheckpointFor(public, g, executiongrant.OrdinaryResumeRecoveryRepairScope, e.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, e.Repair.RepairID, r.CompletedAt) != nil {
		return zero, false
	}
	result := hostruntime.OrdinaryResumeRecoveryRepairResult{Version: 1, Execution: e, Recovery: r}
	return result, result.ValidFor(e.Repair)
}
func (s *Store) ordinaryRepairAuthorizesTerminal(ctx context.Context, tx *sql.Tx, c hostruntime.OrdinaryResumeRecoveryCommand, r hostruntime.OrdinaryResumeRecoveryResult) (bool, error) {
	if s.signer == nil {
		return false, ErrNoCapacity
	}
	rows, err := tx.QueryContext(ctx, `SELECT g.request,g.execution,g.grant_body FROM checkpoint_ordinary_repair_grants g JOIN checkpoint_ordinary_recovery_repairs p ON p.repair_id=g.repair_id WHERE p.recovery_operation_id=$1`, c.OperationID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var q, e, g []byte
		if err = rows.Scan(&q, &e, &g); err != nil {
			return false, err
		}
		if s.verifyRetainedGrant(func(key string) bool {
			_, ok := ordinaryRepairIssuedResult(key, c, q, e, g, r)
			return ok
		}) {
			found = true
		}
	}
	return found, rows.Err()
}
func (s *Store) CompleteOrdinaryResumeRecoveryRepair(ctx context.Context, leaf *x509.Certificate, input hostruntime.OrdinaryResumeRecoveryRepairResult) (out hostruntime.OrdinaryResumeRecoveryRepairResult, replayed bool, err error) {
	if !input.ValidFor(input.Execution.Repair) {
		return out, false, ErrInvalid
	}
	if s.signer == nil {
		return out, false, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	p, o, r, err := ordinaryRepairNode(ctx, tx, leaf, input.Execution.Repair.RepairID)
	if err != nil {
		return out, false, err
	}
	if p.Command.SHA256() != input.Execution.Repair.SHA256() {
		return out, false, ErrConflict
	}
	if p.Result != nil {
		if p.Result.SHA256() != input.SHA256() {
			return out, false, ErrConflict
		}
		return confirmedRelease(*p.Result, true, tx.Commit())
	}
	// Historical completion remains reportable after issuer revocation or a
	// later repair admission. Fresh authority checks belong only to prepare/sign.
	if o.Result == nil {
		if err = ordinaryRecoveryCurrent(ctx, tx, o, r); err != nil {
			return out, false, err
		}
	} else if o.Result.SHA256() != input.Recovery.SHA256() {
		return out, false, ErrConflict
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return
	}
	if input.Recovery.CompletedAt.After(now.Add(5 * time.Second)) {
		return out, false, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT request,execution,grant_body FROM checkpoint_ordinary_repair_grants WHERE repair_id=$1 AND execution_sha256=$2`, p.Command.RepairID, input.Execution.SHA256())
	if err != nil {
		return out, false, err
	}
	authorized := false
	for rows.Next() {
		var q, e, g []byte
		if err = rows.Scan(&q, &e, &g); err != nil {
			rows.Close()
			return
		}
		if s.verifyRetainedGrant(func(key string) bool {
			result, ok := ordinaryRepairIssuedResult(key, o.Command, q, e, g, input.Recovery)
			return ok && result.SHA256() == input.SHA256()
		}) {
			authorized = true
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return
	}
	if !authorized {
		return out, false, ErrConflict
	}
	body, _ := json.Marshal(input)
	if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_recovery_repairs SET result=$2 WHERE repair_id=$1`, p.Command.RepairID, string(body)); err != nil {
		return
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, p.Command.RepairID, string(body)).Scan(&revision); err != nil {
		return
	}
	if err = observationEvent(ctx, tx, p.Command.RepairID, "operation.transitioned", revision, body); err != nil {
		return
	}
	if o.Result == nil {
		terminal, _ := json.Marshal(input.Recovery)
		if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_resume_recoveries SET result=$2 WHERE operation_id=$1`, o.Command.OperationID, string(terminal)); err != nil {
			return
		}
		if err = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, o.Command.OperationID, string(terminal)).Scan(&revision); err != nil {
			return
		}
		if err = observationEvent(ctx, tx, o.Command.OperationID, "operation.transitioned", revision, terminal); err != nil {
			return
		}
	}
	if err = s.settleOrdinaryRecoveryRepairs(ctx, tx, input.Recovery); err != nil {
		return out, false, err
	}
	return confirmedRelease(input, false, tx.Commit())
}

// Settle only from a verified terminal result, under the base recovery lock.
// Unexecuted generations keep result NULL and retain all issued authority.
func (s *Store) settleOrdinaryRecoveryRepairs(ctx context.Context, tx *sql.Tx, terminal hostruntime.OrdinaryResumeRecoveryResult) error {
	rows, err := tx.QueryContext(ctx, `SELECT p.repair_id FROM checkpoint_ordinary_recovery_repairs p JOIN operations o ON o.id=p.repair_id WHERE p.recovery_operation_id=$1 AND o.status IN ('pending','running') ORDER BY p.sequence`, terminal.Command.OperationID)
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
		grants, err := tx.QueryContext(ctx, `SELECT request,execution,grant_body FROM checkpoint_ordinary_repair_grants WHERE repair_id=$1`, id)
		if err != nil {
			return err
		}
		var winner *hostruntime.OrdinaryResumeRecoveryRepairResult
		for grants.Next() {
			var q, e, g []byte
			if err = grants.Scan(&q, &e, &g); err != nil {
				grants.Close()
				return err
			}
			s.verifyRetainedGrant(func(key string) bool {
				v, ok := ordinaryRepairIssuedResult(key, terminal.Command, q, e, g, terminal)
				if ok {
					winner = &v
				}
				return ok
			})
		}
		err = grants.Err()
		grants.Close()
		if err != nil {
			return err
		}
		status := "canceled"
		body, _ := json.Marshal(struct {
			Version             int    `json:"version"`
			Disposition         string `json:"disposition"`
			RecoveryOperationID string `json:"recovery_operation_id"`
			TerminalSHA256      string `json:"terminal_sha256"`
		}{1, "superseded_by_terminal", terminal.Command.OperationID, terminal.SHA256()})
		if winner != nil {
			status = "succeeded"
			body, _ = json.Marshal(winner)
			if _, err = tx.ExecContext(ctx, `UPDATE checkpoint_ordinary_recovery_repairs SET result=$2 WHERE repair_id=$1`, id, string(body)); err != nil {
				return err
			}
		}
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
