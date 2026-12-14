package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/execidentity"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"time"
)

type ExecRetirement struct {
	Completions  []ExecCompletion             `json:"completions"`
	Command      guestexec.RetirementCommand  `json:"command"`
	Receipt      *guestexec.RetirementReceipt `json:"receipt,omitempty"`
	Acknowledged bool                         `json:"acknowledged"`
}

func readExecRetirement(row scanner) (ExecRetirement, error) {
	var r ExecRetirement
	var command, receipt, completions []byte
	if e := row.Scan(&command, &receipt, &r.Acknowledged, &completions); e != nil {
		return r, e
	}
	if json.Unmarshal(command, &r.Command) != nil || r.Command.Validate() != nil {
		return r, ErrConflict
	}
	if len(receipt) > 0 {
		var v guestexec.RetirementReceipt
		if json.Unmarshal(receipt, &v) != nil || v.ValidateFor(r.Command) != nil {
			return r, ErrConflict
		}
		r.Receipt = &v
	}
	if json.Unmarshal(completions, &r.Completions) != nil || r.Validate() != nil {
		return r, ErrConflict
	}
	return r, nil
}
func (r ExecRetirement) Validate() error {
	if r.Command.Validate() != nil || len(r.Completions) != len(r.Command.Entries) {
		return ErrConflict
	}
	for i, e := range r.Command.Entries {
		v := r.Completions[i]
		if v.ExecID != e.ExecID || v.CommandSHA256 != e.CommandSHA256 || v.ResultSHA256 != e.ResultSHA256 || v.ReceivedAt.IsZero() {
			return ErrConflict
		}
	}
	if r.Receipt != nil && r.Receipt.ValidateFor(r.Command) != nil {
		return ErrConflict
	}
	if r.Acknowledged && r.Receipt == nil {
		return ErrConflict
	}
	return nil
}
func retirementOwner(c Command) string {
	if c.DiskOwnerOperationID != "" {
		return c.DiskOwnerOperationID
	}
	return c.OperationID
}
func (s *Store) NextExecRetirement(ctx context.Context, leaf *x509.Certificate) (*ExecRetirement, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, e
	}
	// Only this bounded maintenance flow uses this node-scoped serial lock.
	if e = execLock(ctx, tx, "exec-retirement-node:"+node); e != nil {
		return nil, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return nil, e
	}
	prior, e := readExecRetirement(tx.QueryRowContext(ctx, `SELECT command,receipt,acknowledged,completions FROM exec_helper_retirements WHERE node_id=$1 AND NOT acknowledged ORDER BY owner_operation_id LIMIT 1 FOR UPDATE`, node))
	if e == nil {
		return confirmedResult(&prior, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	// A node whose last heartbeat carried no generation (an older agent, or
	// auto-qualification without a complete profile) has a NULL
	// reported_generation. No source command can match it, so there is
	// nothing to retire; scanning the NULL into a string answered 503, and
	// the node agent's ReconcileExec stopped there before it delivered any
	// saved guest exec result (#661 review).
	var generation string
	if e = tx.QueryRowContext(ctx, `SELECT COALESCE(reported_generation,'') FROM nodes WHERE id=$1`, node).Scan(&generation); e != nil {
		return nil, e
	}
	if generation == "" {
		return nil, tx.Commit()
	}
	floor := execidentity.Floor(time.Now(), 0)
	rows, e := tx.QueryContext(ctx, `SELECT id,command_sha256,start_operation_id,request_window_unix,expires_at,result_sha256,status,project_id,machine_id,completion FROM machine_execs WHERE node_id=$1 AND request_window_unix>0 AND request_window_unix<=$2 AND private_until<=clock_timestamp() AND completion IS NOT NULL AND status='completed' AND helper_retirement_eligible AND EXISTS(SELECT 1 FROM machines m WHERE m.id=machine_execs.machine_id AND m.node_id=machine_execs.node_id AND m.desired_state='running' AND m.observed_state='running') ORDER BY id LIMIT 1024`, node, floor)
	if e != nil {
		return nil, e
	}
	type candidate struct {
		entry            guestexec.RetirementEntry
		project, machine string
		completion       ExecCompletion
	}
	var candidates []candidate
	for rows.Next() {
		var v candidate
		var completion []byte
		if e = rows.Scan(&v.entry.ExecID, &v.entry.CommandSHA256, &v.entry.StartOperationID, &v.entry.RequestWindowUnix, &v.entry.ExpiresAt, &v.entry.ResultSHA256, &v.entry.Status, &v.project, &v.machine, &completion); e != nil {
			rows.Close()
			return nil, e
		}
		if json.Unmarshal(completion, &v.completion) != nil {
			rows.Close()
			return nil, ErrConflict
		}
		v.entry.ExpiresAt = v.entry.ExpiresAt.UTC()
		candidates = append(candidates, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	var command guestexec.RetirementCommand
	var completions []ExecCompletion
	var project, machine string
	for _, v := range candidates {
		source, err := loadCommand(ctx, tx, node, v.entry.StartOperationID)
		if err != nil {
			return nil, err
		}
		if source.NodeGeneration != generation {
			continue
		}
		owner := retirementOwner(source)
		if command.OwnerOperationID == "" {
			command = guestexec.RetirementCommand{Version: 1, OwnerOperationID: owner, NodeID: node, NodeGenerationSHA256: generation, Sequence: 1, RejectThroughUnix: floor}
			project = v.project
			machine = v.machine
		}
		if owner != command.OwnerOperationID {
			continue
		}
		if project != v.project || machine != v.machine || source.MachineID != machine {
			return nil, ErrConflict
		}
		command.Entries = append(command.Entries, v.entry)
		completions = append(completions, v.completion)
		if len(command.Entries) == guestexec.MaxRetirementEntries {
			break
		}
	}
	if len(command.Entries) == 0 {
		return nil, tx.Commit()
	}
	// Serialize the batch with lifecycle transitions before publishing authority.
	var desired, observed, currentNode string
	if e = tx.QueryRowContext(ctx, `SELECT desired_state,observed_state,node_id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&desired, &observed, &currentNode); e != nil {
		return nil, e
	}
	if desired != "running" || observed != "running" || currentNode != node {
		return nil, tx.Commit()
	}
	old, e := readExecRetirement(tx.QueryRowContext(ctx, `SELECT command,receipt,acknowledged,completions FROM exec_helper_retirements WHERE owner_operation_id=$1 FOR UPDATE`, command.OwnerOperationID))
	if e == nil {
		if !old.Acknowledged || old.Receipt == nil {
			return nil, ErrConflict
		}
		command.Sequence = old.Command.Sequence + 1
		command.RetiredBefore = old.Receipt.RetiredCount
		if old.Command.RejectThroughUnix > floor {
			command.RejectThroughUnix = old.Command.RejectThroughUnix
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	command.RetirementID, e = id()
	if e != nil {
		return nil, e
	}
	// The query orders entries and their completion receipts together by ID.
	if command.Validate() != nil {
		return nil, ErrConflict
	}
	out := ExecRetirement{Command: command, Completions: completions}
	if out.Validate() != nil {
		return nil, ErrConflict
	}
	raw, _ := json.Marshal(command)
	completionJSON, _ := json.Marshal(completions)
	_, e = tx.ExecContext(ctx, `INSERT INTO exec_helper_retirements(owner_operation_id,node_id,project_id,machine_id,sequence,command,completions) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(owner_operation_id) DO UPDATE SET sequence=EXCLUDED.sequence,command=EXCLUDED.command,completions=EXCLUDED.completions,receipt=NULL,acknowledged=false`, command.OwnerOperationID, node, project, machine, command.Sequence, string(raw), string(completionJSON))
	if e != nil {
		return nil, e
	}
	return confirmedResult(&out, tx.Commit())
}
func (s *Store) execRetirementTx(ctx context.Context, leaf *x509.Certificate, c guestexec.RetirementCommand) (*sql.Tx, ExecRetirement, error) {
	var r ExecRetirement
	if c.Validate() != nil {
		return nil, r, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, r, e
	}
	fail := func(err error) (*sql.Tx, ExecRetirement, error) { tx.Rollback(); return nil, r, err }
	var project string
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM exec_helper_retirements WHERE owner_operation_id=$1 AND node_id=$2`, c.OwnerOperationID, c.NodeID).Scan(&project); e != nil {
		// An unknown retirement answers like another node's (SEC-64, the
		// SEC-61 rule): authenticate refuses that one below.
		return fail(nodeRecord(e))
	}
	// Unlocked pre-check (the checkpointNode rule of the SEC-05 review): a
	// certificate that is not the named node's current identity is refused
	// before the project's guest-exec lock and the node's retirement lock, so
	// another node or a never-enrolled certificate naming a real retirement
	// never holds them (SEC-64 residual, #661 review). It refuses a subset of
	// what authenticate refuses below; authenticate still locks and re-checks.
	if resolved, err := resolveNode(ctx, tx, leaf); err != nil {
		return fail(err)
	} else if resolved != c.NodeID {
		return fail(ErrUnauthorized)
	}
	if e = execLock(ctx, tx, "guest-exec-project:"+project); e != nil {
		return fail(e)
	}

	if e = execLock(ctx, tx, "exec-retirement-node:"+c.NodeID); e != nil {
		return fail(e)
	}
	if e = authenticate(ctx, tx, leaf, c.NodeID); e != nil {
		return fail(e)
	}
	r, e = readExecRetirement(tx.QueryRowContext(ctx, `SELECT command,receipt,acknowledged,completions FROM exec_helper_retirements WHERE owner_operation_id=$1 AND node_id=$2 FOR UPDATE`, c.OwnerOperationID, c.NodeID))
	if e != nil {
		return fail(e)
	}
	a, _ := c.SHA256()
	b, _ := r.Command.SHA256()
	if a != b {
		return fail(ErrConflict)
	}
	return tx, r, nil
}
func (s *Store) AuthorizeExecRetirement(ctx context.Context, leaf *x509.Certificate, c guestexec.RetirementCommand) (executiongrant.Grant, error) {
	var zero executiongrant.Grant
	tx, r, e := s.execRetirementTx(ctx, leaf, c)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback()
	if s.signer == nil || r.Receipt != nil {
		return zero, ErrConflict
	}
	// A NULL generation matches no command (#661 review): a conflict, not 503.
	var generation string
	if e = tx.QueryRowContext(ctx, `SELECT COALESCE(reported_generation,'') FROM nodes WHERE id=$1`, c.NodeID).Scan(&generation); e != nil {
		return zero, e
	}
	if generation != c.NodeGenerationSHA256 {
		return zero, ErrConflict
	}
	h, _ := c.SHA256()
	var machine string
	if e = tx.QueryRowContext(ctx, `SELECT machine_id FROM exec_helper_retirements WHERE owner_operation_id=$1`, c.OwnerOperationID).Scan(&machine); e != nil {
		return zero, e
	}
	if e = rebootUnfenced(ctx, tx, machine); e != nil {
		return zero, e
	}
	grant, e := s.signer.SignExecRetirement(h, c.NodeID, c.NodeGenerationSHA256, c.OwnerOperationID, c.RetirementID, time.Now())
	if e != nil {
		return zero, e
	}
	return confirmedResult(grant, tx.Commit())
}
func (s *Store) CompleteExecRetirement(ctx context.Context, leaf *x509.Certificate, c guestexec.RetirementCommand, receipt guestexec.RetirementReceipt) (ExecRetirement, error) {
	var zero ExecRetirement
	if receipt.ValidateFor(c) != nil {
		return zero, ErrInvalid
	}
	tx, r, e := s.execRetirementTx(ctx, leaf, c)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback()
	if r.Receipt != nil {
		a, _ := json.Marshal(r.Receipt)
		b, _ := json.Marshal(receipt)
		if string(a) != string(b) {
			return zero, ErrConflict
		}
		return confirmedResult(r, tx.Commit())
	}
	// Persist project replay rejection before forgetting any request identity.
	var project string
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM exec_helper_retirements WHERE owner_operation_id=$1`, c.OwnerOperationID).Scan(&project); e != nil {
		return zero, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO exec_request_watermarks(project_id,reject_through_unix) VALUES($1,$2) ON CONFLICT(project_id) DO UPDATE SET reject_through_unix=GREATEST(exec_request_watermarks.reject_through_unix,EXCLUDED.reject_through_unix)`, project, c.RejectThroughUnix); e != nil {
		return zero, e
	}
	for _, entry := range c.Entries {
		result, err := tx.ExecContext(ctx, `DELETE FROM machine_execs WHERE id=$1 AND node_id=$2 AND start_operation_id=$3 AND command_sha256=$4 AND result_sha256=$5 AND request_window_unix=$6 AND expires_at=$7 AND status='completed' AND helper_retirement_eligible AND completion IS NOT NULL AND private_until<=clock_timestamp()`, entry.ExecID, c.NodeID, entry.StartOperationID, entry.CommandSHA256, entry.ResultSHA256, entry.RequestWindowUnix, entry.ExpiresAt)
		if err != nil {
			return zero, err
		}
		n, _ := result.RowsAffected()
		if n != 1 {
			return zero, ErrConflict
		}
	}
	raw, _ := json.Marshal(receipt)
	_, e = tx.ExecContext(ctx, `UPDATE exec_helper_retirements SET receipt=$2 WHERE owner_operation_id=$1`, c.OwnerOperationID, string(raw))
	if e != nil {
		return zero, e
	}
	r.Receipt = &receipt
	return confirmedResult(r, tx.Commit())
}
func (s *Store) AckExecRetirement(ctx context.Context, leaf *x509.Certificate, c guestexec.RetirementCommand) (ExecRetirement, error) {
	tx, r, e := s.execRetirementTx(ctx, leaf, c)
	if e != nil {
		return ExecRetirement{}, e
	}
	defer tx.Rollback()
	if r.Receipt == nil {
		return ExecRetirement{}, ErrConflict
	}
	_, e = tx.ExecContext(ctx, `UPDATE exec_helper_retirements SET acknowledged=true WHERE owner_operation_id=$1`, c.OwnerOperationID)
	if e != nil {
		return ExecRetirement{}, e
	}
	r.Acknowledged = true
	return confirmedResult(r, tx.Commit())
}
