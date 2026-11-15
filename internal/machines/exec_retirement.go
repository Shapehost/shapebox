package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/execidentity"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"sort"
	"time"
)

type ExecRetirement struct {
	Command      guestexec.RetirementCommand  `json:"command"`
	Receipt      *guestexec.RetirementReceipt `json:"receipt,omitempty"`
	Acknowledged bool                         `json:"acknowledged"`
}

func readExecRetirement(row scanner) (ExecRetirement, error) {
	var r ExecRetirement
	var command, receipt []byte
	if e := row.Scan(&command, &receipt, &r.Acknowledged); e != nil {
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
	return r, nil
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
	prior, e := readExecRetirement(tx.QueryRowContext(ctx, `SELECT command,receipt,acknowledged FROM exec_helper_retirements WHERE node_id=$1 AND NOT acknowledged ORDER BY owner_operation_id LIMIT 1 FOR UPDATE`, node))
	if e == nil {
		return &prior, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	var generation string
	if e = tx.QueryRowContext(ctx, `SELECT reported_generation FROM nodes WHERE id=$1`, node).Scan(&generation); e != nil {
		return nil, e
	}
	floor := execidentity.Floor(time.Now(), 0)
	rows, e := tx.QueryContext(ctx, `SELECT id,command_sha256,start_operation_id,request_window_unix,expires_at,result_sha256,status,project_id,machine_id FROM machine_execs WHERE node_id=$1 AND request_window_unix>0 AND request_window_unix<=$2 AND private_until<=clock_timestamp() AND completion IS NOT NULL AND status='completed' AND helper_retirement_eligible AND EXISTS(SELECT 1 FROM machines m WHERE m.id=machine_execs.machine_id AND m.node_id=machine_execs.node_id AND m.desired_state='running' AND m.observed_state='running') ORDER BY id LIMIT 1024`, node, floor)
	if e != nil {
		return nil, e
	}
	type candidate struct {
		entry            guestexec.RetirementEntry
		project, machine string
	}
	var candidates []candidate
	for rows.Next() {
		var v candidate
		if e = rows.Scan(&v.entry.ExecID, &v.entry.CommandSHA256, &v.entry.StartOperationID, &v.entry.RequestWindowUnix, &v.entry.ExpiresAt, &v.entry.ResultSHA256, &v.entry.Status, &v.project, &v.machine); e != nil {
			rows.Close()
			return nil, e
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
	old, e := readExecRetirement(tx.QueryRowContext(ctx, `SELECT command,receipt,acknowledged FROM exec_helper_retirements WHERE owner_operation_id=$1 FOR UPDATE`, command.OwnerOperationID))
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
	sort.Slice(command.Entries, func(i, j int) bool { return command.Entries[i].ExecID < command.Entries[j].ExecID })
	if command.Validate() != nil {
		return nil, ErrConflict
	}
	raw, _ := json.Marshal(command)
	_, e = tx.ExecContext(ctx, `INSERT INTO exec_helper_retirements(owner_operation_id,node_id,project_id,machine_id,sequence,command) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(owner_operation_id) DO UPDATE SET sequence=EXCLUDED.sequence,command=EXCLUDED.command,receipt=NULL,acknowledged=false`, command.OwnerOperationID, node, project, machine, command.Sequence, string(raw))
	if e != nil {
		return nil, e
	}
	return &ExecRetirement{Command: command}, tx.Commit()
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
		return fail(e)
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
	r, e = readExecRetirement(tx.QueryRowContext(ctx, `SELECT command,receipt,acknowledged FROM exec_helper_retirements WHERE owner_operation_id=$1 AND node_id=$2 FOR UPDATE`, c.OwnerOperationID, c.NodeID))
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
	var generation string
	if e = tx.QueryRowContext(ctx, `SELECT reported_generation FROM nodes WHERE id=$1`, c.NodeID).Scan(&generation); e != nil {
		return zero, e
	}
	if generation != c.NodeGenerationSHA256 {
		return zero, ErrConflict
	}
	h, _ := c.SHA256()
	grant, e := s.signer.SignExecRetirement(h, c.NodeID, c.NodeGenerationSHA256, c.OwnerOperationID, c.RetirementID, time.Now())
	if e != nil {
		return zero, e
	}
	return grant, tx.Commit()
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
		return r, tx.Commit()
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
	return r, tx.Commit()
}
func (s *Store) AckExecRetirement(ctx context.Context, leaf *x509.Certificate, c guestexec.RetirementCommand) (ExecRetirement, error) {
	tx, r, e := s.execRetirementTx(ctx, leaf, c)
	if e != nil {
		return r, e
	}
	defer tx.Rollback()
	if r.Receipt == nil {
		return r, ErrConflict
	}
	_, e = tx.ExecContext(ctx, `UPDATE exec_helper_retirements SET acknowledged=true WHERE owner_operation_id=$1`, c.OwnerOperationID)
	if e != nil {
		return r, e
	}
	r.Acknowledged = true
	return r, tx.Commit()
}
