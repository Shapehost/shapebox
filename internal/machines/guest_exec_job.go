package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexecjob"
)

// ErrExecJobLimit refuses admission over the per-machine or per-node active
// job cap; it is a conflict (409) the caller may retry after a job ends.
var ErrExecJobLimit = fmt.Errorf("%w: active guest exec job limit reached", ErrConflict)

// ErrExecJobActive refuses suspension/checkpoint while a job may be running.
var ErrExecJobActive = fmt.Errorf("%w: guest exec job active", ErrConflict)

type ExecJobInput = guestexecjob.Input

// ExecJobRecord is the user-visible job state. Observation carries the latest
// bounded output tails, exit status and truncation flag while private
// retention lasts.
type ExecJobRecord struct {
	ID               string                    `json:"id"`
	ProjectID        string                    `json:"project_id"`
	MachineID        string                    `json:"machine_id"`
	StartOperationID string                    `json:"start_operation_id"`
	CommandSHA256    string                    `json:"command_sha256"`
	State            string                    `json:"state"`
	ErrorCode        string                    `json:"error_code,omitempty"`
	CancelRequested  bool                      `json:"cancel_requested"`
	MaxRuntimeMS     int64                     `json:"max_runtime_ms"`
	IssuedAt         time.Time                 `json:"issued_at"`
	ExpiresAt        time.Time                 `json:"expires_at"`
	PrivateUntil     time.Time                 `json:"private_until"`
	ObservedAt       *time.Time                `json:"observed_at,omitempty"`
	FinishedAt       *time.Time                `json:"finished_at,omitempty"`
	Observation      *guestexecjob.Observation `json:"observation,omitempty"`
}

// ExecJobWork is one job a node must act on, with the action the control
// plane wants next.
type ExecJobWork struct {
	Action  string               `json:"action"`
	Command guestexecjob.Command `json:"command"`
}

// ExecJobReportResult tells the node the recorded state after its report.
type ExecJobReportResult struct {
	JobID           string `json:"job_id"`
	State           string `json:"state"`
	CancelRequested bool   `json:"cancel_requested"`
}

// SetExecJobMaxRuntime configures the maximum runtime a caller may request.
// Zero restores guestexecjob.DefaultMaxRuntime.
func (s *Store) SetExecJobMaxRuntime(d time.Duration) error {
	if d == 0 {
		d = guestexecjob.DefaultMaxRuntime
	}
	if d < guestexecjob.MinConfiguredMaxRuntime || d > guestexecjob.MaxRuntimeCeiling {
		return ErrInvalid
	}
	s.execJobMaxRuntime = d
	return nil
}
func (s *Store) execJobLimit() time.Duration {
	if s.execJobMaxRuntime == 0 {
		return guestexecjob.DefaultMaxRuntime
	}
	return s.execJobMaxRuntime
}

const execJobColumns = `j.id,j.project_id,j.machine_id,j.start_operation_id,j.command_sha256,j.state,COALESCE(j.error_code,''),j.cancel_requested_at IS NOT NULL,j.max_runtime_ms,j.issued_at,j.expires_at,j.private_until,j.observed_at,j.finished_at,CASE WHEN j.private_until>clock_timestamp() THEN j.observation_private ELSE NULL END,j.start_authorized_at IS NOT NULL,m.current_operation_id,m.observed_state,m.desired_state,clock_timestamp()`
const execJobFrom = ` FROM machine_exec_jobs j JOIN machines m ON m.id=j.machine_id `

// activeExecJobSQL is true for a job that may still be running in the guest:
// running, or pending while its start can still be authorized and reported.
// Both are bounded by the job's deadline (start expiry + runtime + grace +
// slack), after which the guest has killed it even if no report ever arrives.
const activeExecJobSQL = `((j.state='running' OR (j.state='pending' AND (j.expires_at>clock_timestamp()-interval '2 minutes' OR j.start_authorized_at IS NOT NULL))) AND j.expires_at+(j.max_runtime_ms+32000)*interval '1 millisecond'>clock_timestamp())`

func scanExecJob(row scanner) (ExecJobRecord, error) {
	var r ExecJobRecord
	var observed, finished sql.NullTime
	var raw []byte
	var authorized bool
	var current, observedState, desired string
	var now time.Time
	e := row.Scan(&r.ID, &r.ProjectID, &r.MachineID, &r.StartOperationID, &r.CommandSHA256, &r.State, &r.ErrorCode, &r.CancelRequested, &r.MaxRuntimeMS, &r.IssuedAt, &r.ExpiresAt, &r.PrivateUntil, &observed, &finished, &raw, &authorized, &current, &observedState, &desired, &now)
	if e != nil {
		return r, e
	}
	r.IssuedAt, r.ExpiresAt, r.PrivateUntil = r.IssuedAt.UTC(), r.ExpiresAt.UTC(), r.PrivateUntil.UTC()
	if observed.Valid {
		t := observed.Time.UTC()
		r.ObservedAt = &t
	}
	if finished.Valid {
		t := finished.Time.UTC()
		r.FinishedAt = &t
	}
	if len(raw) > 0 {
		var o guestexecjob.Observation
		if e = json.Unmarshal(raw, &o); e != nil {
			return r, e
		}
		r.Observation = &o
	}
	// Derived states for jobs nobody can report on any more. They are shown,
	// not stored; a later valid report still wins while the row is active.
	if !guestexecjob.Terminal(r.State) {
		deadline := r.ExpiresAt.Add(time.Duration(r.MaxRuntimeMS)*time.Millisecond + guestexecjob.CancelGrace + guestexecjob.ObservationSlack)
		switch {
		case current != r.StartOperationID || observedState != "running" || desired == "deleted" || desired == "stopped":
			r.State, r.ErrorCode = guestexecjob.StateLost, guestexecjob.ErrorMachineStopped
		case r.State == guestexecjob.StatePending && !authorized && now.After(r.ExpiresAt.Add(guestexecjob.ReportGrace)):
			r.State, r.ErrorCode = guestexecjob.StateUnknown, guestexecjob.ErrorStartUnconfirmed
		case now.After(deadline.Add(guestexecjob.StaleObservation)) && (r.ObservedAt == nil || now.Sub(*r.ObservedAt) > guestexecjob.StaleObservation):
			r.State, r.ErrorCode = guestexecjob.StateUnknown, guestexecjob.ErrorObservationLost
		}
	}
	return r, nil
}

// AdmitExecJob admits one long-running job with the same authority as the
// bounded exec: write membership, the machine's current running incarnation
// on a ready, qualified node, and no raw Android access.
func (s *Store) AdmitExecJob(ctx context.Context, actor, project, machine, key string, input ExecJobInput) (result ExecJobRecord, replayed bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty ExecJobRecord
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	if input.Validate(s.execJobLimit()) != nil {
		return empty, false, ErrInvalid
	}
	input.Env = append([]string{}, input.Env...)
	sort.Strings(input.Env)
	raw, e := json.Marshal(struct {
		Kind    string       `json:"kind"`
		Machine string       `json:"machine_id"`
		Input   ExecJobInput `json:"input"`
	}{guestexecjob.Kind, machine, input})
	if e != nil || len(raw) > guestexecjob.MaxCommandBytes {
		return empty, false, ErrInvalid
	}
	requestHash := sha256.Sum256(raw)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	// SEC-58: an unknown or foreign machine is refused like an unknown id
	// (403) before the idempotency record, so a reused key cannot turn the
	// refusal into a changed-request 409. Machine rows are never deleted or
	// moved, so a replay always passes.
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if e = idleLock(ctx, tx, machine); e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "guest-exec-project:"+project); e != nil {
		return empty, false, e
	}
	var existing string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM machine_exec_jobs WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&existing, &old)
	if e == nil {
		if !bytes.Equal(old, requestHash[:]) {
			return empty, false, ErrConflict
		}
		r, e := scanExecJob(tx.QueryRowContext(ctx, `SELECT `+execJobColumns+execJobFrom+`WHERE j.id=$1`, existing))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	c, e := execRuntime(ctx, tx, project, machine, "")
	if e != nil {
		return empty, false, e
	}
	if e = refuseRawAndroid(c); e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "guest-exec-node:"+c.NodeID); e != nil {
		return empty, false, e
	}
	var total, machineActive, nodeActive int
	e = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_exec_jobs WHERE project_id=$1 AND private_until>clock_timestamp()),(SELECT count(*) FROM machine_exec_jobs j WHERE j.machine_id=$2 AND j.start_operation_id=$3 AND `+activeExecJobSQL+`),(SELECT count(*) FROM machine_exec_jobs j JOIN machines m ON m.id=j.machine_id AND m.current_operation_id=j.start_operation_id WHERE j.node_id=$4 AND `+activeExecJobSQL+`)`, project, machine, c.OperationID, c.NodeID).Scan(&total, &machineActive, &nodeActive)
	if e != nil {
		return empty, false, e
	}
	// Only rows still inside their private retention window count: older rows
	// keep metadata only (and their request key, so a late retry replays the
	// same job instead of starting another one), and must not exhaust the
	// project's job admission forever.
	if total >= guestexecjob.MaxRetainedPerProject {
		return empty, false, ErrQuotaExceeded
	}
	if machineActive >= guestexecjob.MaxActivePerMachine || nodeActive >= guestexecjob.MaxActivePerNode {
		return empty, false, ErrExecJobLimit
	}
	identifier, e := id()
	if e != nil {
		return empty, false, e
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	command := guestexecjob.Command{Kind: guestexecjob.Kind, Version: guestexecjob.Version, JobID: identifier, ProjectID: project, MachineID: machine, AssignmentID: c.AssignmentID, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, MachineGeneration: c.Generation, AssignmentEpoch: c.Epoch, Argv: input.Argv, Env: input.Env, Cwd: input.Cwd, MaxRuntimeMS: input.MaxRuntimeMS, TailBytes: input.TailBytes, IssuedAt: now, ExpiresAt: now.Add(guestexecjob.CommandLifetime)}
	encoded, e := command.Canonical()
	if e != nil {
		return empty, false, ErrInvalid
	}
	hash, _ := command.SHA256()
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_exec_jobs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,max_runtime_ms,issued_at,expires_at,private_until,command_private) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, identifier, project, machine, actor, key, requestHash[:], c.NodeID, c.OperationID, c.AssignmentID, hash, input.MaxRuntimeMS, now, command.ExpiresAt, command.PrivateUntil(), string(encoded)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET last_activity_at=clock_timestamp(),activity_generation=$2 WHERE machine_id=$1`, machine, c.Generation); e != nil {
		return empty, false, e
	}
	r, e := scanExecJob(tx.QueryRowContext(ctx, `SELECT `+execJobColumns+execJobFrom+`WHERE j.id=$1`, identifier))
	if e != nil {
		return empty, false, e
	}
	return confirmedRelease(r, false, tx.Commit())
}

// GetExecJob returns a job of this project and machine. Unknown and foreign
// identifiers answer exactly like a non-member (ErrUnauthorized).
func (s *Store) GetExecJob(ctx context.Context, actor, project, machine, identifier string) (result ExecJobRecord, err error) {
	defer unknownIsUnauthorized(&err)
	var empty ExecJobRecord
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !commandID.MatchString(identifier) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	r, e := scanExecJob(tx.QueryRowContext(ctx, `SELECT `+execJobColumns+execJobFrom+`WHERE j.id=$1 AND j.project_id=$2 AND j.machine_id=$3`, identifier, project, machine))
	if e != nil {
		return empty, e
	}
	return confirmedResult(r, tx.Commit())
}

// CancelExecJob requests cancellation. A job no grant was ever issued for is
// canceled at once (no guest can hold it); otherwise the node delivers the
// cancel to the guest and the next observation records the outcome.
func (s *Store) CancelExecJob(ctx context.Context, actor, project, machine, identifier string) (result ExecJobRecord, err error) {
	defer unknownIsUnauthorized(&err)
	var empty ExecJobRecord
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !commandID.MatchString(identifier) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	var state string
	var authorized bool
	if e = tx.QueryRowContext(ctx, `SELECT state,start_authorized_at IS NOT NULL FROM machine_exec_jobs WHERE id=$1 AND project_id=$2 AND machine_id=$3 FOR UPDATE`, identifier, project, machine).Scan(&state, &authorized); e != nil {
		return empty, e
	}
	if !guestexecjob.Terminal(state) {
		if state == guestexecjob.StatePending && !authorized {
			_, e = tx.ExecContext(ctx, `UPDATE machine_exec_jobs SET state='canceled',cancel_requested_at=clock_timestamp(),finished_at=clock_timestamp(),command_private=NULL WHERE id=$1`, identifier)
		} else {
			_, e = tx.ExecContext(ctx, `UPDATE machine_exec_jobs SET cancel_requested_at=COALESCE(cancel_requested_at,clock_timestamp()) WHERE id=$1`, identifier)
		}
		if e != nil {
			return empty, e
		}
	}
	r, e := scanExecJob(tx.QueryRowContext(ctx, `SELECT `+execJobColumns+execJobFrom+`WHERE j.id=$1`, identifier))
	if e != nil {
		return empty, e
	}
	return confirmedResult(r, tx.Commit())
}

func readExecJobCommand(raw []byte) (guestexecjob.Command, error) {
	var c guestexecjob.Command
	if len(raw) > 2*guestexecjob.MaxCommandBytes || json.Unmarshal(raw, &c) != nil || c.Validate() != nil {
		return c, ErrConflict
	}
	return c, nil
}

// NextExecJobs lists the active jobs of the authenticated node whose machine
// still runs the job's incarnation, with the next action for each. Private
// commands are disclosed only to the node the job is assigned to.
func (s *Store) NextExecJobs(ctx context.Context, leaf *x509.Certificate) ([]ExecJobWork, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	node, e := execNode(ctx, tx, leaf)
	if e != nil {
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT j.id,j.state,j.command_sha256,j.command_private,j.cancel_requested_at IS NOT NULL,j.start_authorized_at IS NOT NULL,j.expires_at<=clock_timestamp() FROM machine_exec_jobs j JOIN machines m ON m.id=j.machine_id WHERE j.node_id=$1 AND j.state IN ('pending','running') AND m.current_operation_id=j.start_operation_id AND m.observed_state='running' AND m.desired_state='running' AND j.private_until>clock_timestamp() AND (j.state='running' OR j.start_authorized_at IS NOT NULL OR (j.expires_at>clock_timestamp() AND j.cancel_requested_at IS NULL)) ORDER BY j.issued_at,j.id LIMIT $2`, node, guestexecjob.MaxActivePerNode)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []ExecJobWork{}
	for rows.Next() {
		var id, state, stored string
		var raw []byte
		var cancel, authorized, expired bool
		if e = rows.Scan(&id, &state, &stored, &raw, &cancel, &authorized, &expired); e != nil {
			return nil, e
		}
		c, e := readExecJobCommand(raw)
		if e != nil {
			continue
		}
		if hash, _ := c.SHA256(); hash != stored || c.JobID != id || c.NodeID != node {
			continue
		}
		action := guestexecjob.ActionObserve
		switch {
		case cancel:
			action = guestexecjob.ActionCancel
		case state == guestexecjob.StatePending && !expired:
			action = guestexecjob.ActionStart
		}
		out = append(out, ExecJobWork{Action: action, Command: c})
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return confirmedResult(out, tx.Commit())
}

// AuthorizeExecJob signs one action grant. Start repeats the full admission
// authority (requester membership, current running incarnation, freshness)
// and records that a start grant exists. Observe and cancel require only the
// node's identity and the job's current incarnation: a running job keeps
// being observed and can always be canceled.
func (s *Store) AuthorizeExecJob(ctx context.Context, leaf *x509.Certificate, identifier, hash, action string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if !commandID.MatchString(identifier) || !commandHash.MatchString(hash) || !guestexecjob.ValidAction(action) {
		return empty, ErrInvalid
	}
	if s.signer == nil {
		return empty, ErrNoCapacity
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
	var raw []byte
	var actor, project, machine, start, stored, state string
	var cancel bool
	e = tx.QueryRowContext(ctx, `SELECT command_private,requester_user_id,project_id,machine_id,start_operation_id,command_sha256,state,cancel_requested_at IS NOT NULL FROM machine_exec_jobs WHERE id=$1 AND node_id=$2 AND state IN ('pending','running')`, identifier, node).Scan(&raw, &actor, &project, &machine, &start, &stored, &state, &cancel)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrConflict
	}
	if e != nil {
		return empty, e
	}
	if hash != stored {
		return empty, ErrConflict
	}
	c, e := readExecJobCommand(raw)
	if e != nil {
		return empty, e
	}
	if action == guestexecjob.ActionStart {
		if state != guestexecjob.StatePending || cancel {
			return empty, ErrConflict
		}
		if e = member(ctx, tx, actor, project, true); e != nil {
			return empty, e
		}
	}
	if e = execLock(ctx, tx, "guest-exec-project:"+project); e != nil {
		return empty, e
	}
	runtime, e := execRuntime(ctx, tx, project, machine, start)
	if e != nil {
		return empty, e
	}
	if action == guestexecjob.ActionStart {
		if e = refuseRawAndroid(runtime); e != nil {
			return empty, e
		}
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, e
	}
	if c.NodeID != node || c.JobID != identifier || (action == guestexecjob.ActionStart && c.ValidateAt(time.Now()) != nil) {
		return empty, ErrConflict
	}
	if action == guestexecjob.ActionStart {
		// Locked in the same row order as cancellation; a cancel committed
		// first was refused above, a later one waits for this record.
		var current string
		if e = tx.QueryRowContext(ctx, `SELECT state FROM machine_exec_jobs WHERE id=$1 AND cancel_requested_at IS NULL FOR UPDATE`, identifier).Scan(&current); e != nil || current != guestexecjob.StatePending {
			return empty, ErrConflict
		}
		if _, e = tx.ExecContext(ctx, `UPDATE machine_exec_jobs SET start_authorized_at=COALESCE(start_authorized_at,clock_timestamp()) WHERE id=$1`, identifier); e != nil {
			return empty, e
		}
	}
	grant, e := s.signer.SignExecJob(executiongrant.ExecJobScope(action), hash, node, c.NodeGenerationSHA256, c.StartOperationID, c.JobID, time.Now())
	if e != nil {
		return empty, e
	}
	return confirmedResult(grant, tx.Commit())
}

// ReportExecJob records one helper observation. Terminal states are final and
// idempotent; a running observation only moves forward in time.
func (s *Store) ReportExecJob(ctx context.Context, leaf *x509.Certificate, identifier, hash string, o guestexecjob.Observation) (ExecJobReportResult, error) {
	var empty ExecJobReportResult
	if !commandID.MatchString(identifier) || !commandHash.MatchString(hash) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := execNode(ctx, tx, leaf)
	if e != nil {
		return empty, e
	}
	var raw []byte
	var stored, state, oldHash string
	var cancel, authorized bool
	var observedAt sql.NullTime
	e = tx.QueryRowContext(ctx, `SELECT command_private,command_sha256,state,COALESCE(observation_sha256,''),observed_at,cancel_requested_at IS NOT NULL,start_authorized_at IS NOT NULL FROM machine_exec_jobs WHERE id=$1 AND node_id=$2 FOR UPDATE`, identifier, node).Scan(&raw, &stored, &state, &oldHash, &observedAt, &cancel, &authorized)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	if hash != stored {
		return empty, ErrConflict
	}
	result := ExecJobReportResult{JobID: identifier, State: state, CancelRequested: cancel}
	if guestexecjob.Terminal(state) {
		// Final already (completed, canceled before start, or marked lost by a
		// stop/delete): the report is acknowledged and changes nothing.
		return confirmedResult(result, tx.Commit())
	}
	c, e := readExecJobCommand(raw)
	if e != nil {
		return empty, e
	}
	if c.JobID != identifier || o.ValidateFor(c) != nil {
		return empty, ErrInvalid
	}
	o.ObservedAt = o.ObservedAt.UTC()
	next, code := o.State, o.ErrorCode
	switch {
	case !authorized && o.State != guestexecjob.StateRejected:
		// Only a refusal can precede a start grant.
		return empty, ErrConflict
	case state == guestexecjob.StateRunning && o.State == guestexecjob.StateRejected:
		return empty, ErrConflict
	case authorized && o.State == guestexecjob.StateRejected && o.ErrorCode == guestexecjob.ErrorUnauthorized:
		// The node refused locally because a later start grant was denied. An
		// earlier start grant exists and may have reached the guest (its reply
		// lost), so this proves nothing ran. The job stays active until the
		// node observes it once the start command expires.
		return empty, ErrConflict
	case state == guestexecjob.StatePending && cancel && o.State == guestexecjob.StateUnknown && o.ErrorCode == guestexecjob.ErrorJobNotFound:
		// The helper journal proves the start was never sent: the cancel won.
		next, code = guestexecjob.StateCanceled, ""
	case o.State == guestexecjob.StateRunning && observedAt.Valid && o.ObservedAt.Before(observedAt.Time):
		return confirmedResult(result, tx.Commit())
	}
	encoded, _ := json.Marshal(o)
	if next == guestexecjob.StateCanceled && code == "" && o.State == guestexecjob.StateUnknown {
		_, e = tx.ExecContext(ctx, `UPDATE machine_exec_jobs SET state='canceled',error_code=NULL,finished_at=clock_timestamp(),command_private=NULL WHERE id=$1`, identifier)
	} else if guestexecjob.Terminal(next) {
		_, e = tx.ExecContext(ctx, `UPDATE machine_exec_jobs SET state=$2,error_code=NULLIF($3,''),finished_at=clock_timestamp(),command_private=NULL,observation_private=CASE WHEN private_until>clock_timestamp() THEN $4::jsonb ELSE NULL END,observation_sha256=$5,observed_at=$6 WHERE id=$1`, identifier, next, code, string(encoded), guestexecjob.ObservationSHA256(o), o.ObservedAt)
	} else {
		_, e = tx.ExecContext(ctx, `UPDATE machine_exec_jobs SET state='running',observation_private=CASE WHEN private_until>clock_timestamp() THEN $2::jsonb ELSE NULL END,observation_sha256=$3,observed_at=$4 WHERE id=$1`, identifier, string(encoded), guestexecjob.ObservationSHA256(o), o.ObservedAt)
	}
	if e != nil {
		return empty, e
	}
	result.State = next
	return confirmedResult(result, tx.Commit())
}

// endExecJobs finalizes a machine's active jobs when a stop is admitted.
// Deletion is handled for every path by migration 0066's machines trigger
// (end_deleted_machine_exec_jobs), which also drops all private payloads.
func endExecJobs(ctx context.Context, tx *sql.Tx, machine, code string) error {
	_, e := tx.ExecContext(ctx, `UPDATE machine_exec_jobs SET state='lost',error_code=$2,finished_at=clock_timestamp(),command_private=NULL WHERE machine_id=$1 AND state IN ('pending','running')`, machine, code)
	return e
}

// execJobsAbsent refuses suspension and checkpoint transitions while a job of
// the current incarnation may be running: guest processes would be frozen
// into a checkpoint with a wall-clock runtime bound and a host-side journal
// that no longer match.
func execJobsAbsent(ctx context.Context, tx *sql.Tx, machine, start string) error {
	var active bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_exec_jobs j WHERE j.machine_id=$1 AND j.start_operation_id=$2 AND `+activeExecJobSQL+`)`, machine, start).Scan(&active); e != nil {
		return e
	}
	if active {
		return ErrExecJobActive
	}
	return nil
}

// PurgeExecJobPrivate drops private payloads past retention. An active row
// past retention can no longer be running and is finalized with the same
// state scanExecJob derived for it while it was still active, so a job never
// changes its reported outcome when its private data is purged.
func (s *Store) PurgeExecJobPrivate(ctx context.Context, limit int) (int64, error) {
	if limit < 1 || limit > 1024 {
		return 0, ErrInvalid
	}
	result, e := s.db.ExecContext(ctx, `WITH expired AS (SELECT j.id,CASE WHEN m.current_operation_id IS DISTINCT FROM j.start_operation_id OR m.observed_state<>'running' OR m.desired_state IN ('deleted','stopped') THEN 'lost' ELSE 'unknown' END AS final_state,CASE WHEN m.current_operation_id IS DISTINCT FROM j.start_operation_id OR m.observed_state<>'running' OR m.desired_state IN ('deleted','stopped') THEN 'machine_stopped' WHEN j.state='pending' AND j.start_authorized_at IS NULL THEN 'start_unconfirmed' ELSE 'observation_lost' END AS final_code FROM machine_exec_jobs j JOIN machines m ON m.id=j.machine_id WHERE j.private_until<=clock_timestamp() AND (j.command_private IS NOT NULL OR j.observation_private IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM machine_reboot_retirements r WHERE r.machine_id=j.machine_id) ORDER BY j.private_until,j.id LIMIT $1 FOR UPDATE OF j SKIP LOCKED) UPDATE machine_exec_jobs SET state=CASE WHEN state IN ('pending','running') THEN expired.final_state ELSE state END,error_code=CASE WHEN state IN ('pending','running') THEN expired.final_code ELSE error_code END,finished_at=COALESCE(finished_at,clock_timestamp()),command_private=NULL,observation_private=NULL FROM expired WHERE machine_exec_jobs.id=expired.id`, limit)
	if e != nil {
		return 0, e
	}
	return result.RowsAffected()
}
