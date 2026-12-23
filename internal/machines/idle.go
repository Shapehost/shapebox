package machines

import (
	"context"
	"database/sql"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"time"
)

type IdlePolicy struct {
	Version           int `json:"version"`
	IdleSeconds       int `json:"idle_seconds"`
	MaxRuntimeSeconds int `json:"max_runtime_seconds"`
}

func (p IdlePolicy) Valid() bool {
	return p.Version == 1 && (p.IdleSeconds == 0 || p.IdleSeconds >= 60 && p.IdleSeconds <= 86400) && (p.MaxRuntimeSeconds == 0 || p.MaxRuntimeSeconds >= 60 && p.MaxRuntimeSeconds <= 604800)
}

type KeepaliveLease struct {
	ID         string     `json:"id"`
	MachineID  string     `json:"machine_id"`
	Generation int64      `json:"generation"`
	ExpiresAt  time.Time  `json:"expires_at"`
	ReleasedAt *time.Time `json:"released_at,omitempty"`
}
type IdleState struct {
	Policy             IdlePolicy       `json:"policy"`
	SuspensionReason   string           `json:"suspension_reason"`
	LastActivityAt     *time.Time       `json:"last_activity_at"`
	IdleDeadline       *time.Time       `json:"idle_deadline"`
	MaxRuntimeDeadline *time.Time       `json:"max_runtime_deadline"`
	Leases             []KeepaliveLease `json:"leases"`
	WakeOperationID    string           `json:"wake_operation_id,omitempty"`
}
type WakeResult struct {
	Status     string               `json:"status"`
	Machine    Machine              `json:"machine"`
	Checkpoint *CheckpointOperation `json:"checkpoint,omitempty"`
}

func idleLock(ctx context.Context, tx *sql.Tx, machine string) error {
	_, e := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-idle:"+machine)
	return e
}
func idlePrincipal(ctx context.Context, tx *sql.Tx, p auth.Principal, project string) error {
	return desktopPrincipal(ctx, tx, p, project, guestdesktop.ModeControl)
}

// Keep the existing session and membership lock order. Row locks exclude
// demotion and revocation, but the session can expire while waiting for
// membership or the per-machine lock. Use the database clock after both.
func lockIdleAction(ctx context.Context, tx *sql.Tx, p auth.Principal, project, machine string) error {
	if err := idlePrincipal(ctx, tx, p, project); err != nil {
		return err
	}
	if err := idleLock(ctx, tx, machine); err != nil {
		return err
	}
	return checkIdleExpiry(ctx, tx, p)
}

func checkIdleExpiry(ctx context.Context, tx *sql.Tx, p auth.Principal) error {
	_, _, err := idleSessionWindow(ctx, tx, p)
	return err
}

// idlePrincipal holds the session and user rows for this transaction.
// Use the database clock and the stored expiry even if the caller's copy
// predates a change. The audit recorder can enforce this same deadline.
func idleSessionWindow(ctx context.Context, tx *sql.Tx, p auth.Principal) (time.Time, time.Time, error) {
	var checked, expires time.Time
	err := tx.QueryRowContext(ctx, `SELECT clock_timestamp(),expires_at FROM auth_sessions WHERE id=$1 AND user_id=$2`, p.SessionID, p.User.ID).Scan(&checked, &expires)
	if err == sql.ErrNoRows || err == nil && !checked.Before(expires) {
		return time.Time{}, time.Time{}, ErrUnauthorized
	}
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return checked, expires, nil
}

func idleMachine(ctx context.Context, tx *sql.Tx, project, machine string) (Machine, error) {
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2`, machine, project))
	if err == sql.ErrNoRows {
		// Project membership alone does not authorize a machine in another
		// project. Keep absent and out-of-scope machines indistinguishable.
		return Machine{}, ErrUnauthorized
	}
	return m, err
}
func idleState(ctx context.Context, tx *sql.Tx, m Machine) (IdleState, error) {
	out := IdleState{Policy: IdlePolicy{Version: 1}, Leases: []KeepaliveLease{}}
	var generation int64
	e := tx.QueryRowContext(ctx, `SELECT version,idle_seconds,max_runtime_seconds,last_activity_at,activity_generation,suspension_reason,COALESCE(wake_operation_id,'') FROM machine_idle_policies WHERE machine_id=$1`, m.ID).Scan(&out.Policy.Version, &out.Policy.IdleSeconds, &out.Policy.MaxRuntimeSeconds, &out.LastActivityAt, &generation, &out.SuspensionReason, &out.WakeOperationID)
	if e == sql.ErrNoRows {
		// A lease can predate an opt-in policy. Report it without
		// creating policy state or computing suspension deadlines.
		return withIdleLeases(ctx, tx, m, out)
	}
	if e != nil {
		return out, e
	}
	var accepted time.Time
	intervalErr := tx.QueryRowContext(ctx, `SELECT accepted_at FROM machine_running_intervals WHERE machine_id=$1 AND generation=$2`, m.ID, m.Generation).Scan(&accepted)
	if intervalErr != nil && intervalErr != sql.ErrNoRows {
		return out, intervalErr
	}
	if intervalErr == nil && m.ObservedState == "running" && m.DesiredState == "running" {
		activity := accepted
		if generation == m.Generation && out.LastActivityAt != nil && out.LastActivityAt.After(activity) {
			activity = *out.LastActivityAt
		}
		if out.Policy.IdleSeconds > 0 {
			deadline := activity.Add(time.Duration(out.Policy.IdleSeconds) * time.Second)
			out.IdleDeadline = &deadline
		}
		if out.Policy.MaxRuntimeSeconds > 0 {
			deadline := accepted.Add(time.Duration(out.Policy.MaxRuntimeSeconds) * time.Second)
			out.MaxRuntimeDeadline = &deadline
		}
	}
	return withIdleLeases(ctx, tx, m, out)
}

func withIdleLeases(ctx context.Context, tx *sql.Tx, m Machine, out IdleState) (IdleState, error) {
	rows, e := tx.QueryContext(ctx, `SELECT l.id,l.machine_id,l.generation,l.expires_at,l.released_at FROM machine_keepalive_leases l JOIN auth_sessions s ON s.id=l.auth_session_id JOIN auth_users u ON u.id=l.user_id WHERE l.machine_id=$1 AND l.generation=$2 AND l.released_at IS NULL AND l.expires_at>clock_timestamp() AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL AND EXISTS(SELECT 1 FROM project_memberships pm WHERE pm.user_id=l.user_id AND pm.project_id=$3 AND pm.role IN ('owner','admin','operator')) ORDER BY l.id LIMIT 33`, m.ID, m.Generation, m.ProjectID)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var l KeepaliveLease
		if e = rows.Scan(&l.ID, &l.MachineID, &l.Generation, &l.ExpiresAt, &l.ReleasedAt); e != nil {
			return out, e
		}
		out.Leases = append(out.Leases, l)
	}
	return out, rows.Err()
}
func (s *Store) GetIdlePolicy(ctx context.Context, p auth.Principal, project, machine string) (IdleState, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return IdleState{}, e
	}
	defer tx.Rollback()
	if e = idlePrincipal(ctx, tx, p, project); e != nil {
		return IdleState{}, e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return IdleState{}, e
	}
	return commitIdleState(ctx, tx, p, m)
}
func (s *Store) SetIdlePolicy(ctx context.Context, p auth.Principal, project, machine string, policy IdlePolicy) (IdleState, error) {
	if !policy.Valid() {
		return IdleState{}, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return IdleState{}, e
	}
	defer tx.Rollback()
	if e = lockIdleAction(ctx, tx, p, project, machine); e != nil {
		return IdleState{}, e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return IdleState{}, e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO machine_idle_policies(machine_id,version,idle_seconds,max_runtime_seconds,issuer_id,activity_generation) VALUES($1,1,$2,$3,$4,$5) ON CONFLICT(machine_id) DO UPDATE SET idle_seconds=EXCLUDED.idle_seconds,max_runtime_seconds=EXCLUDED.max_runtime_seconds,issuer_id=EXCLUDED.issuer_id,updated_at=clock_timestamp()`, machine, policy.IdleSeconds, policy.MaxRuntimeSeconds, p.User.ID, m.Generation)
	if e != nil {
		return IdleState{}, e
	}
	return commitIdleState(ctx, tx, p, m)
}

// A policy, reporter or terminal row can remain locked past session
// expiry even after admission through the machine lock.
func commitIdleAction(ctx context.Context, tx *sql.Tx, p auth.Principal) error {
	if err := checkIdleExpiry(ctx, tx, p); err != nil {
		return err
	}
	return tx.Commit()
}

// Policy deadlines, wake identity and lease expiry are one confirmed view.
func commitIdleState(ctx context.Context, tx *sql.Tx, p auth.Principal, m Machine) (IdleState, error) {
	out, err := idleState(ctx, tx, m)
	if err != nil {
		return IdleState{}, err
	}
	if err = commitIdleAction(ctx, tx, p); err != nil {
		return IdleState{}, err
	}
	return out, nil
}

// RecordActivity accepts only an authenticated, successfully admitted action.
// Callers must not invoke it for observation, polling, output, or failed input.
func (s *Store) RecordActivity(ctx context.Context, p auth.Principal, project, machine string, generation int64) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = lockIdleAction(ctx, tx, p, project, machine); e != nil {
		return e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return e
	}
	if m.Generation != generation || m.DesiredState != "running" || m.ObservedState != "running" {
		return ErrConflict
	}
	_, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET last_activity_at=clock_timestamp(),activity_generation=$2 WHERE machine_id=$1`, machine, generation)
	if e != nil {
		return e
	}
	return commitIdleAction(ctx, tx, p)
}

func recordRunningInterval(ctx context.Context, tx *sql.Tx, machine string, generation int64) error {
	_, e := tx.ExecContext(ctx, `INSERT INTO machine_running_intervals(machine_id,generation) VALUES($1,$2) ON CONFLICT(machine_id) DO UPDATE SET generation=EXCLUDED.generation,accepted_at=clock_timestamp() WHERE machine_running_intervals.generation<EXCLUDED.generation`, machine, generation)
	return e
}

// RecordTerminalInput deduplicates acknowledged input across reconnections. A
// replayed sequence and passive reads never extend idle activity.
func (s *Store) RecordTerminalInput(ctx context.Context, p auth.Principal, project, machine, terminal string, generation int64, sequence uint64) error {
	if sequence == 0 || sequence > 1<<63-1 || !commandID.MatchString(terminal) {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = lockIdleAction(ctx, tx, p, project, machine); e != nil {
		return e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return e
	}
	if m.Generation != generation || m.DesiredState != "running" || m.ObservedState != "running" {
		return ErrConflict
	}
	// The UPDATE can evaluate its predicate before waiting for a row lock.
	// Keep the locked terminal's deadline through the policy write as well.
	var expires time.Time
	e = tx.QueryRowContext(ctx, `UPDATE terminal_sessions SET idle_input_sequence=$6 WHERE id=$1 AND machine_id=$2 AND user_id=$3 AND auth_session_id=$4 AND start_operation_id=$5 AND phase='open' AND expires_at>clock_timestamp() AND idle_input_sequence<$6 RETURNING expires_at`, terminal, machine, p.User.ID, p.SessionID, m.CurrentOperationID, int64(sequence)).Scan(&expires)
	if e == sql.ErrNoRows {
		return commitIdleAction(ctx, tx, p)
	}
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET last_activity_at=clock_timestamp(),activity_generation=$2 WHERE machine_id=$1`, machine, generation); e != nil {
		return e
	}
	checked, _, e := idleSessionWindow(ctx, tx, p)
	if e != nil {
		return e
	}
	if !checked.Before(expires) {
		// Ignore expired input and roll back both the sequence and activity.
		return nil
	}
	return tx.Commit()
}

// RecordApplicationActivity is explicit authenticated workload reporting, not an
// inference from guest traffic. Generation and sequence fence stale/replayed calls.
func (s *Store) RecordApplicationActivity(ctx context.Context, p auth.Principal, project, machine, reporter string, generation, sequence int64) error {
	if !text(reporter, 64) || generation < 1 || sequence < 1 {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = lockIdleAction(ctx, tx, p, project, machine); e != nil {
		return e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return e
	}
	if m.Generation != generation || m.DesiredState != "running" || m.ObservedState != "running" {
		return ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `DELETE FROM machine_activity_reporters WHERE machine_id=$1 AND generation<>$2`, machine, generation); e != nil {
		return e
	}
	var prior int64
	e = tx.QueryRowContext(ctx, `SELECT sequence FROM machine_activity_reporters WHERE machine_id=$1 AND auth_session_id=$2 AND reporter=$3`, machine, p.SessionID, reporter).Scan(&prior)
	if e == nil && prior >= sequence {
		return commitIdleAction(ctx, tx, p)
	}
	if e != nil && e != sql.ErrNoRows {
		return e
	}
	if e == sql.ErrNoRows {
		var count int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM machine_activity_reporters WHERE machine_id=$1`, machine).Scan(&count); e != nil {
			return e
		}
		if count >= 32 {
			return ErrConflict
		}
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_activity_reporters(machine_id,auth_session_id,reporter,generation,sequence) VALUES($1,$2,$3,$4,$5) ON CONFLICT(machine_id,auth_session_id,reporter) DO UPDATE SET sequence=EXCLUDED.sequence`, machine, p.SessionID, reporter, generation, sequence); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET last_activity_at=clock_timestamp(),activity_generation=$2 WHERE machine_id=$1`, machine, generation); e != nil {
		return e
	}
	return commitIdleAction(ctx, tx, p)
}
