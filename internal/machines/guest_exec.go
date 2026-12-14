package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/execidentity"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
)

type ExecInput struct {
	Argv           []string `json:"argv"`
	Env            []string `json:"env"`
	Cwd            string   `json:"cwd"`
	TimeoutMS      int      `json:"timeout_ms"`
	MaxOutputBytes int      `json:"max_output_bytes"`
}
type ExecRecord struct {
	ID               string            `json:"id"`
	ProjectID        string            `json:"project_id"`
	MachineID        string            `json:"machine_id"`
	StartOperationID string            `json:"start_operation_id"`
	CommandSHA256    string            `json:"command_sha256"`
	Status           string            `json:"status"`
	IssuedAt         time.Time         `json:"issued_at"`
	ExpiresAt        time.Time         `json:"expires_at"`
	PrivateUntil     time.Time         `json:"private_until"`
	Result           *guestexec.Result `json:"result,omitempty"`
	// AndroidRefusal is set only on a typed Android operation whose install
	// the guest refused before the package manager ran (GetAndroid).
	AndroidRefusal *androidops.InstallRefusal `json:"android_refusal,omitempty"`
}
type ExecCompletion struct {
	ExecID        string    `json:"exec_id"`
	CommandSHA256 string    `json:"command_sha256"`
	ResultSHA256  string    `json:"result_sha256"`
	ReceivedAt    time.Time `json:"received_at"`
}

const execColumns = `id,project_id,machine_id,start_operation_id,command_sha256,status,issued_at,expires_at,private_until,CASE WHEN private_until>clock_timestamp() THEN result_private ELSE NULL END`

func scanExec(row scanner) (ExecRecord, error) {
	var r ExecRecord
	var raw []byte
	e := row.Scan(&r.ID, &r.ProjectID, &r.MachineID, &r.StartOperationID, &r.CommandSHA256, &r.Status, &r.IssuedAt, &r.ExpiresAt, &r.PrivateUntil, &raw)
	if e != nil {
		return r, e
	}
	r.IssuedAt = r.IssuedAt.UTC()
	r.ExpiresAt = r.ExpiresAt.UTC()
	r.PrivateUntil = r.PrivateUntil.UTC()
	if !time.Now().Before(r.PrivateUntil) {
		r.Status = "expired"
	} else if r.Status == "pending" && !time.Now().Before(r.ExpiresAt) {
		r.Status = "unknown"
	}
	if len(raw) > 0 && r.Status != "expired" {
		var result guestexec.Result
		if e = json.Unmarshal(raw, &result); e != nil {
			return r, e
		}
		r.Result = &result
	}
	return r, nil
}
func execLock(ctx context.Context, tx *sql.Tx, key string) error {
	_, e := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key)
	return e
}

// execRuntime locks the current machine head; stale generations and stale
// observations cannot create a fresh execution capability.
func execRuntime(ctx context.Context, tx *sql.Tx, project, machine, start string) (Command, error) {
	return execRuntimeDesired(ctx, tx, project, machine, start, "running")
}
func execRuntimeDesired(ctx context.Context, tx *sql.Tx, project, machine, start, desired string) (Command, error) {
	var empty Command
	// Existing cold-start admission locks quota, node, then machine. Preserve
	// that order; taking the machine first would deadlock against a restart.
	var node, pool string
	e := tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR SHARE`, project).Scan(&pool)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrNoCapacity
	}
	if e != nil {
		return empty, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); e != nil {
		return empty, e
	}
	if e := rebootUnfenced(ctx, tx, machine); e != nil {
		return empty, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 FOR UPDATE`, machine, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	if m.DesiredState != desired || m.ObservedState != "running" || (start != "" && m.CurrentOperationID != start) {
		return empty, ErrConflict
	}
	c, e := loadCommand(ctx, tx, m.NodeID, m.CurrentOperationID)
	if e != nil {
		return empty, e
	}
	var policy string
	e = tx.QueryRowContext(ctx, `SELECT id FROM node_artifact_policies WHERE id=$1 AND pool=$2 AND revoked_at IS NULL FOR SHARE`, c.Template.ArtifactPolicyID, pool).Scan(&policy)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrNoCapacity
	}
	if e != nil {
		return empty, e
	}
	if e = runtimeArtifactPolicy(ctx, tx, c); e != nil {
		return empty, e
	}
	var eligible bool
	e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_runtime_inventory v JOIN nodes n ON n.id=v.node_id JOIN node_inventory ni ON ni.id=n.id JOIN node_capacities cap ON cap.node_id=n.id JOIN node_qualifications q ON q.id=n.qualification_id JOIN machine_templates t ON t.id=v.template_id JOIN node_artifact_policies p ON p.id=$4 JOIN project_quotas quota ON quota.project_id=v.project_id JOIN machine_reservations r ON r.machine_id=v.id JOIN machine_command_receipts receipt ON receipt.operation_id=v.current_operation_id AND receipt.assignment_id=v.assignment_id AND receipt.node_id=v.node_id WHERE v.id=$1 AND v.runtime_current AND ni.state='Ready' AND ni.readiness_scope='linux_microvm' AND NOT cap.maintenance AND n.reported_generation=v.node_generation_sha256 AND n.pool=t.pool AND quota.pool=t.pool AND p.revoked_at IS NULL AND p.manifest=$2::jsonb AND q.receipt->'host_generation'->'artifacts'=p.manifest AND receipt.command_sha256=$3 AND r.released_at IS NULL AND r.compute_released_at IS NULL)`, machine, string(c.Artifacts), c.SHA256(), c.Template.ArtifactPolicyID).Scan(&eligible)
	if e != nil {
		return empty, e
	}
	if !eligible {
		return empty, ErrNoCapacity
	}
	if e = qualifiedRuntimeProfile(ctx, tx, c.NodeID, c.Template); e != nil {
		return empty, e
	}
	if e = qualifiedNetwork(ctx, tx, c.NodeID, c.Template.NetworkMode); e != nil {
		return empty, e
	}
	return c, nil
}
func (s *Store) AdmitExec(ctx context.Context, actor, project, machine, key string, input ExecInput) (ExecRecord, bool, error) {
	return s.admitExec(ctx, actor, project, machine, key, input, nil)
}
func (s *Store) admitExec(ctx context.Context, actor, project, machine, key string, input ExecInput, android *androidAdmission) (ExecRecord, bool, error) {
	var empty ExecRecord
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	// Normalize only env ordering; argv ordering is meaningful. Identity and
	// expiry are assigned once, after idempotency lookup.
	input.Env = append([]string{}, input.Env...)
	sort.Strings(input.Env)
	raw, e := json.Marshal(struct {
		Machine string    `json:"machine_id"`
		Input   ExecInput `json:"input"`
	}{machine, input})
	if e != nil || len(raw) > guestexec.MaxCommandBytes {
		return empty, false, ErrInvalid
	}
	if android != nil {
		raw, e = json.Marshal(struct {
			Machine string            `json:"machine_id"`
			Android *androidAdmission `json:"android"`
		}{machine, android})
		if e != nil {
			return empty, false, ErrInvalid
		}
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
	if android != nil {
		if e = androidPrincipal(ctx, tx, actor, android.Session, project); e != nil {
			return empty, false, e
		}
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
	var legacyWindow int64
	lookupErr := tx.QueryRowContext(ctx, `SELECT request_window_unix FROM machine_execs WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&legacyWindow)
	if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
		return empty, false, lookupErr
	}
	var window int64
	if lookupErr != nil || legacyWindow != 0 {
		window, e = execidentity.Parse(key)
		if e != nil {
			return empty, false, ErrInvalid
		}
	}
	if window != 0 {
		var floor int64
		if e = tx.QueryRowContext(ctx, execWatermarkAdvanceSQL, project).Scan(&floor); e != nil {
			return empty, false, e
		}
		if !execidentity.ValidAt(window, floor, time.Now(), false) {
			return empty, false, ErrInvalid
		}
		// Completed identities remain until signed helper retirement is accepted.
	}
	var old []byte
	var existing string
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM machine_execs WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&existing, &old)
	if e == nil {
		if !bytes.Equal(old, requestHash[:]) {
			return empty, false, ErrConflict
		}
		r, e := scanExec(tx.QueryRowContext(ctx, `SELECT `+execColumns+` FROM machine_execs WHERE id=$1`, existing))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	if window != 0 && !execidentity.ValidAt(window, 0, time.Now(), true) {
		return empty, false, ErrInvalid
	}
	c, e := execRuntime(ctx, tx, project, machine, "")
	if e != nil {
		return empty, false, e
	}
	if e = execLock(ctx, tx, "guest-exec-node:"+c.NodeID); e != nil {
		return empty, false, e
	}
	var total, projectPending, nodePending, machinePending int
	e = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_execs WHERE project_id=$1),((SELECT count(*) FROM machine_execs WHERE project_id=$1 AND completion IS NULL AND expires_at>clock_timestamp())+(SELECT count(*) FROM machine_files WHERE project_id=$1 AND completion IS NULL AND expires_at>clock_timestamp())),((SELECT count(*) FROM machine_execs WHERE node_id=$2 AND completion IS NULL AND expires_at>clock_timestamp())+(SELECT count(*) FROM machine_files WHERE node_id=$2 AND completion IS NULL AND expires_at>clock_timestamp())),((SELECT count(*) FROM machine_execs WHERE start_operation_id=$3 AND completion IS NULL AND expires_at>clock_timestamp())+(SELECT count(*) FROM machine_files WHERE start_operation_id=$3 AND completion IS NULL AND expires_at>clock_timestamp()))`, project, c.NodeID, c.OperationID).Scan(&total, &projectPending, &nodePending, &machinePending)
	if e != nil {
		return empty, false, e
	}
	if total >= 1024 || projectPending >= 64 {
		return empty, false, ErrQuotaExceeded
	}
	if nodePending >= 2 || machinePending >= 1 {
		return empty, false, ErrConflict
	}
	identifier, e := id()
	if e != nil {
		return empty, false, e
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	command := guestexec.Command{RequestWindowUnix: window, Version: 1, ExecID: identifier, ProjectID: project, MachineID: machine, AssignmentID: c.AssignmentID, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, MachineGeneration: c.Generation, AssignmentEpoch: c.Epoch, Argv: input.Argv, Env: input.Env, Cwd: input.Cwd, TimeoutMS: input.TimeoutMS, MaxOutputBytes: input.MaxOutputBytes, IssuedAt: now, ExpiresAt: now.Add(guestexec.CommandLifetime)}
	if android != nil {
		if e = prepareAndroidCommand(ctx, tx, actor, android, c, &command); e != nil {
			return empty, false, e
		}
	} else if e = refuseRawAndroid(c); e != nil {
		return empty, false, e
	}
	encoded, e := command.Canonical()
	if e != nil {
		return empty, false, ErrInvalid
	}
	hash, e := command.SHA256()
	if e != nil {
		return empty, false, ErrInvalid
	}
	r, e := scanExec(tx.QueryRowContext(ctx, `INSERT INTO machine_execs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,command_private,request_window_unix) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING `+execColumns, identifier, project, machine, actor, key, requestHash[:], c.NodeID, c.OperationID, c.AssignmentID, hash, now, command.ExpiresAt, command.ExpiresAt.Add(guestexec.ResultLifetime), string(encoded), window))
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET last_activity_at=clock_timestamp(),activity_generation=$2 WHERE machine_id=$1`, machine, c.Generation); e != nil {
		return empty, false, e
	}
	// SEC-07: the exec row is pruned by exec retention; the event keeps who
	// ran which command digest. Never argv, environment or output.
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "exec.start", audit.OutcomeAccepted).Target(project, machine).With("exec_id", identifier, "command_sha256", hash)))
}
func (s *Store) GetExec(ctx context.Context, actor, project, machine, identifier string) (ExecRecord, error) {
	var empty ExecRecord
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
	r, e := scanExec(tx.QueryRowContext(ctx, `SELECT `+execColumns+` FROM machine_execs WHERE id=$1 AND project_id=$2 AND machine_id=$3 AND (command_private IS NULL OR NOT (command_private ? 'android'))`, identifier, project, machine))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	return confirmedResult(r, tx.Commit())
}
func execNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate) (string, error) {
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return "", e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return "", e
	}
	return node, nil
}
func readExecCommand(raw []byte) (guestexec.Command, error) {
	var c guestexec.Command
	if len(raw) > 2*guestexec.MaxCommandBytes || json.Unmarshal(raw, &c) != nil || c.Validate() != nil {
		return c, ErrConflict
	}
	return c, nil
}

// NextExec discovers only metadata under a short authenticated transaction.
// Every private delivery then repeats requester/runtime authority in the same
// quota -> node -> machine lock order as admission, and authenticates again.
// A revoked first candidate cannot disclose its payload or starve another job.
func (s *Store) NextExec(ctx context.Context, leaf *x509.Certificate) (*guestexec.Command, error) {
	type candidate struct{ id, actor, project, machine, start string }
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	node, e := execNode(ctx, tx, leaf)
	if e != nil {
		tx.Rollback()
		return nil, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT id,requester_user_id,project_id,machine_id,start_operation_id FROM machine_execs WHERE node_id=$1 AND completion IS NULL AND expires_at>clock_timestamp() AND command_private IS NOT NULL ORDER BY issued_at,id LIMIT 64`, node)
	if e != nil {
		tx.Rollback()
		return nil, e
	}
	candidates := []candidate{}
	for rows.Next() {
		var v candidate
		if e = rows.Scan(&v.id, &v.actor, &v.project, &v.machine, &v.start); e != nil {
			rows.Close()
			tx.Rollback()
			return nil, e
		}
		candidates = append(candidates, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		tx.Rollback()
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	for _, v := range candidates {
		command, e := s.deliverExec(ctx, leaf, node, v.id, v.actor, v.project, v.machine, v.start)
		if errors.Is(e, ErrUnauthorized) || errors.Is(e, ErrConflict) || errors.Is(e, ErrNoCapacity) {
			continue
		}
		if e != nil {
			return nil, e
		}
		if command != nil {
			return command, nil
		}
	}
	return nil, nil
}
func (s *Store) deliverExec(ctx context.Context, leaf *x509.Certificate, node, identifier, actor, project, machine, start string) (*guestexec.Command, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return nil, e
	}
	if e = execLock(ctx, tx, "guest-exec-project:"+project); e != nil {
		return nil, e
	}
	current, e := execRuntime(ctx, tx, project, machine, start)
	if e != nil {
		return nil, e
	}
	if current.NodeID != node {
		return nil, ErrConflict
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return nil, e
	}
	var raw []byte
	var stored string
	e = tx.QueryRowContext(ctx, `SELECT command_private,command_sha256 FROM machine_execs WHERE id=$1 AND node_id=$2 AND requester_user_id=$3 AND project_id=$4 AND machine_id=$5 AND start_operation_id=$6 AND completion IS NULL AND expires_at>clock_timestamp() AND command_private IS NOT NULL`, identifier, node, actor, project, machine, start).Scan(&raw, &stored)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	c, e := readExecCommand(raw)
	if e != nil {
		return nil, e
	}
	if c.Android != nil {
		if e = androidCommandAuthority(ctx, tx, actor, c); e != nil {
			return nil, e
		}
	}
	if e = execWindowAuthority(ctx, tx, c); e != nil {
		return nil, e
	}
	hash, e := c.SHA256()
	if e != nil || hash != stored || c.ExecID != identifier || c.NodeID != node || c.ProjectID != project || c.MachineID != machine || c.StartOperationID != start || c.ValidateAt(time.Now()) != nil {
		return nil, ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &c, nil
}
func (s *Store) AuthorizeExec(ctx context.Context, leaf *x509.Certificate, identifier, hash string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if !commandID.MatchString(identifier) || !commandHash.MatchString(hash) {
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
	// Resolve first, but lock certificate after machine, matching lifecycle order.
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, e
	}
	var raw []byte
	var actor, project, machine, start, stored string
	e = tx.QueryRowContext(ctx, `SELECT command_private,requester_user_id,project_id,machine_id,start_operation_id,command_sha256 FROM machine_execs WHERE id=$1 AND node_id=$2 AND completion IS NULL AND expires_at>clock_timestamp()`, identifier, node).Scan(&raw, &actor, &project, &machine, &start, &stored)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrConflict
	}
	if e != nil {
		return empty, e
	}
	if hash != stored {
		return empty, ErrConflict
	}
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	c, e := readExecCommand(raw)
	if e != nil {
		return empty, e
	}
	if e = execLock(ctx, tx, "guest-exec-project:"+project); e != nil {
		return empty, e
	}
	if _, e = execRuntime(ctx, tx, project, machine, start); e != nil {
		return empty, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, e
	}
	if e = c.ValidateAt(time.Now()); e != nil {
		return empty, ErrConflict
	}
	if c.Android != nil {
		if e = androidCommandAuthority(ctx, tx, actor, c); e != nil {
			return empty, e
		}
	}
	if e = execWindowAuthority(ctx, tx, c); e != nil {
		return empty, e
	}
	grant, e := s.signer.SignExec(hash, node, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, time.Now())
	if e != nil {
		return empty, e
	}
	return confirmedResult(grant, tx.Commit())
}
func (s *Store) CompleteExec(ctx context.Context, leaf *x509.Certificate, c guestexec.Command, r guestexec.Result) (ExecCompletion, error) {
	var empty ExecCompletion
	if c.Validate() != nil || r.ValidateFor(c) != nil {
		return empty, ErrInvalid
	}
	hash, _ := c.SHA256()
	r.StartedAt = r.StartedAt.UTC()
	r.CompletedAt = r.CompletedAt.UTC()
	raw, e := json.Marshal(r)
	if e != nil {
		return empty, e
	}
	sum := sha256.Sum256(raw)
	resultHash := hex.EncodeToString(sum[:])
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := execNode(ctx, tx, leaf)
	if e != nil {
		return empty, e
	}
	var stored, oldHash string
	var old []byte
	var retain time.Time
	e = tx.QueryRowContext(ctx, `SELECT command_sha256,COALESCE(result_sha256,''),completion,private_until FROM machine_execs WHERE id=$1 AND node_id=$2 AND project_id=$3 AND machine_id=$4 AND start_operation_id=$5 AND assignment_id=$6 FOR UPDATE`, c.ExecID, node, c.ProjectID, c.MachineID, c.StartOperationID, c.AssignmentID).Scan(&stored, &oldHash, &old, &retain)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	if hash != stored || c.NodeID != node {
		return empty, ErrConflict
	}
	if old != nil {
		if oldHash != resultHash {
			return empty, ErrConflict
		}
		var receipt ExecCompletion
		if e = json.Unmarshal(old, &receipt); e != nil {
			return empty, e
		}
		return confirmedResult(receipt, tx.Commit())
	}
	receipt := ExecCompletion{c.ExecID, hash, resultHash, time.Now().UTC().Truncate(time.Microsecond)}
	receiptJSON, _ := json.Marshal(receipt)
	_, e = tx.ExecContext(ctx, `UPDATE machine_execs SET status=$2,result_sha256=$3,completion=$4,helper_retirement_eligible=$6,result_private=CASE WHEN private_until>clock_timestamp() THEN $5::jsonb ELSE NULL END,command_private=CASE WHEN private_until>clock_timestamp() THEN command_private ELSE NULL END WHERE id=$1`, c.ExecID, r.Status, resultHash, string(receiptJSON), string(raw), r.RetirementVersion == 1)
	if e != nil {
		return empty, e
	}
	return confirmedResult(receipt, tx.Commit())
}
func (s *Store) PurgeExecPrivate(ctx context.Context, limit int) (int64, error) {
	if limit < 1 || limit > 1024 {
		return 0, ErrInvalid
	}
	result, e := s.db.ExecContext(ctx, `WITH expired AS (SELECT id FROM machine_execs WHERE private_until<=clock_timestamp() AND (command_private IS NOT NULL OR result_private IS NOT NULL) ORDER BY private_until,id LIMIT $1 FOR UPDATE SKIP LOCKED) UPDATE machine_execs SET command_private=NULL,result_private=NULL FROM expired WHERE machine_execs.id=expired.id`, limit)
	if e != nil {
		return 0, e
	}
	return result.RowsAffected()
}

// Caller holds the project execution lock before node/machine locks.
func execWindowAuthority(ctx context.Context, tx *sql.Tx, c guestexec.Command) error {
	if c.RequestWindowUnix == 0 {
		return nil
	}
	var floor int64
	e := tx.QueryRowContext(ctx, `SELECT reject_through_unix FROM exec_request_watermarks WHERE project_id=$1`, c.ProjectID).Scan(&floor)
	if e != nil {
		return ErrConflict
	}
	if !execidentity.ValidAt(c.RequestWindowUnix, floor, time.Now(), false) {
		return ErrConflict
	}
	return nil
}

const execWatermarkAdvanceSQL = `INSERT INTO exec_request_watermarks(project_id,reject_through_unix) VALUES($1,GREATEST(0,floor(extract(epoch FROM clock_timestamp()-interval '30 minutes'))::bigint)) ON CONFLICT(project_id) DO UPDATE SET reject_through_unix=GREATEST(exec_request_watermarks.reject_through_unix,EXCLUDED.reject_through_unix) RETURNING reject_through_unix`
