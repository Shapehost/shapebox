package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradeevents"
)

const machineColumns = "id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,created_at,observed_at,observed_revision,runtime_started_at,runtime_stopped_at,current_operation_id"

func scanMachine(row scanner, current ...bool) (Machine, error) {
	var m Machine
	dest := []any{&m.ID, &m.ProjectID, &m.TemplateID, &m.OperationID, &m.AssignmentID, &m.NodeID, &m.NodeGenerationSHA256, &m.Generation, &m.AssignmentEpoch, &m.DesiredState, &m.ObservedState, &m.CreatedAt, &m.ObservedAt, &m.ObservedRevision, &m.RuntimeStartedAt, &m.RuntimeStoppedAt, &m.CurrentOperationID}
	var exitClass sql.NullString
	var exitAt sql.NullTime
	if len(current) > 0 && current[0] {
		dest = append(dest, &m.RuntimeCurrent, &m.LifecycleOperationID, &m.ColdRecovered, &m.ColdSourceHeld, &m.ColdPending, &m.CheckpointHeld, &exitClass, &exitAt, &m.SuspendAbortable)
	}
	e := row.Scan(dest...)
	if e == nil && exitClass.Valid && exitAt.Valid {
		m.VMMExit = &MachineVMMExit{Class: exitClass.String, ReportedAt: exitAt.Time.UTC()}
	}
	return m, e
}

// errPlacementContended reports that no node was reservable in this attempt
// only because a node that would otherwise fit was row-locked by another
// transaction. Every node RPC holds that identity lock for its whole
// transaction, so treating it as no_capacity rejected creates spuriously.
var errPlacementContended = errors.New("placement contended")

// createPlacementBudget bounds whole-transaction retries of a contended
// placement. Retrying releases every lock, so it adds no lock-order edges.
var createPlacementBudget = 5 * time.Second

func (s *Store) Create(ctx context.Context, actor, project, key, templateID string) (Machine, bool, error) {
	if !text(actor, 128) || !text(project, 128) || !text(key, 256) || !text(templateID, 128) {
		return Machine{}, false, ErrInvalid
	}
	return retryContendedPlacement(ctx, createPlacementBudget, func() (Machine, bool, error) {
		return s.createOnce(ctx, actor, project, key, templateID)
	})
}

// retryContendedPlacement runs one whole admission transaction per attempt.
// An attempt that returns errPlacementContended has rolled back and released
// every lock; it is retried after a short jittered pause. No other error
// triggers a retry, including a genuine ErrNoCapacity. The budget limits
// the start of retries, even when a pause wakes late. The initial attempt and
// in-flight transactions use the caller's context.
func retryContendedPlacement(ctx context.Context, budget time.Duration, once func() (Machine, bool, error)) (Machine, bool, error) {
	deadline := time.Now().Add(budget)
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return Machine{}, false, err
		}
		if attempt > 1 && time.Until(deadline) <= 0 {
			return Machine{}, false, ErrNoCapacity
		}
		m, replayed, e := once()
		if !errors.Is(e, errPlacementContended) {
			// A canceled query can discard its connection before database/sql
			// reports the caller's deadline. Retain both causes without
			// retrying the transaction or changing a successful response.
			if cause := ctx.Err(); cause != nil && errors.Is(e, driver.ErrBadConn) && !errors.Is(e, cause) {
				e = errors.Join(e, cause)
			}
			return m, replayed, e
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if err := ctx.Err(); err != nil {
				return Machine{}, false, err
			}
			return Machine{}, false, ErrNoCapacity
		}
		backoff := time.Duration(attempt%8+1)*5*time.Millisecond + rand.N(5*time.Millisecond)
		pause := time.NewTimer(min(backoff, remaining))
		select {
		case <-ctx.Done():
			pause.Stop()
			return Machine{}, false, ctx.Err()
		case <-pause.C:
		}
	}
}
func (s *Store) createOnce(ctx context.Context, actor, project, key, templateID string) (Machine, bool, error) {
	var empty Machine
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(struct {
		TemplateID string `json:"template_id"`
	}{templateID})
	hash := sha256.Sum256(raw)
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "machine-create:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var operation string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.create' AND idempotency_key=$2`, project, key).Scan(&operation, &old)
	if e == nil {
		if !bytes.Equal(old, hash[:]) {
			return empty, false, ErrConflict
		}
		var result []byte
		if e = tx.QueryRowContext(ctx, `SELECT admission_result FROM machine_incarnations WHERE operation_id=$1`, operation).Scan(&result); e != nil {
			return empty, false, e
		}
		if len(result) > 0 {
			if json.Unmarshal(result, &empty) != nil {
				return empty, false, ErrConflict
			}
			return confirmedAdmission(empty, true, tx.Commit())
		}
		m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE operation_id=$1 AND project_id=$2`, operation, project))
		if errors.Is(e, sql.ErrNoRows) {
			return empty, false, ErrConflict
		}
		if e != nil {
			return empty, false, e
		}
		return confirmedAdmission(m, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	var quota Quota
	e = tx.QueryRowContext(ctx, `SELECT machines,vcpus,memory_mib,disk_mib,pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&quota.Machines, &quota.VCPUs, &quota.MemoryMiB, &quota.DiskMiB, &quota.Pool)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrQuotaExceeded
	}
	if e != nil {
		return empty, false, e
	}
	template, e := scanTemplate(tx.QueryRowContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE id=$1 FOR SHARE`, templateID))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrInvalid
	}
	if e != nil {
		return empty, false, e
	}
	spec := template.Spec
	if !spec.QualifiedRuntimeProfile() {
		return empty, false, ErrNoCapacity
	}
	if spec.Pool != quota.Pool {
		return empty, false, ErrUnauthorized
	}
	var manifest []byte
	e = tx.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1 AND pool=$2 AND revoked_at IS NULL FOR SHARE`, spec.ArtifactPolicyID, spec.Pool).Scan(&manifest)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrNoCapacity
	}
	if e != nil {
		return empty, false, e
	}
	memory, disk := spec.MemoryMiB+spec.OverheadMiB, spec.DiskMiB+spec.SnapshotMiB
	used, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return empty, false, e
	}
	if used.Machines >= quota.Machines || spec.VCPUs > quota.VCPUs-used.VCPUs || memory > quota.MemoryMiB-used.MemoryMiB || disk > quota.DiskMiB-used.DiskMiB {
		return empty, false, ErrQuotaExceeded
	}
	rows, e := tx.QueryContext(ctx, `SELECT n.id FROM nodes n JOIN node_capacities c ON c.node_id=n.id WHERE n.pool=$1 AND NOT c.maintenance ORDER BY n.id LIMIT 1001`, spec.Pool)
	if e != nil {
		return empty, false, e
	}
	var candidates []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return empty, false, e
		}
		candidates = append(candidates, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return empty, false, e
	}
	if len(candidates) > 1000 {
		return empty, false, ErrNoCapacity
	}
	// fits evaluates one candidate. With locked=true it is authoritative: the
	// caller holds the node identity and capacity row locks. With locked=false
	// it is only a latest-committed hint used to decide whether a skipped node
	// is worth retrying for; it never admits.
	fits := func(candidate string, locked bool) (string, bool, error) {
		lock := ""
		if locked {
			lock = " FOR UPDATE"
		}
		var cap Capacity
		e := tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,maintenance FROM node_capacities WHERE node_id=$1`+lock, candidate).Scan(&cap.VCPUs, &cap.MemoryMiB, &cap.DiskMiB, &cap.Maintenance)
		if errors.Is(e, sql.ErrNoRows) || (e == nil && cap.Maintenance) {
			return "", false, nil
		}
		if e != nil {
			return "", false, e
		}
		// Fresh view evaluation occurs after both locks, including any lock wait.
		var generation string
		e = tx.QueryRowContext(ctx, `SELECT n.reported_generation FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1 AND n.pool=$2 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND q.receipt->'host_generation'->'artifacts'=$3::jsonb`, candidate, spec.Pool, string(manifest)).Scan(&generation)
		if errors.Is(e, sql.ErrNoRows) {
			return "", false, nil
		}
		if e != nil {
			return "", false, e
		}
		if e = qualifiedRuntimeProfile(ctx, tx, candidate, spec); errors.Is(e, ErrNoCapacity) {
			return "", false, nil
		} else if e != nil {
			return "", false, e
		}
		if e = qualifiedNetwork(ctx, tx, candidate, spec.NetworkMode); errors.Is(e, ErrNoCapacity) {
			return "", false, nil
		} else if e != nil {
			return "", false, e
		}
		u, e := usage(ctx, tx, "node_id", candidate)
		if e != nil {
			return "", false, e
		}
		if spec.VCPUs > cap.VCPUs-u.VCPUs || memory > cap.MemoryMiB-u.MemoryMiB || disk > cap.DiskMiB-u.DiskMiB {
			return "", false, nil
		}
		return generation, true, nil
	}
	var node, generation string
	var skipped []string
	for _, candidate := range candidates {
		var locked string
		e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE SKIP LOCKED`, candidate).Scan(&locked)
		if errors.Is(e, sql.ErrNoRows) {
			skipped = append(skipped, candidate)
			continue
		}
		if e != nil {
			return empty, false, e
		}
		g, ok, e := fits(candidate, true)
		if e != nil {
			return empty, false, e
		}
		if ok {
			node, generation = candidate, g
			break
		}
	}
	if node == "" {
		// A skipped node is not proof of exhaustion. Retry the whole
		// transaction (dropping all locks) while any skipped node could fit.
		for _, candidate := range skipped {
			_, ok, e := fits(candidate, false)
			if e != nil {
				return empty, false, e
			}
			if ok {
				return empty, false, errPlacementContended
			}
		}
		return empty, false, ErrNoCapacity
	}
	identifiers := make([]string, 4)
	for i := range identifiers {
		identifiers[i], e = id()
		if e != nil {
			return empty, false, e
		}
	}
	machineID, operationID, assignmentID, eventID := identifiers[0], identifiers[1], identifiers[2], identifiers[3]
	_, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.create',$3,$4,$5)`, operationID, project, key, hash[:], string(raw))
	if e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,'running','pending',$4) RETURNING `+machineColumns, machineID, project, templateID, operationID, assignmentID, node, generation))
	if e != nil {
		return empty, false, e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES($1,$2,$3,$4,$5,$6)`, machineID, node, project, spec.VCPUs, memory, disk)
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES($1,$2,$3,$4,1,1,$5)`, operationID, machineID, node, assignmentID, generation); e != nil {
		return empty, false, e
	}
	payload, _ := json.Marshal(Command{Version: 1, Action: "machine.create", MachineID: machineID, OperationID: operationID, AssignmentID: assignmentID, NodeID: node, NodeGeneration: generation, Epoch: 1, Generation: 1, Template: spec, Artifacts: json.RawMessage(manifest), ReservedVCPUs: spec.VCPUs, ReservedMemoryMiB: memory, ReservedDiskMiB: disk})
	_, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, eventID, operationID, string(payload))
	if e != nil {
		return empty, false, e
	}
	m, result, e := admissionResult(m)
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_incarnations SET admission_result=$2 WHERE operation_id=$1 AND admission_result IS NULL`, operationID, result); e != nil {
		return empty, false, e
	}
	// SEC-07: the operations row has no actor column; the admission event does.
	voids, e := upgradeevents.VoidPlacement(ctx, tx, node)
	if e != nil {
		return empty, false, e
	}
	events := append([]audit.Event{audit.User(actor, "machine.create", audit.OutcomeAccepted).Target(project, machineID).Operation(operationID).With("template_id", templateID)}, voids...)
	return confirmedAdmission(m, false, audit.RecordAndCommit(ctx, tx, events...))
}

// A failed commit may have taken effect. Return neither a provisional
// assignment nor a replay confirmation until the caller retries the same key.
func confirmedAdmission[T any](m T, replayed bool, err error) (T, bool, error) {
	if err != nil {
		var zero T
		return zero, false, err
	}
	return m, replayed, nil
}

// admissionResult encodes the durable idempotent response and returns the
// value a replay decodes from it. A database scan yields time.Local while JSON
// decoding yields UTC or a fixed offset, so returning the scanned row made a
// first response differ from every replay of the same admission.
func admissionResult(m Machine) (Machine, string, error) {
	raw, e := json.Marshal(m)
	if e != nil {
		return Machine{}, "", e
	}
	var out Machine
	if e = json.Unmarshal(raw, &out); e != nil {
		return Machine{}, "", e
	}
	return out, string(raw), nil
}

const MaxMachinePage = 1000

type InventoryQuery struct {
	View, After, ID string
	Limit           int
}

var machineCursor = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

func (q InventoryQuery) Valid() bool {
	return q.Limit >= 1 && q.Limit <= MaxMachinePage &&
		(q.View == "all" || q.View == "active" || q.View == "history") &&
		(q.After == "" || machineCursor.MatchString(q.After)) &&
		(q.ID == "" || (machineCursor.MatchString(q.ID) && q.After == "" && q.View == "all" && q.Limit == 1))
}

type InventoryPage struct {
	Machines  []Machine `json:"machines"`
	NextAfter string    `json:"next_after,omitempty"`
}

// List retains the full inventory for in-process callers. HTTP reads one bounded page.
func (s *Store) List(ctx context.Context, actor, project string) ([]Machine, error) {
	q := InventoryQuery{View: "all", Limit: MaxMachinePage}
	all := []Machine{}
	for {
		page, err := s.ListPage(ctx, actor, project, q)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Machines...)
		if page.NextAfter == "" {
			return all, nil
		}
		q.After = page.NextAfter
	}
}

// ListPage keeps pending deletion visible until deletion is observed. Each
// request rechecks project membership and uses an exclusive ID cursor.
func (s *Store) ListPage(ctx context.Context, actor, project string, q InventoryQuery) (InventoryPage, error) {
	if !q.Valid() {
		return InventoryPage{}, ErrInvalid
	}

	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return InventoryPage{}, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, false); e != nil {
		return InventoryPage{}, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT `+machineColumns+`,runtime_current,CASE WHEN desired_state='deleted' THEN COALESCE((SELECT d.operation_id FROM machine_deletions d WHERE d.machine_id=m.id AND d.create_operation_id=m.current_operation_id),(SELECT c.cleanup_operation_id FROM machine_checkpoints c WHERE c.machine_id=m.id AND c.cleanup_operation_id IS NOT NULL ORDER BY c.created_at DESC,c.id LIMIT 1),m.current_operation_id) WHEN desired_state='stopped' THEN COALESCE((SELECT s.operation_id FROM machine_stops s WHERE s.machine_id=m.id AND s.create_operation_id=m.current_operation_id),m.current_operation_id) WHEN EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries cold WHERE cold.machine_id=m.id AND cold.contained_recovery_command IS NOT NULL AND (cold.launch_recovery_command IS NULL OR cold.contained_recovery_receipt IS NOT NULL) AND cold.receipt IS NULL AND cold.disposal_receipt IS NULL AND cold.launch_recovery_receipt IS NULL) THEN (SELECT cold.contained_recovery_operation_id FROM machine_checkpoint_cold_recoveries cold WHERE cold.machine_id=m.id) WHEN EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries cold WHERE cold.machine_id=m.id AND cold.launch_recovery_command IS NOT NULL AND cold.receipt IS NULL AND cold.disposal_receipt IS NULL) THEN (SELECT cold.launch_recovery_operation_id FROM machine_checkpoint_cold_recoveries cold WHERE cold.machine_id=m.id) WHEN EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries cold WHERE cold.machine_id=m.id AND cold.disposal_command IS NOT NULL AND cold.receipt IS NULL) THEN COALESCE((SELECT cold.disposal_operation_id FROM machine_checkpoint_cold_recoveries cold WHERE cold.machine_id=m.id),m.current_operation_id) WHEN EXISTS(SELECT 1 FROM checkpoint_resume_retirements rr WHERE rr.resume_operation_id=m.current_operation_id AND rr.refusal IS NULL) THEN (SELECT rr.operation_id FROM checkpoint_resume_retirements rr WHERE rr.resume_operation_id=m.current_operation_id AND rr.refusal IS NULL) WHEN observed_state='resume_refused' THEN COALESCE((SELECT c.abort_operation_id FROM machine_checkpoints c WHERE c.machine_id=m.id AND c.resume_operation_id=m.current_operation_id),m.current_operation_id) ELSE m.current_operation_id END AS lifecycle_operation_id,EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries cold WHERE cold.machine_id=m.id),EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries cold WHERE cold.machine_id=m.id AND cold.source_disk_released_at IS NULL),EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries cold WHERE cold.machine_id=m.id AND cold.receipt IS NULL AND cold.disposal_receipt IS NULL AND cold.launch_recovery_receipt IS NULL AND cold.contained_recovery_receipt IS NULL) ,EXISTS(SELECT 1 FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=m.id AND r.released_at IS NULL),vx.vmm_exit_class,vx.vmm_exit_at,$2 AND m.desired_state='suspended' AND EXISTS(SELECT 1 FROM machine_checkpoints sa WHERE sa.machine_id=m.id AND sa.state='suspending' AND sa.suspend_failure IS NOT NULL AND sa.suspend_receipt IS NULL AND sa.suspend_observation->>'class' IN ('running_unpublished','paused_unpublished') AND (sa.suspend_observation->>'observed_at')::timestamptz>clock_timestamp()-interval '5 minutes') FROM machine_runtime_inventory m LEFT JOIN LATERAL (SELECT x.class AS vmm_exit_class,x.recorded_at AS vmm_exit_at FROM machine_vmm_exits x WHERE x.operation_id=m.current_operation_id AND x.machine_id=m.id) vx ON true WHERE project_id=$1 AND m.id>$3
    AND ($4='all' OR (m.observed_state='deleted')=($4='history'))
    AND ($5='' OR m.id=$5)
    ORDER BY m.id LIMIT $6`, project, s.suspendAbortEnabled, q.After, q.View, q.ID, q.Limit+1)
	if e != nil {
		return InventoryPage{}, e
	}
	machines := []Machine{}
	for rows.Next() {
		m, e := scanMachine(rows, true)
		if e != nil {
			rows.Close()
			return InventoryPage{}, e
		}
		machines = append(machines, m)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return InventoryPage{}, e
	}
	page := InventoryPage{}
	if len(machines) > q.Limit {
		machines = machines[:q.Limit]
		page.NextAfter = machines[q.Limit-1].ID
	}
	for i := range machines {
		if e = s.checkpointDamageView(ctx, tx, &machines[i]); e != nil {
			return InventoryPage{}, e
		}
	}
	page.Machines = machines
	if e = tx.Commit(); e != nil {
		return InventoryPage{}, e
	}
	return page, nil
}
