package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// MaxMaintenancePlanMachines bounds one plan. A node holding more is refused
// rather than summarised: an incomplete plan must never clear a drain or an
// upgrade.
const MaxMaintenancePlanMachines = 1000

// Drain choices offered for one machine. They name existing explicit
// operations; the plan itself never performs them.
const (
	ChoiceWait                   = "wait"
	ChoiceStop                   = "stop"
	ChoiceSuspendSameHost        = "suspend_same_host"
	ChoiceResumeSameHostThenStop = "resume_same_host_then_stop"
	ChoiceSnapshotPublishRestore = "snapshot_publish_then_restore_elsewhere"
	ChoiceDelete                 = "delete"
	ChoiceExplicitRecovery       = "explicit_checkpoint_recovery"
	ChoiceVerifiedFencing        = "operator_verified_fencing"
)

// Refusal reasons. Each is a safety rule the drain/upgrade workflow must not
// bypass.
const (
	// RAM/device checkpoints are bound to host identity, boot, kernel, CPU,
	// microcode, Firecracker/jailer and device layout; no compatible pool is
	// qualified, so a checkpoint is never moved to another host.
	RefuseRAMCheckpointRelocation = "ram_checkpoint_relocation_unsupported"
	// The node already reports a different generation than the checkpoint
	// source: same-host resume will be refused and recovery is explicit.
	RefuseCheckpointIncompatible = "checkpoint_incompatible_with_current_node_generation"
	// A machine believed running has no current observation. Heartbeat age,
	// lease expiry or DB epochs are not evidence that the runtime stopped.
	RefuseAmbiguousRuntime = "runtime_ambiguous_requires_verified_fencing"
	// A checkpoint operation is mid-flight; wait for its terminal record.
	RefuseCheckpointInProgress = "checkpoint_operation_in_progress"
	// A machine is in an explicit recovery/fenced state.
	RefuseRecoveryPending = "explicit_recovery_pending"
	// Full cordon also refuses resume, suspend and cold recovery. Switch the
	// node to draining (vmctl user node-maintenance-set) to resume and stop
	// suspended machines on this host while new placement stays refused.
	RefuseResumeWhileCordoned = "resume_refused_while_cordoned"
)

// Upgrade-only reasons that are not per-machine refusals.
const (
	UpgradeNodeNotCordoned     = "node_not_cordoned"
	UpgradeNodeDraining        = "node_draining_permits_resume"
	UpgradeHeartbeatNotCurrent = "node_heartbeat_not_current"
	UpgradeRuntimeNotDrained   = "runtime_not_drained"
)

type NodeMaintenanceCheckpoint struct {
	ID                         string                    `json:"id"`
	State                      string                    `json:"state"`
	SourceNodeGenerationSHA256 string                    `json:"source_node_generation_sha256,omitempty"`
	Compatibility              *checkpoint.Compatibility `json:"compatibility,omitempty"`
	// Stranded means the node no longer reports the checkpoint's source
	// generation, so same-host resume is already impossible.
	Stranded bool `json:"stranded"`
}

type NodeMaintenanceMachine struct {
	MachineID            string                     `json:"machine_id"`
	ProjectID            string                     `json:"project_id"`
	DesiredState         string                     `json:"desired_state"`
	ObservedState        string                     `json:"observed_state"`
	RuntimeCurrent       bool                       `json:"runtime_current"`
	NodeGenerationSHA256 string                     `json:"node_generation_sha256"`
	Checkpoint           *NodeMaintenanceCheckpoint `json:"checkpoint,omitempty"`
	Choices              []string                   `json:"choices"`
	Refusals             []string                   `json:"refusals"`
	// BlocksRuntimeDrain marks machines that still hold (or may hold) a
	// runtime or checkpoint on this node.
	BlocksRuntimeDrain bool `json:"blocks_runtime_drain"`
	// BlocksUpgrade marks machines that make a host stack change unsafe.
	BlocksUpgrade bool `json:"blocks_upgrade"`
	// RetainsDisk marks stopped machines whose disks stay on this host.
	RetainsDisk bool `json:"retains_disk"`
}

// NodeMaintenanceTransitionRecord is one audited maintenance-mode change.
type NodeMaintenanceTransitionRecord struct {
	Sequence int64     `json:"sequence"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	Source   string    `json:"source"`
	ActorID  string    `json:"actor_id"`
	At       time.Time `json:"at"`
}

type NodeUpgradePreflight struct {
	Allowed bool `json:"allowed"`
	// Blockers lists machine IDs that make any host upgrade unsafe.
	Blockers []string `json:"blockers"`
	Reasons  []string `json:"reasons"`
}

// NodeMaintenancePlan is a read-only drain and upgrade assessment for one
// node, taken from one consistent database snapshot. It records facts and
// permitted explicit choices; it is not evidence that any runtime stopped.
type NodeMaintenancePlan struct {
	NodeID         string `json:"node_id"`
	Pool           string `json:"pool"`
	InventoryState string `json:"inventory_state"`
	// Cordoned means no new placement: true in both draining and cordoned
	// modes, and for a node without configured capacity.
	Cordoned bool `json:"cordoned"`
	// MaintenanceMode is active, draining or cordoned ("cordoned" also for a
	// node without configured capacity).
	MaintenanceMode           string                           `json:"maintenance_mode"`
	LastMaintenanceTransition *NodeMaintenanceTransitionRecord `json:"last_maintenance_transition,omitempty"`
	HeartbeatCurrent          bool                             `json:"heartbeat_current"`
	LastHeartbeat             *time.Time                       `json:"last_heartbeat,omitempty"`
	ReportedGenerationSHA256  string                           `json:"reported_generation_sha256,omitempty"`
	Machines                  []NodeMaintenanceMachine         `json:"machines"`
	RuntimeDrained            bool                             `json:"runtime_drained"`
	RetainedDisks             int                              `json:"retained_disks"`
	Upgrade                   NodeUpgradePreflight             `json:"upgrade"`
	GeneratedAt               time.Time                        `json:"generated_at"`
}

// Checkpoint states with no remaining runtime, artifact hold or mid-flight
// mutation on the source node. "running" means the machine runs from a
// restored checkpoint and is assessed as a running machine.
var terminalCheckpointStates = map[string]bool{"retired": true, "aborted": true, "running": true}

// ordinaryObservedStates are the lifecycle states handled by ordinary
// controls. Every other observed state (recovery_required, resume_refused,
// cold_*, reboot_*) belongs to an explicit recovery workflow.
var ordinaryObservedStates = map[string]bool{"pending": true, "running": true, "stopped": true, "suspended": true, "resuming": true}

// NodeMaintenancePlan assesses draining and upgrading node. Only platform
// administrators may read it. Cordon is a separate explicit capacity change
// (maintenance=true); the plan reports whether it is in effect.
func (s *Store) NodeMaintenancePlan(ctx context.Context, actor, node string) (NodeMaintenancePlan, error) {
	var plan NodeMaintenancePlan
	if !text(actor, 128) || !text(node, 128) {
		return plan, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if e != nil {
		return plan, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return plan, e
	}
	var heartbeat sql.NullTime
	var generation sql.NullString
	var cordoned, drain sql.NullBool
	e = tx.QueryRowContext(ctx, `SELECT n.id,n.pool,v.state,n.last_heartbeat_at,n.reported_generation,COALESCE(n.last_heartbeat_at>clock_timestamp()-interval '2 minutes' AND n.revoked_at IS NULL,false),c.maintenance,c.drain_only,clock_timestamp() FROM nodes n JOIN node_inventory v ON v.id=n.id LEFT JOIN node_capacities c ON c.node_id=n.id WHERE n.id=$1`, node).Scan(&plan.NodeID, &plan.Pool, &plan.InventoryState, &heartbeat, &generation, &plan.HeartbeatCurrent, &cordoned, &drain, &plan.GeneratedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return plan, ErrInvalid
	} else if e != nil {
		return plan, e
	}
	plan.GeneratedAt = plan.GeneratedAt.UTC()
	if heartbeat.Valid {
		t := heartbeat.Time.UTC()
		plan.LastHeartbeat = &t
	}
	plan.ReportedGenerationSHA256 = generation.String
	// A node without a capacity row cannot receive work, so it is cordoned.
	plan.Cordoned = !cordoned.Valid || cordoned.Bool
	plan.MaintenanceMode = NodeModeCordoned
	if cordoned.Valid {
		plan.MaintenanceMode = nodeMode(cordoned.Bool, drain.Bool)
	}
	var last NodeMaintenanceTransitionRecord
	e = tx.QueryRowContext(ctx, `SELECT sequence,from_mode,to_mode,source,actor_id,created_at FROM node_maintenance_transitions WHERE node_id=$1 ORDER BY sequence DESC LIMIT 1`, node).Scan(&last.Sequence, &last.From, &last.To, &last.Source, &last.ActorID, &last.At)
	if e == nil {
		last.At = last.At.UTC()
		plan.LastMaintenanceTransition = &last
	} else if !errors.Is(e, sql.ErrNoRows) {
		return plan, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT v.id,v.project_id,v.desired_state,v.observed_state,v.runtime_current,v.node_generation_sha256,c.id,c.state,c.suspend_receipt FROM machine_runtime_inventory v LEFT JOIN LATERAL (SELECT id,state,suspend_receipt FROM machine_checkpoints k WHERE k.machine_id=v.id AND k.node_id=v.node_id AND k.state NOT IN ('retired','aborted') ORDER BY k.created_at DESC,k.id LIMIT 1) c ON true WHERE v.node_id=$1 AND v.observed_state<>'deleted' ORDER BY v.created_at,v.id LIMIT $2`, node, MaxMaintenancePlanMachines+1)
	if e != nil {
		return plan, e
	}
	for rows.Next() {
		var m NodeMaintenanceMachine
		var id, state sql.NullString
		var receipt []byte
		if e = rows.Scan(&m.MachineID, &m.ProjectID, &m.DesiredState, &m.ObservedState, &m.RuntimeCurrent, &m.NodeGenerationSHA256, &id, &state, &receipt); e != nil {
			rows.Close()
			return plan, e
		}
		if id.Valid {
			m.Checkpoint = maintenanceCheckpoint(id.String, state.String, receipt, plan.ReportedGenerationSHA256)
		}
		plan.Machines = append(plan.Machines, m)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return plan, e
	}
	if len(plan.Machines) > MaxMaintenancePlanMachines {
		return NodeMaintenancePlan{}, ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return plan, e
	}
	assessNodeMaintenance(&plan)
	return plan, nil
}

func maintenanceCheckpoint(id, state string, receipt []byte, reported string) *NodeMaintenanceCheckpoint {
	c := &NodeMaintenanceCheckpoint{ID: id, State: state}
	if len(receipt) > 0 {
		var r struct {
			Manifest checkpoint.Manifest `json:"manifest"`
		}
		if json.Unmarshal(receipt, &r) == nil && r.Manifest.CheckpointID == id {
			compat := r.Manifest.Compatibility
			c.Compatibility = &compat
			c.SourceNodeGenerationSHA256 = r.Manifest.Source.NodeGenerationSHA256
		}
	}
	// Unknown provenance is treated as stranded: the plan never asserts that a
	// checkpoint it cannot attribute is still resumable.
	c.Stranded = c.SourceNodeGenerationSHA256 == "" || c.SourceNodeGenerationSHA256 != reported
	return c
}

// assessNodeMaintenance derives choices and blockers. It is pure so the
// safety rules are unit-testable without a database.
func assessNodeMaintenance(plan *NodeMaintenancePlan) {
	plan.RuntimeDrained = true
	plan.RetainedDisks = 0
	reasons := map[string]bool{}
	plan.Upgrade = NodeUpgradePreflight{Blockers: []string{}, Reasons: []string{}}
	for i := range plan.Machines {
		m := &plan.Machines[i]
		m.Choices, m.Refusals = []string{}, []string{}
		m.BlocksRuntimeDrain, m.BlocksUpgrade, m.RetainsDisk = false, false, false
		active := m.Checkpoint != nil && !terminalCheckpointStates[m.Checkpoint.State]
		explicit := !ordinaryObservedStates[m.ObservedState]
		switch {
		case active && !explicit && m.ObservedState == "suspended" && (m.Checkpoint.State == "suspended" || m.Checkpoint.State == "resume_retryable"):
			m.BlocksRuntimeDrain, m.BlocksUpgrade = true, true
			m.Refusals = append(m.Refusals, RefuseRAMCheckpointRelocation)
			if m.Checkpoint.Stranded {
				m.Refusals = append(m.Refusals, RefuseCheckpointIncompatible)
				m.Choices = append(m.Choices, ChoiceExplicitRecovery, ChoiceDelete)
			} else {
				if plan.Cordoned && plan.MaintenanceMode != NodeModeDraining {
					m.Refusals = append(m.Refusals, RefuseResumeWhileCordoned)
				}
				m.Choices = append(m.Choices, ChoiceResumeSameHostThenStop, ChoiceWait)
			}
		case active && explicit:
			// resume_refused, recovery_required and similar: the checkpoint
			// still pins state on this host but only typed recovery may act.
			m.BlocksRuntimeDrain, m.BlocksUpgrade = true, true
			m.Refusals = append(m.Refusals, RefuseRAMCheckpointRelocation, RefuseRecoveryPending)
			m.Choices = append(m.Choices, ChoiceExplicitRecovery, ChoiceWait)
		case active:
			m.BlocksRuntimeDrain, m.BlocksUpgrade = true, true
			m.Refusals = append(m.Refusals, RefuseCheckpointInProgress)
			m.Choices = append(m.Choices, ChoiceWait)
		case m.ObservedState == "running" && m.RuntimeCurrent:
			m.BlocksRuntimeDrain, m.BlocksUpgrade = true, true
			m.Choices = append(m.Choices, ChoiceStop, ChoiceSuspendSameHost, ChoiceWait)
		case m.ObservedState == "running" || m.ObservedState == "pending" || m.ObservedState == "resuming":
			// No current observation: the runtime may still execute on a
			// partitioned host. Only fresh node evidence or verified
			// infrastructure fencing can resolve it.
			m.BlocksRuntimeDrain, m.BlocksUpgrade = true, true
			m.Refusals = append(m.Refusals, RefuseAmbiguousRuntime)
			m.Choices = append(m.Choices, ChoiceWait, ChoiceVerifiedFencing)
		case m.ObservedState == "stopped":
			m.RetainsDisk = true
			m.Choices = append(m.Choices, ChoiceSnapshotPublishRestore, ChoiceDelete, ChoiceWait)
		default:
			// suspended without an active checkpoint, recovery_required,
			// resume_refused, cold_* and reboot_* all need their explicit
			// recovery workflow before the host changes.
			m.BlocksRuntimeDrain, m.BlocksUpgrade = true, true
			m.Refusals = append(m.Refusals, RefuseRecoveryPending)
			m.Choices = append(m.Choices, ChoiceExplicitRecovery, ChoiceWait)
		}
		if m.BlocksRuntimeDrain {
			plan.RuntimeDrained = false
		}
		if m.RetainsDisk {
			plan.RetainedDisks++
		}
		if m.BlocksUpgrade {
			plan.Upgrade.Blockers = append(plan.Upgrade.Blockers, m.MachineID)
			for _, r := range m.Refusals {
				reasons[r] = true
			}
			if len(m.Refusals) == 0 {
				reasons[UpgradeRuntimeNotDrained] = true
			}
		}
	}
	if !plan.Cordoned {
		reasons[UpgradeNodeNotCordoned] = true
	} else if plan.MaintenanceMode == NodeModeDraining {
		// Draining still admits same-host resume, which could recreate a
		// runtime between this plan and the upgrade. Cordon fully first.
		reasons[UpgradeNodeDraining] = true
	}
	if !plan.HeartbeatCurrent {
		// Without a current heartbeat the plan cannot rule out runtimes the
		// CP does not know about.
		reasons[UpgradeHeartbeatNotCurrent] = true
	}
	for r := range reasons {
		plan.Upgrade.Reasons = append(plan.Upgrade.Reasons, r)
	}
	sort.Strings(plan.Upgrade.Reasons)
	plan.Upgrade.Allowed = len(plan.Upgrade.Reasons) == 0
	if plan.Machines == nil {
		plan.Machines = []NodeMaintenanceMachine{}
	}
}
