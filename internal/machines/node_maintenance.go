package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/hoststack"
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
	// Helper-transition lifecycle routes (shapebox user
	// checkpoint-transition-collect, -ownership-observation, -cleanup). The
	// plan offers each only when the durable state it reads satisfies that
	// route's own precondition; admission rechecks everything.
	ChoiceTransitionCollect     = "transition_collect"
	ChoiceTransitionObservation = "transition_ownership_observation"
	ChoiceTransitionCleanup     = "transition_cleanup"
)

// Durable records that prove a transitioned runtime exited. Silence, heartbeat
// age, a stop request or the machine's observed state are never one.
const (
	TransitionExitSuccessorSuspend     = "successor_suspend"
	TransitionExitOwnershipObservation = "ownership_observation"
	TransitionExitTerminalRecovery     = "terminal_recovery"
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
	// node to draining (shapebox user node-maintenance-set) to resume and stop
	// suspended machines on this host while new placement stays refused.
	RefuseResumeWhileCordoned = "resume_refused_while_cordoned"
	// A helper transition launched from a checkpoint on this node and its
	// capture and private copy are still held (transition_running).
	// Collection and cleanup both require the current node generation, so a
	// host change before them strands that debt.
	RefuseTransitionUncollected = "transition_checkpoint_uncollected"
)

// Node-level choices while the CKP-22 host-stack guard refuses RAM-checkpoint
// resumes. Each names an existing explicit operation or operator procedure
// (docs/runbooks/host-stack-upgrades.md); the plan performs none of them and
// nothing deletes or alters a checkpoint automatically.
const (
	// Reinstall or boot back into the sanctioned kernel, microcode and
	// Firecracker/jailer. The node clears the guard by itself on its next
	// heartbeat, and the held suspended machines resume normally.
	HostStackChoiceRestore = "restore_sanctioned_host_stack"
	// Cordon the node and stop its running machines. Suspension is refused
	// while the guard refuses resumes (a new RAM checkpoint would be held
	// too); running machines keep running.
	HostStackChoiceDrain = "drain_node"
	// Explicit checkpoint recovery (cold restart from the checkpoint's disks,
	// RAM state discarded) or deletion of each affected machine. Recovery
	// starts from resume_refused, recorded only for a resume refused outside
	// the hold on the checkpoint's boot, so it follows HostStackChoiceDisarm;
	// after a reboot only deletion remains. Deletion needs no disarm.
	HostStackChoiceColdRestart = "cold_restart_affected_machines"
	// Remove the baseline (shapebox node host-stack-sanction --disarm, root, on
	// the host) when the sanctioned stack cannot be restored. The node then
	// reports unbaselined and every resume, including a held admitted one, is
	// decided by the generation binding and the helper's exact check alone,
	// as without the guard; on the checkpoint's boot an incompatible one ends
	// resume_refused. It blesses no stack and needs no drain; re-arming does.
	HostStackChoiceDisarm = "disarm_host_stack_guard"
	// After the node is drained (upgrade preflight allowed), record the new
	// stack as sanctioned: shapebox node host-stack-sanction (root, on the host).
	HostStackChoiceRequalify = "requalify_host_stack"
)

// Upgrade-only reasons that are not per-machine refusals.
const (
	UpgradeNodeNotCordoned     = "node_not_cordoned"
	UpgradeNodeDraining        = "node_draining_permits_resume"
	UpgradeHeartbeatNotCurrent = "node_heartbeat_not_current"
	UpgradeRuntimeNotDrained   = "runtime_not_drained"
)

// NodeMaintenanceHostStack is the node's last reported CKP-22 host-stack
// guard state (heartbeat capability host_stack). It carries digests and the
// names of the changed fields only.
type NodeMaintenanceHostStack struct {
	State          string   `json:"state"`
	BaselineSHA256 string   `json:"baseline_sha256,omitempty"`
	CurrentSHA256  string   `json:"current_sha256,omitempty"`
	ChangedFields  []string `json:"changed_fields"`
	// ResumeRefusal is the typed reason every RAM-checkpoint resume on this
	// node is refused with (host_stack_changed or host_stack_unverified), or
	// empty when resumes stay admissible.
	ResumeRefusal string `json:"resume_refusal,omitempty"`
	// AffectedMachines are the machines whose suspended RAM checkpoint is
	// held by the guard.
	AffectedMachines []string `json:"affected_machines"`
	Choices          []string `json:"choices"`
}

func maintenanceHostStack(raw []byte) *NodeMaintenanceHostStack {
	if raw == nil {
		return nil
	}
	h := &NodeMaintenanceHostStack{}
	s, e := hoststack.ParseStatus(raw)
	if e != nil {
		// Validated at heartbeat; anything else is never reported as
		// sanctioned.
		s = hoststack.Status{Version: 1, State: hoststack.StateUnverified}
	}
	h.State, h.BaselineSHA256, h.CurrentSHA256 = s.State, s.BaselineSHA256, s.CurrentSHA256
	h.ChangedFields = append([]string{}, s.ChangedFields...)
	h.ResumeRefusal = s.RefusalReason()
	return h
}

type NodeMaintenanceCheckpoint struct {
	ID                         string                    `json:"id"`
	State                      string                    `json:"state"`
	SourceNodeGenerationSHA256 string                    `json:"source_node_generation_sha256,omitempty"`
	Compatibility              *checkpoint.Compatibility `json:"compatibility,omitempty"`
	// Stranded means the node no longer reports the checkpoint's source
	// generation, so same-host resume is already impossible.
	Stranded bool `json:"stranded"`
	// sourceBootEnded (CKP-109) means the node's current accepted
	// qualification proves another boot or host than the checkpoint's. The
	// refusal probe, abort and every transition are bound to the checkpoint's
	// boot, so no recovery that keeps the disks exists; only deletion (or the
	// CKP-06 reboot retirement) remains. Not part of the plan's wire form.
	sourceBootEnded bool
}

// NodeMaintenanceTransitionCheckpoint describes the transition_running
// checkpoint of one machine: a helper transition resume launched on this
// node whose capture and private copy stay held until an explicit transition
// collection or cleanup.
type NodeMaintenanceTransitionCheckpoint struct {
	CheckpointID string `json:"checkpoint_id"`
	// Count is the number of transition_running checkpoints of the machine.
	// The plan assesses only one; more are left to explicit recovery.
	Count int `json:"count"`
	// Current means the machine's current operation is this transition's
	// launch, so its runtime is (or was) the transitioned one.
	Current bool `json:"current"`
	// ExitProof names the accepted typed record proving that the transitioned
	// runtime exited (successor_suspend, ownership_observation or
	// terminal_recovery). Empty means none is recorded and the runtime may
	// still run.
	ExitProof string `json:"exit_proof,omitempty"`
	// Collectable means transition collection admission's durable
	// preconditions hold in this snapshot (which include a successor
	// suspend receipt naming the transitioned runtime). It is evaluated
	// only when ExitProof is set.
	Collectable bool `json:"collectable"`
}

type NodeMaintenanceMachine struct {
	MachineID            string                     `json:"machine_id"`
	ProjectID            string                     `json:"project_id"`
	DesiredState         string                     `json:"desired_state"`
	ObservedState        string                     `json:"observed_state"`
	RuntimeCurrent       bool                       `json:"runtime_current"`
	NodeGenerationSHA256 string                     `json:"node_generation_sha256"`
	Checkpoint           *NodeMaintenanceCheckpoint `json:"checkpoint,omitempty"`
	// Transition is set when the machine holds a transition_running
	// checkpoint on this node, which may be older than Checkpoint.
	Transition *NodeMaintenanceTransitionCheckpoint `json:"transition,omitempty"`
	Choices    []string                             `json:"choices"`
	Refusals   []string                             `json:"refusals"`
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
	// HostStack is absent when the node does not report the guard.
	HostStack      *NodeMaintenanceHostStack `json:"host_stack,omitempty"`
	Machines       []NodeMaintenanceMachine  `json:"machines"`
	RuntimeDrained bool                      `json:"runtime_drained"`
	RetainedDisks  int                       `json:"retained_disks"`
	Upgrade        NodeUpgradePreflight      `json:"upgrade"`
	GeneratedAt    time.Time                 `json:"generated_at"`
	// Only the administrator read adds this independent observation.
	// It is never an input to an authorization or placement decision.
	UpgradeQualification *UpgradeQualification `json:"upgrade_qualification,omitempty"`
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
	plan, e = readNodeMaintenancePlan(ctx, tx, node)
	if e != nil {
		return plan, e
	}
	plan.UpgradeQualification, e = readUpgradeQualification(ctx, tx, plan)
	if e != nil {
		return NodeMaintenancePlan{}, e
	}
	if e = tx.Commit(); e != nil {
		return NodeMaintenancePlan{}, e
	}
	return plan, nil
}

// readNodeMaintenancePlan assesses the caller's transaction without ending it.
// Callers must authorize the administrator first. A mutation must also lock
// the relevant state before reading it. The advisory plan alone cannot grant
// an upgrade or prove that a capacity row exists.
func readNodeMaintenancePlan(ctx context.Context, tx *sql.Tx, node string) (NodeMaintenancePlan, error) {
	var plan NodeMaintenancePlan
	var heartbeat sql.NullTime
	var generation sql.NullString
	var cordoned, drain sql.NullBool
	var hostStack []byte
	e := tx.QueryRowContext(ctx, `WITH sampled AS MATERIALIZED (SELECT clock_timestamp() AS checked_at)
 SELECT n.id,n.pool,v.state,n.last_heartbeat_at,n.reported_generation,
 COALESCE(n.last_heartbeat_at>sampled.checked_at-interval '2 minutes'
 AND n.last_heartbeat_at<=sampled.checked_at AND n.revoked_at IS NULL,false),
 c.maintenance,c.drain_only,n.capabilities->'host_stack',sampled.checked_at
 FROM nodes n CROSS JOIN sampled JOIN node_inventory v ON v.id=n.id LEFT JOIN node_capacities c ON c.node_id=n.id WHERE n.id=$1`, node).Scan(&plan.NodeID, &plan.Pool, &plan.InventoryState, &heartbeat, &generation, &plan.HeartbeatCurrent, &cordoned, &drain, &hostStack, &plan.GeneratedAt)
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
	plan.HostStack = maintenanceHostStack(hostStack)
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
	currentHost, e := maintenanceCurrentHost(ctx, tx, node)
	if e != nil {
		return plan, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT v.id,v.project_id,v.desired_state,v.observed_state,v.runtime_current,v.node_generation_sha256,c.id,c.state,c.suspend_receipt FROM machine_runtime_inventory v LEFT JOIN LATERAL (SELECT id,state,suspend_receipt FROM machine_checkpoints k WHERE k.machine_id=v.id AND k.node_id=v.node_id AND k.state NOT IN ('retired','aborted','suspend_aborted') ORDER BY k.created_at DESC,k.id LIMIT 1) c ON true WHERE v.node_id=$1 AND v.observed_state<>'deleted' ORDER BY v.created_at,v.id LIMIT $2`, node, MaxMaintenancePlanMachines+1)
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
			m.Checkpoint = maintenanceCheckpoint(id.String, state.String, receipt, plan.ReportedGenerationSHA256, currentHost)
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
	if e = maintenanceTransitions(ctx, tx, plan.NodeID, plan.Machines); e != nil {
		if errors.Is(e, errMaintenancePlanTooLarge) {
			return NodeMaintenancePlan{}, ErrConflict
		}
		return plan, e
	}
	assessNodeMaintenance(&plan)
	return plan, nil
}

// maintenanceCheckpoint describes one checkpoint for the plan. reported is the
// node's reported generation; current is the host of its current accepted
// qualification for that generation, or nil when it has none (then nothing
// is proved about the boot).
func maintenanceCheckpoint(id, state string, receipt []byte, reported string, current *hostruntime.HostGeneration) *NodeMaintenanceCheckpoint {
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
	c.sourceBootEnded = c.Stranded && c.Compatibility != nil && current != nil && (current.BootID != c.Compatibility.HostBootID || current.MachineIDHash != c.Compatibility.HostID)
	return c
}

// maintenanceCurrentHost is the host generation of the node's current
// accepted qualification, only when it is for the generation the node
// reports (the same proof checkpointGenerationChangeProbeAdmissible uses).
func maintenanceCurrentHost(ctx context.Context, tx *sql.Tx, node string) (*hostruntime.HostGeneration, error) {
	var raw []byte
	e := tx.QueryRowContext(ctx, `SELECT q.receipt->'host_generation' FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1 AND q.node_id=n.id AND q.generation_sha256=n.reported_generation AND q.accepted_at IS NOT NULL`, node).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var g hostruntime.HostGeneration
	if json.Unmarshal(raw, &g) != nil || g.BootID == "" || g.MachineIDHash == "" {
		return nil, nil
	}
	return &g, nil
}

// assessNodeMaintenance derives choices and blockers. It is pure so the
// safety rules are unit-testable without a database.
func assessNodeMaintenance(plan *NodeMaintenancePlan) {
	plan.RuntimeDrained = true
	plan.RetainedDisks = 0
	reasons := map[string]bool{}
	plan.Upgrade = NodeUpgradePreflight{Blockers: []string{}, Reasons: []string{}}
	stackRefusal := ""
	if plan.HostStack != nil {
		stackRefusal = plan.HostStack.ResumeRefusal
		plan.HostStack.AffectedMachines, plan.HostStack.Choices = []string{}, []string{}
	}
	for i := range plan.Machines {
		m := &plan.Machines[i]
		m.Choices, m.Refusals = []string{}, []string{}
		m.BlocksRuntimeDrain, m.BlocksUpgrade, m.RetainsDisk = false, false, false
		active := m.Checkpoint != nil && !terminalCheckpointStates[m.Checkpoint.State]
		explicit := !ordinaryObservedStates[m.ObservedState]
		switch {
		case m.Transition != nil:
			assessTransition(m)
		case active && !explicit && m.ObservedState == "suspended" && (m.Checkpoint.State == "suspended" || m.Checkpoint.State == "resume_retryable"):
			m.BlocksRuntimeDrain, m.BlocksUpgrade = true, true
			m.Refusals = append(m.Refusals, RefuseRAMCheckpointRelocation)
			if stackRefusal != "" {
				// CKP-22: no resume is admitted on this stack. Restoring the
				// sanctioned stack (wait) makes it resumable again.
				m.Refusals = append(m.Refusals, stackRefusal)
				plan.HostStack.AffectedMachines = append(plan.HostStack.AffectedMachines, m.MachineID)
			}
			if m.Checkpoint.sourceBootEnded {
				// CKP-109: after a reboot neither explicit recovery nor
				// restoring the stack can make the checkpoint usable.
				m.Refusals = append(m.Refusals, RefuseCheckpointIncompatible)
				m.Choices = append(m.Choices, ChoiceDelete)
			} else if m.Checkpoint.Stranded {
				m.Refusals = append(m.Refusals, RefuseCheckpointIncompatible)
				m.Choices = append(m.Choices, ChoiceExplicitRecovery, ChoiceDelete)
				if stackRefusal != "" {
					m.Choices = append(m.Choices, ChoiceWait)
				}
			} else if stackRefusal != "" {
				m.Choices = append(m.Choices, ChoiceExplicitRecovery, ChoiceDelete, ChoiceWait)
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
			if stackRefusal != "" && m.Checkpoint.State == "resuming" {
				// An admitted resume gets no launch authority (and no
				// refusal probe) until the sanctioned stack is restored.
				m.Refusals = append(m.Refusals, stackRefusal)
				plan.HostStack.AffectedMachines = append(plan.HostStack.AffectedMachines, m.MachineID)
			}
			m.Choices = append(m.Choices, ChoiceWait)
		case m.ObservedState == "running" && m.RuntimeCurrent:
			m.BlocksRuntimeDrain, m.BlocksUpgrade = true, true
			if stackRefusal != "" {
				// CKP-22: suspension is refused on an unsanctioned stack.
				m.Choices = append(m.Choices, ChoiceStop, ChoiceWait)
			} else {
				m.Choices = append(m.Choices, ChoiceStop, ChoiceSuspendSameHost, ChoiceWait)
			}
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
	if stackRefusal != "" {
		plan.HostStack.Choices = append(plan.HostStack.Choices, HostStackChoiceRestore, HostStackChoiceDrain, HostStackChoiceDisarm)
		if len(plan.HostStack.AffectedMachines) > 0 {
			plan.HostStack.Choices = append(plan.HostStack.Choices, HostStackChoiceColdRestart)
		}
		plan.HostStack.Choices = append(plan.HostStack.Choices, HostStackChoiceRequalify)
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

// errMaintenancePlanTooLarge refuses a node whose transition checkpoints
// exceed the plan bound rather than assessing only some of them.
var errMaintenancePlanTooLarge = errors.New("maintenance plan bound exceeded")

// maintenanceTransitions attaches each machine's transition_running
// checkpoint and the durable facts that decide its lifecycle choices. It
// reads the plan's snapshot without locking. Exit proof comes only from the
// accepted typed records final cleanup itself consumes, and collectability
// from the collection admission check, so the plan never offers collection
// or cleanup for a transition whose runtime may still run.
func maintenanceTransitions(ctx context.Context, tx *sql.Tx, node string, machines []NodeMaintenanceMachine) error {
	limit := 2*MaxMaintenancePlanMachines + 1
	rows, e := tx.QueryContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE node_id=$1 AND state='transition_running' ORDER BY machine_id,created_at,id LIMIT $2`, node, limit)
	if e != nil {
		return e
	}
	by := map[string][]CheckpointOperation{}
	n := 0
	for rows.Next() {
		cp, e := scanCheckpoint(rows)
		if e != nil {
			rows.Close()
			return e
		}
		by[cp.MachineID] = append(by[cp.MachineID], cp)
		n++
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	if n >= limit {
		return errMaintenancePlanTooLarge
	}
	for i := range machines {
		list := by[machines[i].MachineID]
		if len(list) == 0 {
			continue
		}
		t := &NodeMaintenanceTransitionCheckpoint{CheckpointID: list[0].ID, Count: len(list)}
		machines[i].Transition = t
		if len(list) != 1 {
			continue
		}
		cp := list[0]
		m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1`, cp.MachineID))
		if e != nil {
			return e
		}
		t.Current = cp.ResumeCommand != nil && cp.ResumeCommand.CheckpointTransition != nil && cp.ResumeCommand.OperationID == m.CurrentOperationID
		if t.ExitProof, e = transitionExitProof(ctx, tx, cp); e != nil {
			return e
		}
		// Collectability is evaluated for every exit record, not only when
		// the successor receipt is the record cleanup would consume: an
		// accepted ownership observation can follow a successor suspension,
		// and collection (which keeps the machine) then stays admissible.
		// Eligibility itself requires the successor receipt naming this
		// exact runtime.
		if t.ExitProof == "" {
			continue
		}
		if _, _, e = transitionCollectEligible(ctx, tx, m.ProjectID, node, m, cp, ""); e == nil {
			t.Collectable = true
		} else if !errors.Is(e, ErrConflict) {
			return e
		}
	}
	return nil
}

// transitionExitProof names the accepted typed record that proves the
// transitioned runtime of cp exited, or "" when there is none. It uses the
// same edge reader as final transition cleanup.
func transitionExitProof(ctx context.Context, tx *sql.Tx, cp CheckpointOperation) (string, error) {
	edge, e := transitionCleanupEdge(ctx, tx, cp)
	if errors.Is(e, ErrConflict) || errors.Is(e, sql.ErrNoRows) {
		return "", nil
	} else if e != nil {
		return "", e
	}
	if edge.Terminal != nil || edge.Ambiguous != nil {
		return TransitionExitTerminalRecovery, nil
	}
	var observed bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_owner_observations WHERE resume_operation_id=$1 AND result IS NOT NULL)`, cp.ResumeCommand.OperationID).Scan(&observed); e != nil {
		return "", e
	}
	if observed {
		return TransitionExitOwnershipObservation, nil
	}
	return TransitionExitSuccessorSuspend, nil
}

// assessTransition replaces the ordinary assessment of a machine holding a
// transition_running checkpoint. It offers a transition route only when the
// recorded facts meet that route's precondition, and otherwise fails closed
// to wait, verified fencing or explicit recovery. Every case blocks the
// drain and the upgrade: the transition's capture and copy are still held.
func assessTransition(m *NodeMaintenanceMachine) {
	t, newest := m.Transition, m.Checkpoint
	m.BlocksRuntimeDrain, m.BlocksUpgrade = true, true
	m.Refusals = append(m.Refusals, RefuseTransitionUncollected)
	successor := newest != nil && newest.ID != t.CheckpointID
	if successor && newest.State == "suspended" {
		m.Refusals = append(m.Refusals, RefuseRAMCheckpointRelocation)
	}
	settled := func(state string) bool { return m.DesiredState == state && m.ObservedState == state }
	switch {
	case t.Count != 1 || newest == nil || !ordinaryObservedStates[m.ObservedState]:
		m.Refusals = append(m.Refusals, RefuseRecoveryPending)
		m.Choices = append(m.Choices, ChoiceExplicitRecovery, ChoiceWait)
	case successor && newest.State != "suspended" && newest.State != "running":
		// A later checkpoint operation is mid-flight; its terminal record
		// comes first.
		m.Refusals = append(m.Refusals, RefuseCheckpointInProgress)
		m.Choices = append(m.Choices, ChoiceWait)
	case t.Collectable && t.ExitProof != "":
		// Only collection keeps the machine. It needs the machine running
		// or suspended, so it comes before any stop.
		m.Choices = append(m.Choices, ChoiceTransitionCollect, ChoiceWait)
	case t.ExitProof != "" && (t.Current || settled("stopped") || settled("suspended")):
		// Exit is proven but collection is not admissible: the transition
		// cleanup (which deletes the machine) is the only release.
		m.Choices = append(m.Choices, ChoiceTransitionCleanup, ChoiceWait)
	case t.ExitProof != "" && m.ObservedState == "running" && m.RuntimeCurrent:
		// A later runtime runs; cleanup admission needs it stopped first.
		m.Choices = append(m.Choices, ChoiceStop, ChoiceWait)
	case t.ExitProof == "" && (!t.Current || successor):
		// No record proves where this transition's runtime went.
		m.Refusals = append(m.Refusals, RefuseRecoveryPending)
		m.Choices = append(m.Choices, ChoiceExplicitRecovery, ChoiceWait)
	case t.ExitProof == "" && m.ObservedState == "running" && m.RuntimeCurrent:
		// The transitioned runtime is the machine's current, observed
		// runtime. A same-host suspension records its exit for collection;
		// a stop needs a protected ownership observation before cleanup.
		m.Choices = append(m.Choices, ChoiceSuspendSameHost, ChoiceStop, ChoiceWait)
	case t.ExitProof == "" && settled("stopped"):
		// Stopped, but no accepted record yet binds the exit. The protected
		// observation is read-only and records it if the host proves it.
		m.Choices = append(m.Choices, ChoiceTransitionObservation, ChoiceWait)
	case m.ObservedState == "running" || m.ObservedState == "pending" || m.ObservedState == "resuming":
		m.Refusals = append(m.Refusals, RefuseAmbiguousRuntime)
		m.Choices = append(m.Choices, ChoiceWait, ChoiceVerifiedFencing)
	default:
		m.Refusals = append(m.Refusals, RefuseRecoveryPending)
		m.Choices = append(m.Choices, ChoiceExplicitRecovery, ChoiceWait)
	}
}
