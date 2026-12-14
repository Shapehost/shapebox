package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// Node maintenance modes. Every mode except active refuses new placement and
// new runtime state: create, start, restore, suspend, cold recovery and
// checkpoint transitions. Draining additionally permits, for machines already
// bound to the node, the ordinary same-host resume of their checkpoint and the
// snapshot and publication of their disks, so a drain settles suspended
// machines and moves disks off without an unsupervised uncordon. Stop and
// delete of bound machines are permitted in every mode.
const (
	NodeModeActive   = "active"
	NodeModeDraining = "draining"
	NodeModeCordoned = "cordoned"
	// nodeModeUnconfigured is only a transition origin: a node without a
	// capacity row cannot receive work and cannot be drained.
	nodeModeUnconfigured = "unconfigured"
)

const (
	maintenanceSourceMode     = "maintenance_mode"
	maintenanceSourceCapacity = "capacity"
	// maintenanceSourceCheckpointDamage is the cordon of a D4 or D7 damage
	// fence (CKP-10 S2, owner decision Q5; checkpoint_damage_fence.go).
	maintenanceSourceCheckpointDamage = "checkpoint_damage"
)

// NodeCapacityUnset is the reason a typed maintenance transition is refused
// on a node without a capacity row (R8 drill 2, D6). Such a node already takes
// no placement (admission joins node_capacities), so it has nothing to drain
// or cordon. node-capacity-set with "maintenance": true creates the row in
// maintenance.
const NodeCapacityUnset = "node_capacity_unset"

// NodeMaintenanceRefusal is a typed maintenance transition refusal. It keeps
// the conflict class and names its reason.
type NodeMaintenanceRefusal struct {
	Reason string
}

func (e *NodeMaintenanceRefusal) Error() string {
	return "node maintenance transition refused: " + e.Reason
}

func (e *NodeMaintenanceRefusal) Unwrap() error { return ErrConflict }

// NodeMaintenanceTransition is a compare-and-set request: From must equal the
// node's current mode. Leaving maintenance (To=active) is not a typed
// transition; it requires current capacity evidence through the capacity
// configuration.
type NodeMaintenanceTransition struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type NodeMaintenanceModeResult struct {
	NodeID    string    `json:"node_id"`
	Mode      string    `json:"mode"`
	Sequence  int64     `json:"sequence"`
	ChangedAt time.Time `json:"changed_at"`
	Replayed  bool      `json:"replayed"`
}

func nodeMode(maintenance, drainOnly bool) string {
	switch {
	case !maintenance:
		return NodeModeActive
	case drainOnly:
		return NodeModeDraining
	default:
		return NodeModeCordoned
	}
}

// ValidNodeMaintenanceTransition lists the typed transitions. Each either
// tightens placement or moves between the two no-placement modes.
func ValidNodeMaintenanceTransition(t NodeMaintenanceTransition) bool {
	switch t.From + ">" + t.To {
	case "active>draining", "active>cordoned", "draining>cordoned", "cordoned>draining":
		return true
	}
	return false
}

// SetNodeMaintenanceMode applies one typed maintenance transition. Only
// platform administrators may call it. Every applied transition is recorded
// with its actor, in node_maintenance_transitions and as a node.maintenance.set
// audit event; an exact retry of the latest transition replays it.
func (s *Store) SetNodeMaintenanceMode(ctx context.Context, actor, node string, t NodeMaintenanceTransition) (NodeMaintenanceModeResult, error) {
	var out NodeMaintenanceModeResult
	if !text(actor, 128) || !text(node, 128) || !ValidNodeMaintenanceTransition(t) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return out, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&out.NodeID); errors.Is(e, sql.ErrNoRows) {
		return out, ErrInvalid
	} else if e != nil {
		return out, e
	}
	var maintenance, drain bool
	if e = tx.QueryRowContext(ctx, `SELECT maintenance,drain_only FROM node_capacities WHERE node_id=$1 FOR UPDATE`, node).Scan(&maintenance, &drain); errors.Is(e, sql.ErrNoRows) {
		return out, &NodeMaintenanceRefusal{Reason: NodeCapacityUnset}
	} else if e != nil {
		return out, e
	}
	current := nodeMode(maintenance, drain)
	if current == t.To {
		var from, to, source string
		e = tx.QueryRowContext(ctx, `SELECT from_mode,to_mode,source,sequence,created_at FROM node_maintenance_transitions WHERE node_id=$1 ORDER BY sequence DESC LIMIT 1`, node).Scan(&from, &to, &source, &out.Sequence, &out.ChangedAt)
		if errors.Is(e, sql.ErrNoRows) || e == nil && (from != t.From || to != t.To || source != maintenanceSourceMode) {
			return NodeMaintenanceModeResult{}, ErrConflict
		} else if e != nil {
			return NodeMaintenanceModeResult{}, e
		}
		out.Mode, out.Replayed, out.ChangedAt = current, true, out.ChangedAt.UTC()
		return confirmedResult(out, tx.Commit())
	}
	if current != t.From {
		return NodeMaintenanceModeResult{}, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true,drain_only=$2 WHERE node_id=$1`, node, t.To == NodeModeDraining); e != nil {
		return NodeMaintenanceModeResult{}, e
	}
	if out.Sequence, out.ChangedAt, e = recordMaintenanceTransition(ctx, tx, node, t.From, t.To, maintenanceSourceMode, actor); e != nil {
		return NodeMaintenanceModeResult{}, e
	}
	out.Mode = t.To
	// SEC-07 (audit design §2.2): the transition is recorded with its
	// administrator as the last step of its transaction; an exact retry
	// replays above and records nothing.
	events, e := maintenanceUpgradeEvents(ctx, tx, node, t.From, t.To, audit.Admin(actor, "node.maintenance.set", audit.OutcomeSucceeded).Target("", node).With("from_mode", t.From, "to_mode", t.To, "sequence", out.Sequence))
	if e != nil {
		return NodeMaintenanceModeResult{}, e
	}
	if e = audit.RecordAndCommit(ctx, tx, events...); e != nil {
		return NodeMaintenanceModeResult{}, e
	}
	return out, nil
}

// recordMaintenanceTransition appends one mode change. Callers hold the node
// row lock, which serializes sequence allocation.
func recordMaintenanceTransition(ctx context.Context, tx *sql.Tx, node, from, to, source, actor string) (int64, time.Time, error) {
	var sequence int64
	var at time.Time
	e := tx.QueryRowContext(ctx, `INSERT INTO node_maintenance_transitions(node_id,sequence,from_mode,to_mode,source,actor_id) SELECT $1,COALESCE(max(sequence),0)+1,$2,$3,$4,$5 FROM node_maintenance_transitions WHERE node_id=$1 RETURNING sequence,created_at`, node, from, to, source, actor).Scan(&sequence, &at)
	return sequence, at.UTC(), e
}
