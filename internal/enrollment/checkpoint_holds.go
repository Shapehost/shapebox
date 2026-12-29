package enrollment

import (
	"context"
	"database/sql"
	"strings"
)

// CheckpointHoldKinds are the checkpoint hold kinds of admission accounting
// (machines.usageWhere) that only a node receipt releases (CKP-104): the
// checkpoint reservation, the source disk a cold recovery keeps, and the
// resume attempt copies a retry charged. The revoke gate counts all three;
// the revoked-node gauge (machines.RevokedNodeHoldKinds) uses the same
// queries for the first and the last.
var CheckpointHoldKinds = []string{"checkpoint", "cold_source", "resume_copy"}

// CheckpointHoldCount is the number of unreleased holds of one kind and their
// disk size.
type CheckpointHoldCount struct {
	Kind    string `json:"kind"`
	Count   int64  `json:"count"`
	DiskMiB int64  `json:"disk_mib"`
}

// CheckpointHoldQuery counts (count, disk MiB) the holds of one kind.
type CheckpointHoldQuery struct{ Kind, Query string }

// CheckpointHoldQueries returns one query per CheckpointHoldKinds entry, in
// that order, counting the unreleased holds whose node row (alias n) matches
// nodeWhere. nodeWhere is SQL written by this repository, never input.
//
// A resume attempt holds storage of its own only when it charged an
// additional copy (a retry): the first attempt's target copy is part of the
// checkpoint reservation, and no release row is ever written for it. The
// resume_copy query counts only attempts with additional_disk_mib>0, so a
// successful first resume is never a hold.
func CheckpointHoldQueries(nodeWhere string) []CheckpointHoldQuery {
	q := []CheckpointHoldQuery{
		{"checkpoint", `SELECT count(*),COALESCE(sum(r.disk_mib),0) FROM machine_checkpoint_reservations r JOIN nodes n ON n.id=r.node_id WHERE r.released_at IS NULL AND (NODE)`},
		{"cold_source", `SELECT count(*),COALESCE(sum(c.source_disk_mib),0) FROM (SELECT node_id,source_disk_mib FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL UNION ALL SELECT node_id,recovery_source_disk_mib FROM checkpoint_damage_fences WHERE recovery_operation_id IS NOT NULL) c JOIN nodes n ON n.id=c.node_id WHERE (NODE)`},
		{"resume_copy", `SELECT count(*),COALESCE(sum(a.additional_disk_mib),0) FROM checkpoint_resume_attempts a JOIN nodes n ON n.id=a.node_id WHERE a.additional_disk_mib>0 AND (NODE) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id=a.operation_id AND d.result IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id) AND NOT EXISTS(SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id=a.operation_id)`},
	}
	for i := range q {
		q[i].Query = strings.Replace(q[i].Query, "NODE", nodeWhere, 1)
	}
	return q
}

// nodeCheckpointHolds counts the node's unreleased checkpoint holds by kind.
// It takes no lock of its own. The caller holds the node row lock, and every
// admission that creates such a hold takes that lock before writing it:
// Suspend, ColdRecoverCheckpoint and AdmitCheckpointTransition through
// lockAdmissionNode, Resume through its node row lock and readiness. In READ
// COMMITTED each statement sees every admission that committed before the lock
// was granted, and an admission still waiting for it is refused as revoked once
// the revoke commits (machines, CKP-104 slices #898/#900).
func nodeCheckpointHolds(ctx context.Context, tx *sql.Tx, node string) ([]CheckpointHoldCount, error) {
	var out []CheckpointHoldCount
	for _, q := range CheckpointHoldQueries(`n.id=$1`) {
		c := CheckpointHoldCount{Kind: q.Kind}
		if e := tx.QueryRowContext(ctx, q.Query, node).Scan(&c.Count, &c.DiskMiB); e != nil {
			return nil, e
		}
		out = append(out, c)
	}
	return out, nil
}

// CheckpointHoldsError refuses a node revoke while the node still holds
// checkpoint storage (CKP-104, owner decision 2026-12-05). Every such hold is
// released only by a receipt the node delivers, and a revoked node delivers
// none, so the revoke would leak them. The administrator either settles them
// first (typed workload teardown) or repeats the revoke with
// RevokeRequest.AcceptCheckpointHoldLeak. It is an ErrConflict.
type CheckpointHoldsError struct {
	NodeID string
	Holds  []CheckpointHoldCount
}

func (e *CheckpointHoldsError) Error() string { return "node still holds checkpoint storage" }

// Is makes the refusal an ErrConflict for callers that only test for that.
func (e *CheckpointHoldsError) Is(target error) bool { return target == ErrConflict }

// Total is the number of holds of every kind and their disk size.
func (e *CheckpointHoldsError) Total() (count, diskMiB int64) {
	return totalHolds(e.Holds)
}

func totalHolds(holds []CheckpointHoldCount) (count, diskMiB int64) {
	for _, h := range holds {
		count += h.Count
		diskMiB += h.DiskMiB
	}
	return count, diskMiB
}

// Revoke-gate bases recorded in node_revoke_checkpoint_holds and node.revoke.
const (
	// HoldLeakAccepted: the administrator passed AcceptCheckpointHoldLeak.
	HoldLeakAccepted = "accepted"
	// HoldLeakCompromised: the revoke reason is compromised, which is never
	// delayed by the gate.
	HoldLeakCompromised = "compromised"
)

// RevokeRequest is the input of RevokeNode.
type RevokeRequest struct {
	// Reason is the optional audit.NodeRevokeReasons code.
	Reason string
	// AcceptCheckpointHoldLeak admits a revoke of a node that still holds
	// checkpoint storage; the holds stay charged and are recorded with the
	// revoke. Without it such a revoke is refused with CheckpointHoldsError,
	// unless Reason is compromised.
	AcceptCheckpointHoldLeak bool
}
