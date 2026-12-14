package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// vmmExitPruneBatch bounds the stale rows of machine_vmm_exits each accepted
// report deletes (migration 0077).
const vmmExitPruneBatch = 64

// VMMExitReport is a node's report that the helper found the owned
// Firecracker process of one of its machines' current incarnation gone
// (INS-40). Class is the helper's fixed hostruntime VMM exit class
// (INS-04/INS-39), decoded from the optional X-Shapebox-VMM-Exit header
// of the helper's 409 lookup answer; nothing else from the host or the guest
// is carried.
//
// It is evidence only. Recording it changes no machine, operation,
// reservation or capacity state, starts nothing and releases nothing: the
// machine keeps its observed state and every reservation until the existing
// stop, delete or recovery flows prove the runtime gone.
type VMMExitReport struct {
	Version       int    `json:"version"`
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
	Class         string `json:"class"`
}

// Valid checks the report's shape before any identity or database work.
func (r VMMExitReport) Valid() bool {
	return r.Version == 1 && commandID.MatchString(r.OperationID) && commandHash.MatchString(r.CommandSHA256) && hostruntime.ValidVMMExitClass(r.Class)
}

// MachineVMMExit is the recorded exit class of a machine's current
// incarnation, as the tenant and operators see it in Machine.VMMExit.
type MachineVMMExit struct {
	Class      string    `json:"class"`
	ReportedAt time.Time `json:"reported_at"`
}

// RecordVMMExit stores the latest VMM exit class the authenticated node
// reports for the current incarnation of one of its own machines.
//
// Binding: the operation must be a lifecycle command the node was assigned
// (loadCommand, filtered by the node), with this command digest and the
// node's receipt, and still be its machine's current operation. Another
// node naming the machine, or an unknown operation, gets the same
// ErrUnauthorized from loadCommand before any lock is taken (SEC-05/SEC-63).
// A deleted or reboot-fenced machine refuses with ErrConflict.
//
// A report with the recorded class is a replay (true, no write); another
// class replaces it (a later lookup can classify more precisely, for example
// once the process is reaped). Every accepted report first deletes a bounded
// batch of rows whose incarnation is no longer current.
func (s *Store) RecordVMMExit(ctx context.Context, leaf *x509.Certificate, input VMMExitReport) (bool, error) {
	if !input.Valid() {
		return false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return false, e
	}
	// Unlocked ownership check first: loadCommand reads the node's own
	// incarnation, so a foreign or unknown operation is refused here before
	// the identity lock below and before any machine row lock.
	c, e := loadCommand(ctx, tx, node, input.OperationID)
	if e != nil {
		return false, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return false, e
	}
	if c.SHA256() != input.CommandSHA256 {
		return false, ErrConflict
	}
	var acknowledged bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_command_receipts WHERE operation_id=$1 AND assignment_id=$2 AND node_id=$3 AND command_sha256=$4)`, c.OperationID, c.AssignmentID, node, c.SHA256()).Scan(&acknowledged); e != nil {
		return false, e
	}
	if !acknowledged {
		return false, ErrConflict
	}
	var current, observed string
	// FOR SHARE orders the report against a stop, delete or new incarnation
	// of the machine; it never blocks another report.
	e = tx.QueryRowContext(ctx, `SELECT current_operation_id,observed_state FROM machines WHERE id=$1 AND node_id=$2 FOR SHARE`, c.MachineID, node).Scan(&current, &observed)
	if errors.Is(e, sql.ErrNoRows) {
		return false, ErrConflict
	}
	if e != nil {
		return false, e
	}
	if current != c.OperationID || observed == "deleted" {
		return false, ErrConflict
	}
	if e = rebootUnfenced(ctx, tx, c.MachineID); e != nil {
		return false, e
	}
	// Retention: drop a bounded batch of rows whose incarnation is no longer
	// its machine's current one, or whose machine is deleted. SKIP LOCKED
	// keeps concurrent reports from waiting on each other's batch.
	if _, e = tx.ExecContext(ctx, `DELETE FROM machine_vmm_exits WHERE operation_id IN (SELECT x.operation_id FROM machine_vmm_exits x JOIN machines m ON m.id=x.machine_id WHERE m.current_operation_id<>x.operation_id OR m.observed_state='deleted' ORDER BY x.recorded_at,x.operation_id LIMIT $1 FOR UPDATE OF x SKIP LOCKED)`, vmmExitPruneBatch); e != nil {
		return false, e
	}
	var old string
	e = tx.QueryRowContext(ctx, `SELECT class FROM machine_vmm_exits WHERE operation_id=$1 FOR UPDATE`, c.OperationID).Scan(&old)
	if e == nil && old == input.Class {
		return confirmedResult(true, tx.Commit())
	}
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_vmm_exits(operation_id,machine_id,node_id,class) VALUES($1,$2,$3,$4) ON CONFLICT(operation_id) DO UPDATE SET class=EXCLUDED.class,recorded_at=clock_timestamp()`, c.OperationID, c.MachineID, node, input.Class); e != nil {
		return false, e
	}
	return false, tx.Commit()
}
