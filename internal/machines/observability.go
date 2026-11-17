package machines

import (
	"context"
	"database/sql"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Observability exposes only aggregate, tenant-free values: no project, user,
// machine or node identifiers, no request payloads, and bounded enum labels.

// OperationTypes is the closed set of operation actions exported as metric
// labels. Unknown actions collapse to "other" and admin.* actions to "admin".
var OperationTypes = []string{
	"machine.create", "machine.start", "machine.stop", "machine.delete", "machine.suspend", "machine.resume",
	"machine.restore", "machine.restore.abort", "machine.restore.publication",
	"machine.checkpoint-transition", "machine.checkpoint-transition-ambiguous", "machine.checkpoint-transition-ambiguous-disposal",
	"machine.checkpoint-transition-cleanup", "machine.checkpoint-transition-collect", "machine.checkpoint-transition-disposal",
	"machine.checkpoint-transition-predecessor-disposal", "machine.checkpoint-transition-terminal",
	"machine.checkpoint.abort", "machine.checkpoint.cancel", "machine.checkpoint.cold-dispose", "machine.checkpoint.cold-recover",
	"machine.checkpoint.cold-recover-contained", "machine.checkpoint.cold-recover-uncertain", "machine.checkpoint.collect",
	"machine.checkpoint.delete", "machine.checkpoint.ordinary-cleanup-repair", "machine.checkpoint.ordinary-disposal-repair",
	"machine.checkpoint.ordinary-resume-cleanup", "machine.checkpoint.ordinary-resume-dispose", "machine.checkpoint.ordinary-resume-recovery",
	"machine.checkpoint.ordinary-resume-recovery-repair", "machine.checkpoint.resume-dispose", "machine.checkpoint.resume-retire",
	"snapshot.create", "snapshot.delete", "snapshot.publish", "snapshot.publish.cancel",
}

// OperationStatuses mirrors the operations.status CHECK constraint.
var OperationStatuses = []string{"pending", "running", "succeeded", "failed", "canceled"}

// NodeStates mirrors the node_inventory view's derived state.
var NodeStates = []string{"Ready", "Validating", "Revoked"}

var operationTypeSet = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range OperationTypes {
		m[t] = true
	}
	return m
}()

// OperationType maps a stored action to a bounded label value.
func OperationType(action string) string {
	switch {
	case operationTypeSet[action]:
		return action
	case strings.HasPrefix(action, "admin."):
		return "admin"
	default:
		return "other"
	}
}

func boundedEnum(v string, allowed []string) string {
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return "other"
}

// OperationCount is a count of operations with one bounded type and status.
type OperationCount struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Count  int64  `json:"count"`
}

// NodeStateCount is a count of nodes in one bounded derived state.
type NodeStateCount struct {
	State string `json:"state"`
	Count int64  `json:"count"`
}

// Resources is an aggregate vCPU/memory/disk amount.
type Resources struct {
	VCPUs     int64 `json:"vcpus"`
	MemoryMiB int64 `json:"memory_mib"`
	DiskMiB   int64 `json:"disk_mib"`
}

// ObservabilityCounts is one consistent, cluster-wide aggregate snapshot.
type ObservabilityCounts struct {
	Operations       []OperationCount `json:"operations"`
	Nodes            []NodeStateCount `json:"nodes"`
	MaintenanceNodes int64            `json:"maintenance_nodes"`
	// Allocatable sums node_capacities of non-revoked nodes outside maintenance.
	Allocatable Resources `json:"allocatable"`
	// Reserved uses the same accounting as admission, summed over all nodes.
	Reserved                   Resources `json:"reserved"`
	ReservedMachines           int64     `json:"reserved_machines"`
	OutboxPending              int64     `json:"outbox_pending"`
	OutboxOldestPendingSeconds float64   `json:"outbox_oldest_pending_seconds"`
}

// ObservabilitySnapshot reads aggregate counts in one read-only repeatable-read
// transaction. Driver errors must not be surfaced verbatim by callers.
func (s *Store) ObservabilitySnapshot(ctx context.Context) (ObservabilityCounts, error) {
	var out ObservabilityCounts
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	ops := map[[2]string]int64{}
	rows, e := tx.QueryContext(ctx, `SELECT action,status,count(*) FROM operations GROUP BY action,status LIMIT 4096`)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var action, status string
		var n int64
		if e = rows.Scan(&action, &status, &n); e != nil {
			rows.Close()
			return out, e
		}
		ops[[2]string{OperationType(action), boundedEnum(status, OperationStatuses)}] += n
	}
	if e = rows.Close(); e != nil {
		return out, e
	}
	if e = rows.Err(); e != nil {
		return out, e
	}
	for k, n := range ops {
		out.Operations = append(out.Operations, OperationCount{Type: k[0], Status: k[1], Count: n})
	}
	sort.Slice(out.Operations, func(i, j int) bool {
		a, b := out.Operations[i], out.Operations[j]
		return a.Type < b.Type || (a.Type == b.Type && a.Status < b.Status)
	})
	states := map[string]int64{}
	rows, e = tx.QueryContext(ctx, `SELECT state,count(*) FROM node_inventory GROUP BY state LIMIT 64`)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var state string
		var n int64
		if e = rows.Scan(&state, &n); e != nil {
			rows.Close()
			return out, e
		}
		states[boundedEnum(state, NodeStates)] += n
	}
	if e = rows.Close(); e != nil {
		return out, e
	}
	if e = rows.Err(); e != nil {
		return out, e
	}
	for _, st := range append(append([]string(nil), NodeStates...), "other") {
		if n, ok := states[st]; ok || st != "other" {
			out.Nodes = append(out.Nodes, NodeStateCount{State: st, Count: n})
		}
	}
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE c.maintenance),
 COALESCE(sum(c.vcpus) FILTER (WHERE NOT c.maintenance),0),
 COALESCE(sum(c.memory_mib) FILTER (WHERE NOT c.maintenance),0),
 COALESCE(sum(c.disk_mib) FILTER (WHERE NOT c.maintenance),0)
 FROM node_capacities c JOIN nodes n ON n.id=c.node_id WHERE n.state<>'Revoked' AND n.revoked_at IS NULL`).Scan(&out.MaintenanceNodes, &out.Allocatable.VCPUs, &out.Allocatable.MemoryMiB, &out.Allocatable.DiskMiB); e != nil {
		return out, e
	}
	reserved, e := usageWhere(ctx, tx, `TRUE`)
	if e != nil {
		return out, e
	}
	out.Reserved = Resources{VCPUs: reserved.VCPUs, MemoryMiB: reserved.MemoryMiB, DiskMiB: reserved.DiskMiB}
	out.ReservedMachines = reserved.Machines
	if e = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(EXTRACT(EPOCH FROM clock_timestamp()-min(created_at)),0)::float8 FROM outbox_events WHERE delivered_at IS NULL`).Scan(&out.OutboxPending, &out.OutboxOldestPendingSeconds); e != nil {
		return out, e
	}
	return out, tx.Commit()
}

// OperationSummary is a tenant-free view of one operation: no project,
// idempotency key, desired/observed state or request digest.
type OperationSummary struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Status    string    `json:"status"`
	Revision  int64     `json:"revision"`
	CreatedAt time.Time `json:"created_at"`
}

var opaqueOperationID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// RecentOperations returns at most limit (1..200) newest operation summaries.
// Identifiers that are not opaque 32-hex values are withheld.
func (s *Store) RecentOperations(ctx context.Context, limit int) ([]OperationSummary, error) {
	if limit < 1 || limit > 200 {
		return nil, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(ctx, `SELECT id,action,status,revision,created_at FROM operations ORDER BY created_at DESC,id DESC LIMIT $1`, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []OperationSummary{}
	for rows.Next() {
		var o OperationSummary
		var action string
		if e = rows.Scan(&o.ID, &action, &o.Status, &o.Revision, &o.CreatedAt); e != nil {
			return nil, e
		}
		if !opaqueOperationID.MatchString(o.ID) {
			o.ID = ""
		}
		o.Type = OperationType(action)
		o.Status = boundedEnum(o.Status, OperationStatuses)
		o.CreatedAt = o.CreatedAt.UTC()
		out = append(out, o)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return out, tx.Commit()
}
