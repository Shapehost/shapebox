package machines

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hoststack"
	"github.com/shapehost/shapebox/internal/securityepoch"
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
	"snapshot.publication.delete", "snapshot.publication.delete.revoke", "snapshot.publication.collection.reassign",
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

// RetentionTables are the tables that grow without bound and that nothing
// prunes yet (OPS-12, OPS-14): the outbox, and the runtime observations that
// grow at least as fast (docs/design/outbox-retention.md F9b). The order
// matches tableSizeQuery.
var RetentionTables = []string{"outbox_events", "machine_runtime_observations"}

// tableSizeQuery reads only the catalog and the statistics views, so its
// cost does not grow with the tables. The names are fixed identifiers.
const tableSizeQuery = `SELECT t.name,pg_total_relation_size(c.oid),c.reltuples::float8,
 EXTRACT(EPOCH FROM clock_timestamp()-GREATEST(s.last_analyze,s.last_autoanalyze))::float8
 FROM unnest(ARRAY['outbox_events','machine_runtime_observations']) WITH ORDINALITY AS t(name,ord)
 JOIN pg_class c ON c.oid=to_regclass(t.name)
 LEFT JOIN pg_stat_user_tables s ON s.relid=c.oid ORDER BY t.ord`

// TableSize is one table's size as the catalog reports it.
type TableSize struct {
	Table string `json:"table"`
	// Bytes is pg_total_relation_size: heap, indexes and TOAST.
	Bytes int64 `json:"bytes"`
	// RowsEstimated is the planner estimate pg_class.reltuples; nil before
	// the first VACUUM or ANALYZE.
	RowsEstimated *float64 `json:"rows_estimated,omitempty"`
	// StatsAgeSeconds is the time since the last ANALYZE or autoanalyze, so
	// the age of RowsEstimated; nil when the table was never analyzed.
	StatsAgeSeconds *float64 `json:"stats_age_seconds,omitempty"`
}

func observeTableSizes(ctx context.Context, tx *sql.Tx) ([]TableSize, error) {
	rows, e := tx.QueryContext(ctx, tableSizeQuery)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([]TableSize, 0, len(RetentionTables))
	for rows.Next() {
		var t TableSize
		var tuples, age sql.NullFloat64
		if e = rows.Scan(&t.Table, &t.Bytes, &tuples, &age); e != nil {
			return nil, e
		}
		t.Table = boundedEnum(t.Table, RetentionTables)
		// reltuples is -1 until the table is first vacuumed or analyzed.
		if tuples.Valid && tuples.Float64 >= 0 {
			v := tuples.Float64
			t.RowsEstimated = &v
		}
		if age.Valid {
			v := age.Float64
			t.StatsAgeSeconds = &v
		}
		out = append(out, t)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	if len(out) != len(RetentionTables) {
		return nil, fmt.Errorf("table size snapshot found %d of %d tables", len(out), len(RetentionTables))
	}
	return out, nil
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
	// Machines counts machines by bounded observed state.
	Machines []StateCount `json:"machines"`
	// Checkpoints counts managed checkpoints by bounded state.
	Checkpoints []StateCount `json:"checkpoints"`
	// Snapshots counts disk snapshots by bounded state.
	Snapshots []StateCount `json:"snapshots"`
	// Holds counts unreleased storage/compute holds by kind (leak detection).
	Holds []HoldCount `json:"holds"`
	// Sessions counts unexpired, unrevoked interactive sessions by kind.
	Sessions []StateCount `json:"sessions"`
	// PublicationTombstonesStranded counts live, uncollected tombstones past
	// grace that the collection hand-out will not give their collector, by
	// derived reason (PublicationStrandedReasons).
	PublicationTombstonesStranded []StateCount `json:"publication_tombstones_stranded"`
	// PublicationCancellationsRefused counts canceling publications whose
	// node refused to journal the cancellation, by typed reason.
	PublicationCancellationsRefused []StateCount `json:"publication_cancellations_refused"`
	// PublicationCredentialRotationDue counts credential holder rows of
	// revoked nodes not recorded as rotated (SNP-06/SNP-13 S5). Report only.
	PublicationCredentialRotationDue int64 `json:"publication_credential_rotation_due"`
	// PublicationRestoreTerminalFailuresRecent counts publication restores
	// that became terminal (SNP-56 (a)) within ResumeFailureRecentWindow, by
	// terminal class (PublicationRestoreTerminalClasses).
	PublicationRestoreTerminalFailuresRecent []StateCount `json:"publication_restore_terminal_failures_recent"`
	// PublicationRestoreTerminalUnreleased counts terminal restores whose
	// abort is neither released nor superseded, and the age of the oldest
	// one from its terminal report (0 if none): the automatic release is
	// waiting on the node.
	PublicationRestoreTerminalUnreleased              int64   `json:"publication_restore_terminal_unreleased"`
	PublicationRestoreTerminalUnreleasedOldestSeconds float64 `json:"publication_restore_terminal_unreleased_oldest_seconds"`

	// The fields below feed the alerting minimum (OPS-04). They are aggregate
	// over all nodes and never carry a node, machine or project identifier.

	// NodesHeartbeatStale counts non-revoked nodes whose last heartbeat is
	// missing, in the future or at least NodeHeartbeatStaleAfter old.
	NodesHeartbeatStale int64 `json:"nodes_heartbeat_stale"`
	// NodesCertificateMinRemainingSeconds is the smallest certificate
	// remaining lifetime over non-revoked nodes (negative when one has
	// expired); nil when there is no such node.
	NodesCertificateMinRemainingSeconds *float64 `json:"nodes_certificate_min_remaining_seconds,omitempty"`
	// NodesHostStack counts non-revoked nodes by the reported CKP-22 host-stack
	// guard state (HostStackStates); nodes that report none are not counted.
	// A stored value that no longer parses counts as unverified, as the
	// resume guard treats it.
	NodesHostStack []StateCount `json:"nodes_host_stack"`
	// CheckpointResumeFailuresRecent counts typed resume failure causes
	// (CKP-12) recorded within ResumeFailureRecentWindow, by cause class.
	CheckpointResumeFailuresRecent []StateCount `json:"checkpoint_resume_failures_recent"`
	// CheckpointResumeRetirementsPending counts admitted resume retirements
	// that are not settled, neither completed (result) nor refused (refusal,
	// migration 0075), and the age of the oldest one (0 if none) (CKP-103).
	CheckpointResumeRetirementsPending             int64   `json:"checkpoint_resume_retirements_pending"`
	CheckpointResumeRetirementOldestPendingSeconds float64 `json:"checkpoint_resume_retirement_oldest_pending_seconds"`
	// CheckpointSuspendingOldestSeconds is the age of the oldest checkpoint
	// still 'suspending', from its admission (0 if none),
	// and CheckpointSuspendFailuresRecorded counts 'suspending' checkpoints
	// with a recorded typed suspend failure (CKP-105 follow-up S1). A suspend
	// grant lasts at most 30 s, so a suspend older than minutes is stuck.
	CheckpointSuspendingOldestSeconds float64 `json:"checkpoint_suspending_oldest_seconds"`
	CheckpointSuspendFailuresRecorded int64   `json:"checkpoint_suspend_failures_recorded"`
	// HoldsRevokedNode counts unreleased checkpoint holds on revoked nodes
	// (CKP-104), by RevokedNodeHoldKinds; no receipt can release them.
	HoldsRevokedNode []HoldCount `json:"holds_revoked_node"`
	// DatabaseReadOnly reports that the snapshot's PostgreSQL session would
	// refuse every mutation: the server is in recovery or the session
	// default is default_transaction_read_only=on (the /readyz condition of
	// OPS-07). The snapshot transaction itself is read-only, so it keeps
	// succeeding against such a database and staleness cannot show it.
	DatabaseReadOnly bool `json:"database_read_only"`
	// ReleaseSecurityFloor is the control plane's release security floor
	// (migration 0083, REL-05 A3).
	ReleaseSecurityFloor int64 `json:"release_security_floor"`
	// NodesSecurityEpoch counts non-revoked nodes by their reported security epoch
	// against ReleaseSecurityFloor (SecurityEpochStates). A node that reports no
	// epoch (a REV_S3-era agent) or a report that no longer parses is unknown.
	NodesSecurityEpoch []StateCount `json:"nodes_security_epoch"`
	// Tables reports the catalog size of the RetentionTables, in that order
	// (OPS-12, docs/design/outbox-retention.md §4.1).
	Tables []TableSize `json:"tables"`
}

// SecurityEpochStates is the closed set of NodesSecurityEpoch states.
var SecurityEpochStates = []string{"at_or_above_floor", "below_floor", "unknown"}

// NodesBelowSecurityFloor counts the nodes that a floor check would refuse: those
// below the floor, and, once the floor is 1 or more, those with an unknown epoch
// (design §3.6: an unknown epoch counts as 0).
func (c ObservabilityCounts) NodesBelowSecurityFloor() int64 {
	var n int64
	for _, s := range c.NodesSecurityEpoch {
		if s.State == "below_floor" || (s.State == "unknown" && c.ReleaseSecurityFloor >= 1) {
			n += s.Count
		}
	}
	return n
}

// NodeHeartbeatStaleAfter mirrors the heartbeat bound of the node_inventory
// view: a non-revoked node silent this long is no longer Ready.
const NodeHeartbeatStaleAfter = 2 * time.Minute

// ResumeFailureRecentWindow bounds CheckpointResumeFailuresRecent.
const ResumeFailureRecentWindow = time.Hour

// HostStackStates is the closed set of CKP-22 guard states (hoststack.State*).
var HostStackStates = []string{hoststack.StateUnbaselined, hoststack.StateSanctioned, hoststack.StateChanged, hoststack.StateUnverified}

// ResumeFailureClasses is the closed set of hostruntime.FailureCause classes
// exported as labels; any other value collapses to "other".
var ResumeFailureClasses = []string{"unknown", "deadline_exceeded", "canceled", "recovery_required", "busy", "profile_conflict", "invalid", "not_found", "permission", "invalid_result"}

// RevokedNodeHoldKinds are the hold kinds counted on revoked nodes: the
// checkpoint reservation and the resume attempt copies (CKP-104).
var RevokedNodeHoldKinds = []string{"checkpoint", "resume_copy"}

// StateCount is a count of objects in one bounded state or kind.
type StateCount struct {
	State string `json:"state"`
	Count int64  `json:"count"`
}

// HoldCount is a count of unreleased holds of one kind and their disk size.
type HoldCount struct {
	Kind    string `json:"kind"`
	Count   int64  `json:"count"`
	DiskMiB int64  `json:"disk_mib"`
}

// MachineStates mirrors machines_observed_state_check.
var MachineStates = []string{"pending", "running", "stopped", "deleted", "suspended", "resuming", "recovery_required", "resume_refused", "cold_disposed", "cold_target_recovered", "cold_contained_recovered", "reboot_fenced", "reboot_retired", "checkpoint_damaged", "checkpoint_lost", "awaiting_operator_disposal"}

// CheckpointStates mirrors the machine_checkpoints.state CHECK constraint
// (migration 0096).
var CheckpointStates = []string{"discovering", "suspending", "suspended", "resuming", "running", "retired", "cleaning", "aborting", "aborted", "collecting", "resume_retiring", "resume_retryable", "transitioning", "transition_running", "transition_terminal", "transition_cleaning", "resume_recovering", "suspend_recovery_required", "damage_fencing", "damage_fenced", "suspend_disposed", "suspend_aborting", "suspend_aborted"}

// SnapshotStates mirrors the disk_snapshots.state CHECK constraint.
var SnapshotStates = []string{"capturing", "ready", "deleting", "deleted"}

// HoldKinds is the closed set of hold kinds; it follows admission accounting
// (usageWhere) table by table.
var HoldKinds = []string{"machine", "snapshot", "publication_staging", "restore_staging", "checkpoint", "cold_source", "resume_copy"}

// SessionKinds is the closed set of interactive session kinds counted.
var SessionKinds = []string{"desktop", "preview", "file_transfer"}

var holdQueries = []struct{ kind, query string }{
	{"machine", `SELECT count(*),COALESCE(sum(disk_mib) FILTER (WHERE disk_released_at IS NULL),0) FROM machine_reservations WHERE released_at IS NULL`},
	{"snapshot", `SELECT count(*),COALESCE(sum(disk_mib),0) FROM snapshot_reservations WHERE released_at IS NULL`},
	{"publication_staging", `SELECT count(*),COALESCE(sum(staging_mib),0) FROM snapshot_publication_reservations WHERE staging_released_at IS NULL`},
	{"restore_staging", `SELECT count(*),COALESCE(sum(staging_mib),0) FROM publication_restore_references WHERE released_at IS NULL`},
	{"checkpoint", `SELECT count(*),COALESCE(sum(disk_mib),0) FROM machine_checkpoint_reservations WHERE released_at IS NULL`},
	{"cold_source", `SELECT count(*),COALESCE(sum(source_disk_mib),0) FROM (SELECT source_disk_mib FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL UNION ALL SELECT recovery_source_disk_mib FROM checkpoint_damage_fences WHERE recovery_operation_id IS NOT NULL) cold`},
	{"resume_copy", `SELECT count(*),COALESCE(sum(additional_disk_mib),0) FROM checkpoint_resume_attempts a WHERE a.additional_disk_mib>0 AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id=a.operation_id AND d.result IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id) AND NOT EXISTS(SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id=a.operation_id)`},
}

func countStates(ctx context.Context, tx *sql.Tx, query string, allowed []string) ([]StateCount, error) {
	rows, e := tx.QueryContext(ctx, query)
	if e != nil {
		return nil, e
	}
	counts := map[string]int64{}
	for rows.Next() {
		var state string
		var n int64
		if e = rows.Scan(&state, &n); e != nil {
			rows.Close()
			return nil, e
		}
		counts[boundedEnum(state, allowed)] += n
	}
	if e = rows.Close(); e != nil {
		return nil, e
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	out := make([]StateCount, 0, len(allowed)+1)
	for _, st := range allowed {
		out = append(out, StateCount{State: st, Count: counts[st]})
	}
	if n, ok := counts["other"]; ok {
		out = append(out, StateCount{State: "other", Count: n})
	}
	return out, nil
}

// OperationClasses is the closed, coarse set of operation classes used for
// per-step latency labels (the full OperationTypes set would multiply the
// histogram series count beyond the registry budget).
var OperationClasses = []string{"create", "start", "stop", "delete", "suspend", "resume", "restore", "checkpoint_transition", "checkpoint_maintenance", "snapshot_create", "snapshot_delete", "publication", "admin", "other"}

// OperationClass maps a stored action to a bounded class.
func OperationClass(action string) string {
	switch {
	case action == "machine.create":
		return "create"
	case action == "machine.start":
		return "start"
	case action == "machine.stop":
		return "stop"
	case action == "machine.delete":
		return "delete"
	case action == "machine.suspend":
		return "suspend"
	case action == "machine.resume":
		return "resume"
	case action == "machine.restore" || strings.HasPrefix(action, "machine.restore."):
		return "restore"
	case strings.HasPrefix(action, "machine.checkpoint-transition"):
		return "checkpoint_transition"
	case strings.HasPrefix(action, "machine.checkpoint."):
		return "checkpoint_maintenance"
	case action == "snapshot.create":
		return "snapshot_create"
	case action == "snapshot.delete":
		return "snapshot_delete"
	case strings.HasPrefix(action, "snapshot.publish"), strings.HasPrefix(action, "snapshot.publication."):
		return "publication"
	case strings.HasPrefix(action, "admin."):
		return "admin"
	}
	return "other"
}

// Operation steps derived from operation_transitions. "queue" is pending →
// running, "progress" is running → running (a further observation), "execute"
// is running → terminal, "direct" is pending → terminal and "total" is
// admission → terminal.
var OperationSteps = []string{"queue", "progress", "execute", "direct", "total"}

// OperationStepOutcomes are the transition target statuses.
var OperationStepOutcomes = []string{"running", "succeeded", "failed", "canceled"}

// StepSample is one tenant-free operation step duration.
type StepSample struct {
	Class   string
	Step    string
	Outcome string
	Seconds float64
}

// StepCursor orders operation_transitions rows already observed. It is
// process-local state and is never exported.
type StepCursor struct {
	At        time.Time
	Operation string
	Key       string
}

// StepSettle delays observation of new transitions so rows committed slightly
// out of created_at order are not skipped. A transaction open longer than
// this can still be missed; step histograms are approximate by design.
const StepSettle = 10 * time.Second

// One cutoff per statement lets PostgreSQL use both bounds of the cursor
// index. A volatile clock_timestamp() here scans and filters the entire
// unsettled tail even when there are no eligible transitions.
const operationStepSamplesSQL = `SELECT t.created_at,t.operation_id,t.transition_key,o.action,t.target_status,COALESCE(p.target_status,'pending'),
 EXTRACT(EPOCH FROM t.created_at-COALESCE(p.created_at,o.created_at))::float8,EXTRACT(EPOCH FROM t.created_at-o.created_at)::float8
 FROM operation_transitions t JOIN operations o ON o.id=t.operation_id
 LEFT JOIN operation_transitions p ON p.operation_id=t.operation_id AND p.resulting_revision=t.expected_revision
 WHERE (t.created_at,t.operation_id,t.transition_key)>($1,$2,$3) AND t.created_at<=statement_timestamp()-make_interval(secs=>$4)
 ORDER BY t.created_at,t.operation_id,t.transition_key LIMIT $5`

// OperationStepSamples returns step durations for transitions created after
// cursor (at most limit, 1..4096) and the advanced cursor. A zero cursor is
// initialised to the current settled time without returning samples, so a
// restart never replays history into histograms. It runs in its own
// read-only transaction; driver errors must not be surfaced verbatim.
func (s *Store) OperationStepSamples(ctx context.Context, cursor StepCursor, limit int) ([]StepSample, StepCursor, error) {
	if limit < 1 || limit > 4096 {
		return nil, cursor, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		return nil, cursor, e
	}
	defer tx.Rollback()
	if cursor.At.IsZero() {
		var at time.Time
		if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()-make_interval(secs=>$1)`, StepSettle.Seconds()).Scan(&at); e != nil {
			return nil, cursor, e
		}
		if e = tx.Commit(); e != nil {
			return nil, cursor, e
		}
		return nil, StepCursor{At: at}, nil
	}
	rows, e := tx.QueryContext(ctx, operationStepSamplesSQL, cursor.At, cursor.Operation, cursor.Key, StepSettle.Seconds(), limit)
	if e != nil {
		return nil, cursor, e
	}
	defer rows.Close()
	var out []StepSample
	next := cursor
	for rows.Next() {
		var action, target, from string
		var step, total float64
		if e = rows.Scan(&next.At, &next.Operation, &next.Key, &action, &target, &from, &step, &total); e != nil {
			return nil, cursor, e
		}
		class := OperationClass(action)
		outcome := boundedEnum(target, OperationStepOutcomes)
		if outcome == "other" {
			continue
		}
		terminal := outcome != "running"
		name := "progress"
		switch {
		case from == "pending" && !terminal:
			name = "queue"
		case from == "pending" && terminal:
			name = "direct"
		case terminal:
			name = "execute"
		}
		if step >= 0 {
			out = append(out, StepSample{Class: class, Step: name, Outcome: outcome, Seconds: step})
		}
		if terminal && total >= 0 {
			out = append(out, StepSample{Class: class, Step: "total", Outcome: outcome, Seconds: total})
		}
	}
	if e = rows.Err(); e != nil {
		return nil, cursor, e
	}
	if e = rows.Close(); e != nil {
		return nil, cursor, e
	}
	if e = tx.Commit(); e != nil {
		return nil, cursor, e
	}
	return out, next, nil
}

// ObservabilitySnapshot reads aggregate counts in one read-only repeatable-read
// transaction. Driver errors must not be surfaced verbatim by callers.
func (s *Store) ObservabilitySnapshot(ctx context.Context) (ObservabilityCounts, error) {
	var out ObservabilityCounts
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		return ObservabilityCounts{}, e
	}
	defer tx.Rollback()
	ops := map[[2]string]int64{}
	rows, e := tx.QueryContext(ctx, `SELECT action,status,count(*) FROM operations GROUP BY action,status LIMIT 4096`)
	if e != nil {
		return ObservabilityCounts{}, e
	}
	for rows.Next() {
		var action, status string
		var n int64
		if e = rows.Scan(&action, &status, &n); e != nil {
			rows.Close()
			return ObservabilityCounts{}, e
		}
		ops[[2]string{OperationType(action), boundedEnum(status, OperationStatuses)}] += n
	}
	if e = rows.Close(); e != nil {
		return ObservabilityCounts{}, e
	}
	if e = rows.Err(); e != nil {
		return ObservabilityCounts{}, e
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
		return ObservabilityCounts{}, e
	}
	for rows.Next() {
		var state string
		var n int64
		if e = rows.Scan(&state, &n); e != nil {
			rows.Close()
			return ObservabilityCounts{}, e
		}
		states[boundedEnum(state, NodeStates)] += n
	}
	if e = rows.Close(); e != nil {
		return ObservabilityCounts{}, e
	}
	if e = rows.Err(); e != nil {
		return ObservabilityCounts{}, e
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
		return ObservabilityCounts{}, e
	}
	reserved, e := usageWhere(ctx, tx, `TRUE`)
	if e != nil {
		return ObservabilityCounts{}, e
	}
	out.Reserved = Resources{VCPUs: reserved.VCPUs, MemoryMiB: reserved.MemoryMiB, DiskMiB: reserved.DiskMiB}
	out.ReservedMachines = reserved.Machines
	if e = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(EXTRACT(EPOCH FROM clock_timestamp()-min(created_at)),0)::float8 FROM outbox_events WHERE delivered_at IS NULL`).Scan(&out.OutboxPending, &out.OutboxOldestPendingSeconds); e != nil {
		return ObservabilityCounts{}, e
	}
	if out.Machines, e = countStates(ctx, tx, `SELECT observed_state,count(*) FROM machines GROUP BY observed_state LIMIT 64`, MachineStates); e != nil {
		return ObservabilityCounts{}, e
	}
	if out.Checkpoints, e = countStates(ctx, tx, `SELECT state,count(*) FROM machine_checkpoints GROUP BY state LIMIT 64`, CheckpointStates); e != nil {
		return ObservabilityCounts{}, e
	}
	if out.Snapshots, e = countStates(ctx, tx, `SELECT state,count(*) FROM disk_snapshots GROUP BY state LIMIT 64`, SnapshotStates); e != nil {
		return ObservabilityCounts{}, e
	}
	for _, h := range holdQueries {
		c := HoldCount{Kind: h.kind}
		if e = tx.QueryRowContext(ctx, h.query).Scan(&c.Count, &c.DiskMiB); e != nil {
			return ObservabilityCounts{}, e
		}
		out.Holds = append(out.Holds, c)
	}
	if out.Sessions, e = countStates(ctx, tx, `SELECT 'desktop',count(*) FROM desktop_sessions WHERE revoked_at IS NULL AND expires_at>clock_timestamp()
 UNION ALL SELECT 'preview',count(*) FROM preview_routes WHERE revoked_at IS NULL AND expires_at>clock_timestamp()
 UNION ALL SELECT 'file_transfer',count(*) FROM file_transfers WHERE attachment_expires_at>clock_timestamp()`, SessionKinds); e != nil {
		return ObservabilityCounts{}, e
	}
	if out.PublicationTombstonesStranded, e = countStates(ctx, tx, `SELECT reason,count(*) FROM (SELECT `+s.strandedReasonSQL()+` AS reason FROM snapshot_publication_tombstones t`+tombstoneStrandedJoinSQL+` WHERE t.revoked_at IS NULL AND t.collected_at IS NULL) s WHERE reason IS NOT NULL GROUP BY reason LIMIT 64`, PublicationStrandedReasons); e != nil {
		return ObservabilityCounts{}, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_credential_holders h JOIN nodes n ON n.id=h.node_id WHERE `+rotationDueSQL).Scan(&out.PublicationCredentialRotationDue); e != nil {
		return ObservabilityCounts{}, e
	}
	if out.PublicationRestoreTerminalFailuresRecent, e = countStates(ctx, tx, `SELECT terminal_class,count(*) FROM publication_restore_failures WHERE terminal_at>clock_timestamp()-make_interval(secs=>`+strconv.Itoa(int(ResumeFailureRecentWindow.Seconds()))+`) GROUP BY 1 LIMIT 64`, PublicationRestoreTerminalClasses); e != nil {
		return ObservabilityCounts{}, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(EXTRACT(EPOCH FROM clock_timestamp()-min(f.terminal_at)),0)::float8 FROM publication_restore_failures f JOIN publication_restore_aborts a ON a.operation_id=f.operation_id AND a.abort_operation_id=f.abort_operation_id WHERE f.terminal_at IS NOT NULL AND a.released_at IS NULL AND a.superseded_at IS NULL`).Scan(&out.PublicationRestoreTerminalUnreleased, &out.PublicationRestoreTerminalUnreleasedOldestSeconds); e != nil {
		return ObservabilityCounts{}, e
	}
	if out.PublicationCancellationsRefused, e = countStates(ctx, tx, `SELECT r.reason,count(*) FROM snapshot_publication_cancellation_refusals r JOIN snapshot_publications p ON p.id=r.publication_id AND p.state='canceling' AND p.cancel_operation_id=r.cancel_operation_id JOIN snapshot_publication_cancellations c ON c.publication_id=r.publication_id AND c.drained_completion IS NULL GROUP BY r.reason LIMIT 64`, PublicationCancellationRefusalReasons); e != nil {
		return ObservabilityCounts{}, e
	}
	if e = observeNodeHealth(ctx, tx, &out); e != nil {
		return ObservabilityCounts{}, e
	}
	if out.Tables, e = observeTableSizes(ctx, tx); e != nil {
		return ObservabilityCounts{}, e
	}
	return confirmedResult(out, tx.Commit())
}

// revokedNodeHoldQueries count RevokedNodeHoldKinds on revoked nodes with the
// queries of the node-revoke gate (enrollment.CheckpointHoldQueries), so the
// gauge and the gate cannot drift. Only attempts with additional_disk_mib>0
// count as resume_copy: a first resume's target copy is part of the
// checkpoint reservation and never gets a release row.
var revokedNodeHoldQueries = func() []enrollment.CheckpointHoldQuery {
	var out []enrollment.CheckpointHoldQuery
	for _, q := range enrollment.CheckpointHoldQueries(`n.state='Revoked' OR n.revoked_at IS NOT NULL`) {
		if slices.Contains(RevokedNodeHoldKinds, q.Kind) {
			out = append(out, q)
		}
	}
	return out
}()

// observeNodeHealth reads the alerting-minimum aggregates (OPS-04) inside the
// snapshot transaction. Every value is a count, a sum or an age.
func observeNodeHealth(ctx context.Context, tx *sql.Tx, out *ObservabilityCounts) error {
	var minRemaining sql.NullFloat64
	if e := tx.QueryRowContext(ctx, `WITH sampled AS MATERIALIZED (SELECT clock_timestamp() AS checked_at)
 SELECT count(*) FILTER (WHERE last_heartbeat_at IS NULL
 OR last_heartbeat_at>sampled.checked_at
 OR last_heartbeat_at<=sampled.checked_at-make_interval(secs=>$1)),
 min(EXTRACT(EPOCH FROM cert_not_after-sampled.checked_at))::float8
 FROM nodes CROSS JOIN sampled WHERE state<>'Revoked' AND revoked_at IS NULL`, NodeHeartbeatStaleAfter.Seconds()).Scan(&out.NodesHeartbeatStale, &minRemaining); e != nil {
		return e
	}
	if minRemaining.Valid {
		v := minRemaining.Float64
		out.NodesCertificateMinRemainingSeconds = &v
	}
	if e := tx.QueryRowContext(ctx, `SELECT pg_is_in_recovery() OR current_setting('default_transaction_read_only')='on'`).Scan(&out.DatabaseReadOnly); e != nil {
		return e
	}
	// No LIMIT: reports carry per-host digests, so nearly every node is its
	// own group, and a bound would silently drop nodes from the guard counts.
	rows, e := tx.QueryContext(ctx, `SELECT capabilities->'host_stack',count(*) FROM nodes WHERE state<>'Revoked' AND revoked_at IS NULL AND capabilities->'host_stack' IS NOT NULL GROUP BY 1`)
	if e != nil {
		return e
	}
	stacks := map[string]int64{}
	for rows.Next() {
		var raw []byte
		var n int64
		if e = rows.Scan(&raw, &n); e != nil {
			rows.Close()
			return e
		}
		state := hoststack.StateUnverified
		if st, perr := hoststack.ParseStatus(raw); perr == nil {
			state = boundedEnum(st.State, HostStackStates)
		}
		stacks[state] += n
	}
	if e = rows.Close(); e != nil {
		return e
	}
	if e = rows.Err(); e != nil {
		return e
	}
	out.NodesHostStack = make([]StateCount, 0, len(HostStackStates)+1)
	for _, st := range HostStackStates {
		out.NodesHostStack = append(out.NodesHostStack, StateCount{State: st, Count: stacks[st]})
	}
	if n, ok := stacks["other"]; ok {
		out.NodesHostStack = append(out.NodesHostStack, StateCount{State: "other", Count: n})
	}
	if e = securityEpochCounts(ctx, tx, out); e != nil {
		return e
	}
	if out.CheckpointResumeFailuresRecent, e = countStates(ctx, tx, `SELECT COALESCE(report->'cause'->>'class',''),count(*) FROM checkpoint_resume_failures WHERE recorded_at>clock_timestamp()-make_interval(secs=>`+strconv.Itoa(int(ResumeFailureRecentWindow.Seconds()))+`) GROUP BY 1 LIMIT 64`, ResumeFailureClasses); e != nil {
		return e
	}
	if e = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(EXTRACT(EPOCH FROM clock_timestamp()-min(o.created_at)),0)::float8 FROM checkpoint_resume_retirements r JOIN operations o ON o.id=r.operation_id WHERE r.result IS NULL AND r.refusal IS NULL`).Scan(&out.CheckpointResumeRetirementsPending, &out.CheckpointResumeRetirementOldestPendingSeconds); e != nil {
		return e
	}
	// Age from the checkpoint's admission: discovery, which precedes
	// 'suspending', is bounded by its own short challenge.
	if e = tx.QueryRowContext(ctx, `SELECT COALESCE(EXTRACT(EPOCH FROM clock_timestamp()-min(created_at)),0)::float8,count(*) FILTER (WHERE suspend_failure IS NOT NULL) FROM machine_checkpoints WHERE state='suspending'`).Scan(&out.CheckpointSuspendingOldestSeconds, &out.CheckpointSuspendFailuresRecorded); e != nil {
		return e
	}
	for _, h := range revokedNodeHoldQueries {
		c := HoldCount{Kind: h.Kind}
		if e = tx.QueryRowContext(ctx, h.Query).Scan(&c.Count, &c.DiskMiB); e != nil {
			return e
		}
		out.HoldsRevokedNode = append(out.HoldsRevokedNode, c)
	}
	return nil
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
	return confirmedResult(out, tx.Commit())
}

// securityEpochCounts fills the REL-05 A3 floor and node counts. The reports group
// by value, and each value is two small integers, so there are few groups.
func securityEpochCounts(ctx context.Context, tx *sql.Tx, out *ObservabilityCounts) error {
	if e := tx.QueryRowContext(ctx, `SELECT security_floor FROM release_security_floor WHERE id=1`).Scan(&out.ReleaseSecurityFloor); e != nil {
		return e
	}
	rows, e := tx.QueryContext(ctx, `SELECT capabilities->'`+securityepoch.CapabilityKey+`',count(*) FROM nodes WHERE state<>'Revoked' AND revoked_at IS NULL GROUP BY 1`)
	if e != nil {
		return e
	}
	counts := map[string]int64{}
	for rows.Next() {
		var raw []byte
		var n int64
		if e = rows.Scan(&raw, &n); e != nil {
			rows.Close()
			return e
		}
		state := "unknown"
		if r, perr := securityepoch.ParseReport(raw); raw != nil && perr == nil {
			state = "at_or_above_floor"
			if int64(r.Epoch) < out.ReleaseSecurityFloor {
				state = "below_floor"
			}
		}
		counts[state] += n
	}
	if e = rows.Close(); e != nil {
		return e
	}
	if e = rows.Err(); e != nil {
		return e
	}
	out.NodesSecurityEpoch = make([]StateCount, 0, len(SecurityEpochStates))
	for _, st := range SecurityEpochStates {
		out.NodesSecurityEpoch = append(out.NodesSecurityEpoch, StateCount{State: st, Count: counts[st]})
	}
	return nil
}
