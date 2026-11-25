package hostruntime

import (
	"context"
	"errors"
)

// Qualification retention reporting. The retention prunes (captures, then
// lane journal and pool history, then tenant network allocations) run under
// f.mu before every renewal, and a
// prune that does not complete never blocks the renewal: every file stays
// and the record caps remain the backstop. Without a report, a prune that
// kept failing (a slow disk, a pool held by tenant network transactions, an
// unreadable record) would stop retention with no visible sign until a cap
// blocked the lane days later. So every prune outcome is counted, and every
// prune that did not complete is reported as one event to the hook the
// helper installs (it logs it to the service journal).
//
// Like GenerationMetrics, the counters and events are bounded and carry no
// operation IDs, paths, digests or error text: only a fixed outcome and
// class.

// Retention prune names.
const (
	retentionProvenance    = "provenance"
	retentionHistory       = "history"
	retentionTenantNetwork = "tenant_network"
)

// Retention outcomes. Every outcome except completed is reported.
const (
	retentionCompleted = "completed"
	// deferred: an in-flight checkpoint publication or a prepared
	// transition, retirement or recovery session may still bind a record.
	retentionDeferred = "deferred"
	// busy: the lane workspace lock was held, or the shared pool lock stayed
	// held for qualificationHistoryPoolWait. Nothing was read or removed.
	// For the tenant network prune also: an owner's manager or workspace
	// lock was held, so that owner was skipped (the others were pruned).
	retentionBusy = "busy"
	// not_run: the history prune runs only after a completed capture prune.
	retentionNotRun = "not_run"
	retentionFailed = "failed"
)

// errQualificationHistoryBusy reports a history prune skipped because the
// shared pool lock stayed held for qualificationHistoryPoolWait. Nothing was
// removed.
var errQualificationHistoryBusy = errors.New("qualification history pruning skipped: network pool busy")

// errTenantNetworkOwnerBusy reports a tenant network prune that skipped at
// least one owner because its manager or workspace lock was held. Nothing of
// that owner was removed.
var errTenantNetworkOwnerBusy = errors.New("tenant network pruning skipped an owner: owner busy")

// QualificationRetentionCounters counts one prune's outcomes over the
// process lifetime.
type QualificationRetentionCounters struct {
	Completed uint64 `json:"completed"`
	Deferred  uint64 `json:"deferred"`
	Busy      uint64 `json:"busy"`
	NotRun    uint64 `json:"not_run"`
	Failed    uint64 `json:"failed"`
	// Incomplete counts the prunes in a row, up to now, that did not
	// complete. It returns to zero with the next completed prune.
	Incomplete uint64 `json:"consecutive_incomplete"`
}

// QualificationRetentionSnapshot is every prune's counters, and the shared
// network pool's occupancy as the last tenant network prune saw it.
type QualificationRetentionSnapshot struct {
	Version       int                            `json:"version"`
	Provenance    QualificationRetentionCounters `json:"provenance"`
	History       QualificationRetentionCounters `json:"history"`
	TenantNetwork QualificationRetentionCounters `json:"tenant_network"`
	Pool          TenantNetworkPoolOccupancy     `json:"pool"`
}

// TenantNetworkPoolOccupancy is the shared network pool as the last tenant
// network prune that read it saw it: counts only, never IDs. Allocations
// approaching Limit mean launches are outpacing the keep rules (design §4:
// above about 880 restricted launches a day the 24-hour floor alone fills
// the pool).
type TenantNetworkPoolOccupancy struct {
	Observed bool `json:"observed"`
	// Allocations is the pool's allocation count after the prune.
	Allocations int `json:"allocations"`
	Limit       int `json:"limit"`
	// Removed is the allocations the prune removed from the pool.
	Removed int `json:"removed"`
	// Kept counts the released tenant allocations kept, by reason.
	Kept TenantNetworkKept `json:"kept"`
}

// TenantNetworkKept counts the released tenant allocations a prune kept, by
// reason (tenant_network_retention.go).
type TenantNetworkKept struct {
	Newest       int `json:"newest"`
	Restore      int `json:"restore"`
	Recent       int `json:"recent"`
	Batch        int `json:"batch"`
	BaseShaped   int `json:"base_shaped"`
	ByteMismatch int `json:"byte_mismatch"`
	NoRoute      int `json:"no_route"`
	NoTerminal   int `json:"no_terminal"`
	RecoveryOpen int `json:"recovery_open"`
	LinkReuse    int `json:"link_reuse"`
	OwnerFenced  int `json:"owner_fenced"`
	OwnerBusy    int `json:"owner_in_flight"`
	OwnerSkipped int `json:"owner_skipped"`
}

func tenantNetworkKeptCounts(kept map[string]int) TenantNetworkKept {
	return TenantNetworkKept{Newest: kept[tenantKeptNewest], Restore: kept[tenantKeptRestore], Recent: kept[tenantKeptRecent], Batch: kept[tenantKeptBatch], BaseShaped: kept[tenantKeptBaseShaped], ByteMismatch: kept[tenantKeptByteMismatch], NoRoute: kept[tenantKeptNoRoute], NoTerminal: kept[tenantKeptNoTerminal], RecoveryOpen: kept[tenantKeptRecoveryOpen], LinkReuse: kept[tenantKeptLinkReuse], OwnerFenced: kept[tenantKeptOwnerFenced], OwnerBusy: kept[tenantKeptOwnerBusy], OwnerSkipped: kept[tenantKeptOwnerSkipped]}
}

// QualificationRetentionEvent reports one prune that did not complete.
type QualificationRetentionEvent struct {
	Version int    `json:"version"`
	Event   string `json:"event"`
	Prune   string `json:"prune"`
	Outcome string `json:"outcome"`
	// Class is a fixed word: in_flight_session (deferred); lane_lock,
	// pool_lock or owner_busy (busy); capture_prune_incomplete (not_run);
	// canceled, deadline, recovery_required or io (failed); pool_occupancy
	// (the pool occupancy event).
	Class      string `json:"class"`
	Incomplete uint64 `json:"consecutive_incomplete"`
	// Allocations and Limit are set only on the pool occupancy event
	// (Event qualification_retention_pool_occupancy), emitted by every
	// renewal whose tenant network prune left the pool at or above
	// tenantNetworkOccupancyReport allocations.
	Allocations int `json:"allocations,omitempty"`
	Limit       int `json:"limit,omitempty"`
}

type qualificationRetentionState struct {
	provenance, history, tenantNetwork QualificationRetentionCounters
	pool                               TenantNetworkPoolOccupancy
	report                             func(QualificationRetentionEvent)
}

// classifyQualificationRetention maps a prune's result to its outcome and
// class. notRun marks a history prune skipped after an incomplete capture
// prune.
func classifyQualificationRetention(err error, notRun bool) (string, string) {
	switch {
	case notRun:
		return retentionNotRun, "capture_prune_incomplete"
	case err == nil:
		return retentionCompleted, ""
	case errors.Is(err, errQualificationPruneDeferred):
		return retentionDeferred, "in_flight_session"
	case errors.Is(err, errQualificationHistoryBusy):
		return retentionBusy, "pool_lock"
	case errors.Is(err, errTenantNetworkOwnerBusy):
		return retentionBusy, "owner_busy"
	case errors.Is(err, ErrBusy):
		return retentionBusy, "lane_lock"
	case errors.Is(err, context.Canceled):
		return retentionFailed, "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return retentionFailed, "deadline"
	case errors.Is(err, ErrRecoveryRequired):
		return retentionFailed, "recovery_required"
	default:
		return retentionFailed, "io"
	}
}

// record counts one prune's outcome and returns the event to report, if
// any. Called with f.mu held.
func (s *qualificationRetentionState) record(prune string, err error, notRun bool) *QualificationRetentionEvent {
	c := &s.provenance
	switch prune {
	case retentionHistory:
		c = &s.history
	case retentionTenantNetwork:
		c = &s.tenantNetwork
	}
	outcome, class := classifyQualificationRetention(err, notRun)
	switch outcome {
	case retentionCompleted:
		c.Completed++
		c.Incomplete = 0
		return nil
	case retentionDeferred:
		c.Deferred++
	case retentionBusy:
		c.Busy++
	case retentionNotRun:
		c.NotRun++
	default:
		c.Failed++
	}
	c.Incomplete++
	if s.report == nil {
		return nil
	}
	return &QualificationRetentionEvent{Version: 1, Event: "qualification_retention_incomplete", Prune: prune, Outcome: outcome, Class: class, Incomplete: c.Incomplete}
}

// observePool records the pool occupancy a tenant network prune saw and
// returns the occupancy event to report, if the pool is at or above
// tenantNetworkOccupancyReport. Called with f.mu held.
func (s *qualificationRetentionState) observePool(o TenantNetworkPoolOccupancy) *QualificationRetentionEvent {
	if !o.Observed {
		return nil
	}
	s.pool = o
	if s.report == nil || o.Allocations < tenantNetworkOccupancyReport {
		return nil
	}
	return &QualificationRetentionEvent{Version: 1, Event: "qualification_retention_pool_occupancy", Prune: retentionTenantNetwork, Outcome: "high_occupancy", Class: "pool_occupancy", Allocations: o.Allocations, Limit: o.Limit}
}

// SetQualificationRetentionReport installs the hook that receives every
// retention prune that did not complete. It is called without f.mu held,
// after the renewal's prunes and before the renewal itself, so it must not
// block for long. A nil hook only counts.
func (f *PersistentFleet) SetQualificationRetentionReport(report func(QualificationRetentionEvent)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.qualification == nil {
		return ErrInvalid
	}
	f.qualification.retention.report = report
	return nil
}

// SetQualificationProbeRetryReport installs the hook that receives every
// allow-probe retry decision of an opted-in renewal smoke
// (AllowProbeRetryEvent). It runs inside the smoke, so it must not block. A
// refused retry leaves no record in the receipt: this event is its only
// evidence.
func (f *PersistentFleet) SetQualificationProbeRetryReport(report func(AllowProbeRetryEvent)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.qualification == nil {
		return ErrInvalid
	}
	f.qualification.probeRetryReport = report
	return nil
}

// QualificationRetention returns every prune's outcome counters and the last
// observed pool occupancy.
func (f *PersistentFleet) QualificationRetention() (QualificationRetentionSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.qualification == nil {
		return QualificationRetentionSnapshot{}, ErrInvalid
	}
	r := &f.qualification.retention
	return QualificationRetentionSnapshot{Version: 1, Provenance: r.provenance, History: r.history, TenantNetwork: r.tenantNetwork, Pool: r.pool}, nil
}
