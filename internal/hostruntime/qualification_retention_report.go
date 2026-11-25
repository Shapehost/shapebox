package hostruntime

import (
	"context"
	"errors"
)

// Qualification retention reporting. Both retention prunes (captures, then
// lane journal and pool history) run under f.mu before every renewal, and a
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
	retentionProvenance = "provenance"
	retentionHistory    = "history"
)

// Retention outcomes. Every outcome except completed is reported.
const (
	retentionCompleted = "completed"
	// deferred: an in-flight checkpoint publication or a prepared
	// transition, retirement or recovery session may still bind a record.
	retentionDeferred = "deferred"
	// busy: the lane workspace lock was held, or the shared pool lock stayed
	// held for qualificationHistoryPoolWait. Nothing was read or removed.
	retentionBusy = "busy"
	// not_run: the history prune runs only after a completed capture prune.
	retentionNotRun = "not_run"
	retentionFailed = "failed"
)

// errQualificationHistoryBusy reports a history prune skipped because the
// shared pool lock stayed held for qualificationHistoryPoolWait. Nothing was
// removed.
var errQualificationHistoryBusy = errors.New("qualification history pruning skipped: network pool busy")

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

// QualificationRetentionSnapshot is both prunes' counters.
type QualificationRetentionSnapshot struct {
	Version    int                            `json:"version"`
	Provenance QualificationRetentionCounters `json:"provenance"`
	History    QualificationRetentionCounters `json:"history"`
}

// QualificationRetentionEvent reports one prune that did not complete.
type QualificationRetentionEvent struct {
	Version int    `json:"version"`
	Event   string `json:"event"`
	Prune   string `json:"prune"`
	Outcome string `json:"outcome"`
	// Class is a fixed word: in_flight_session (deferred); lane_lock or
	// pool_lock (busy); capture_prune_incomplete (not_run); canceled,
	// deadline, recovery_required or io (failed).
	Class      string `json:"class"`
	Incomplete uint64 `json:"consecutive_incomplete"`
}

type qualificationRetentionState struct {
	provenance, history QualificationRetentionCounters
	report              func(QualificationRetentionEvent)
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
	if prune == retentionHistory {
		c = &s.history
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

// QualificationRetention returns both prunes' outcome counters.
func (f *PersistentFleet) QualificationRetention() (QualificationRetentionSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.qualification == nil {
		return QualificationRetentionSnapshot{}, ErrInvalid
	}
	r := &f.qualification.retention
	return QualificationRetentionSnapshot{Version: 1, Provenance: r.provenance, History: r.history}, nil
}
