package hostruntime

import (
	"context"
	"errors"
	"sort"
	"time"
)

// The bounded allow-probe retry of the qualification lane's renewal smoke
// (docs/renewal-smoke-probe-retry.md, section 5). Only the three allow probes
// may retry, at most once per smoke, after a fixed pause, and only when the
// first attempt was a prompt command failure and neither claim table counted
// a drop since the allow probes began. Deny probes and configuration steps
// never retry: a deny result is final on its first attempt.
const (
	allowProbeMaxAttempts = 2
	allowProbeMaxRetries  = 1
	allowProbeBackoff     = time.Second
	// allowProbeMinRemaining is the run-context time a retry needs left.
	allowProbeMinRemaining = 30 * time.Second
	// allowProbeRetryWithin bounds the first attempt: a command failure
	// returned later than this is final (the host's request cap is 5 s).
	allowProbeRetryWithin = 3500 * time.Millisecond
	// allowProbeAttemptCap is the host's per-request cap, guestRequest's
	// own 5 s timeout; no command result can take longer.
	allowProbeAttemptCap = 5 * time.Second
	// allowProbeCounterRead bounds one read of both claim tables. A slower
	// read counts as a change, so the retry adds at most 3.5 s (attempt 1),
	// 1 s (the pause) and 0.5 s (the comparison read): 5 s in total.
	allowProbeCounterRead = 500 * time.Millisecond
)

// The fixed key set of a retry record's counter snapshots: every named
// counter of the claim's VM-namespace table ("ns/") and of its host-namespace
// table ("host/"). TestAllowProbeCounterKeysMatchPoolPolicy pins it against
// poolPolicy.
var (
	allowProbeNamespaceCounters = []string{"conn_limit_drops", "conn_rate_drops", "egress_packet_drops", "egress_rate_drops", "host_drops", "ingress_rate_drops", "ip_spoof_drops", "ipv6_drops", "mac_spoof_drops", "mac_spoof_ipv4_drops", "other_drops", "private_drops"}
	allowProbeHostCounters      = []string{"host_drops", "ip_spoof_drops", "ipv6_drops", "mac_spoof_drops", "other_drops", "private_drops"}
)

// AllowProbeRetryCounterKeys returns the sorted key set every allow-retry
// counter snapshot must have exactly.
func AllowProbeRetryCounterKeys() []string {
	keys := make([]string, 0, len(allowProbeNamespaceCounters)+len(allowProbeHostCounters))
	for _, name := range allowProbeNamespaceCounters {
		keys = append(keys, "ns/"+name)
	}
	for _, name := range allowProbeHostCounters {
		keys = append(keys, "host/"+name)
	}
	sort.Strings(keys)
	return keys
}

// allowRetryEnabled reports whether a launch's pool network may retry an
// allow probe: only the qualification lane's own network, and only when the
// smoke profile opts in. Sessions and checkpoint resume launch from the fleet
// profile, whose qualificationNetwork is false, so they never retry.
func allowRetryEnabled(p Profile) bool {
	return p.qualificationNetwork && p.QualificationAllowProbeRetry
}

func allowProbeStage(stage string) bool {
	return stage == "dns-allow" || stage == "http-allow" || stage == "tcp443-allow"
}

func (n *NetworkEvidence) allowStagePassed(stage string) bool {
	switch stage {
	case "dns-allow":
		return n.DNS
	case "http-allow":
		return n.HTTP
	case "tcp443-allow":
		return n.TCP443
	}
	return false
}

func sameAllowProbeCounters(a, b map[string]uint64) bool {
	if a == nil || b == nil || len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func allowProbeCounterKeySet(m map[string]uint64) bool {
	keys := AllowProbeRetryCounterKeys()
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

// allowRetryConsistent is the receipt rule for a retry record (section 5.2).
// It is part of Passed, so it decides passes only: a record that breaks it
// turns a passing network into a failing one. It accepts both failing forms,
// attempt 2 failing at the retried stage and a later stage failing after a
// passing retry.
func (n *NetworkEvidence) allowRetryConsistent() bool {
	r := n.AllowRetry
	if r == nil {
		return true
	}
	if !allowProbeStage(r.Stage) || r.BackoffMS != allowProbeBackoff.Milliseconds() || len(r.Attempts) != allowProbeMaxAttempts {
		return false
	}
	if !allowProbeCounterKeySet(r.CountersBaseline) || !sameAllowProbeCounters(r.CountersBaseline, r.CountersAtRetry) {
		return false
	}
	// Counters only grow: the final namespace read cannot be below the
	// retry snapshot. A complete network always carries the final read; a
	// failed one carries it once any deny probe ran.
	if n.FailedStage == "" || n.Counters != nil {
		for _, name := range allowProbeNamespaceCounters {
			final, ok := n.Counters[name]
			if !ok || r.CountersAtRetry["ns/"+name] > final {
				return false
			}
		}
	}
	first, second := r.Attempts[0], r.Attempts[1]
	// Guest exit statuses are -1 (killed, or no command result) to 255.
	for _, a := range r.Attempts {
		if a.ExitCode < -1 || a.ExitCode > 255 {
			return false
		}
	}
	if first.Passed || (first.ExitCode == 0 && !first.TimedOut) || first.DurationMS < 0 || first.DurationMS > allowProbeRetryWithin.Milliseconds() {
		return false
	}
	if second.DurationMS < 0 || second.DurationMS > allowProbeAttemptCap.Milliseconds() {
		return false
	}
	if second.Passed {
		return second.ExitCode == 0 && !second.TimedOut && n.allowStagePassed(r.Stage) && n.FailedStage != r.Stage
	}
	return n.FailedStage == r.Stage && !n.allowStagePassed(r.Stage)
}

// AllowProbeRetryEvent is the helper's structured log event for one retry
// decision (section 5.5). It carries only fixed words, counter names from
// the fixed policy set and host-measured numbers: never guest output.
type AllowProbeRetryEvent struct {
	Version         int      `json:"version"`
	Event           string   `json:"event"`
	OperationID     string   `json:"operation_id"`
	Stage           string   `json:"stage,omitempty"`
	Outcome         string   `json:"outcome"`
	Refusal         string   `json:"refusal,omitempty"`
	ChangedCounters []string `json:"changed_counters,omitempty"`
	// CountersUnavailable reports a counter read that failed or exceeded
	// its bound; it counts as a change.
	CountersUnavailable bool  `json:"counters_unavailable,omitempty"`
	FirstExitCode       *int  `json:"first_exit_code,omitempty"`
	FirstTimedOut       bool  `json:"first_timed_out,omitempty"`
	FirstDurationMS     int64 `json:"first_duration_ms,omitempty"`
}

const (
	allowRetryPassed    = "passed"
	allowRetryFailed    = "failed"
	allowRetryRefused   = "refused"
	allowRetryNotNeeded = "not_needed"
)

// allowProbeCommandFailure is a well-formed guest exec result whose command
// failed (exit status or the guest's own timeout). It is the only failure an
// allow probe may retry; transport, handshake, response, cancellation,
// truncation and oversize failures are other error types and are final.
type allowProbeCommandFailure struct {
	ExitCode int
	TimedOut bool
	err      error
}

func (f *allowProbeCommandFailure) Error() string { return f.err.Error() }
func (f *allowProbeCommandFailure) Unwrap() error { return f.err }

// allowProbeSeams are the effects runAllowProbes uses, so the rule is
// tested without Linux, a guest or nft.
type allowProbeSeams struct {
	// exec runs one allow probe once in the guest.
	exec func(ctx context.Context, stage string) error
	// counters reads both claim tables, keys "ns/" and "host/".
	counters func(ctx context.Context) (map[string]uint64, error)
	now      func() time.Time
	sleep    func(ctx context.Context, d time.Duration) error
	report   func(AllowProbeRetryEvent)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var allowProbeOrder = []string{"dns-allow", "http-allow", "tcp443-allow"}

// changedAllowProbeCounters lists the keys whose values differ, or that are
// missing from either side, sorted. A decrease is a change too.
func changedAllowProbeCounters(before, after map[string]uint64) []string {
	changed := []string{}
	for k, v := range before {
		if w, ok := after[k]; !ok || w != v {
			changed = append(changed, k)
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed
}

// runAllowProbes runs dns-allow, http-allow and tcp443-allow in order and
// sets their flags in result. It returns at the first final failure with
// result.FailedStage naming it. Without enabled it is exactly the
// single-shot sequence: one exec per stage and no counter reads. With
// enabled it reads both claim tables once before dns-allow, and may retry
// one failed probe once (section 5.1). The caller runs it right after
// net-config.
func runAllowProbes(ctx context.Context, result *NetworkEvidence, operationID string, enabled bool, s allowProbeSeams) error {
	if !enabled {
		for _, stage := range allowProbeOrder {
			result.FailedStage = stage
			if e := s.exec(ctx, stage); e != nil {
				return e
			}
			result.setAllowStage(stage)
		}
		return nil
	}
	report := func(e AllowProbeRetryEvent) {
		if s.report != nil {
			e.Version, e.Event, e.OperationID = 1, "qualification_probe_retry", operationID
			s.report(e)
		}
	}
	read := func() (map[string]uint64, bool) {
		start := s.now()
		bounded, cancel := context.WithTimeout(ctx, allowProbeCounterRead)
		defer cancel()
		m, e := s.counters(bounded)
		if e != nil || s.now().Sub(start) > allowProbeCounterRead || !allowProbeCounterKeySet(m) {
			return nil, false
		}
		return m, true
	}
	baseline, baselineOK := read()
	retries := 0
	for _, stage := range allowProbeOrder {
		result.FailedStage = stage
		start := s.now()
		first := s.exec(ctx, stage)
		elapsed := s.now().Sub(start)
		if first == nil {
			result.setAllowStage(stage)
			continue
		}
		event := AllowProbeRetryEvent{Stage: stage, Outcome: allowRetryRefused, FirstDurationMS: elapsed.Milliseconds()}
		var failure *allowProbeCommandFailure
		command := errors.As(first, &failure)
		if command {
			code := failure.ExitCode
			event.FirstExitCode, event.FirstTimedOut = &code, failure.TimedOut
		}
		switch {
		case !command || (failure.ExitCode == 0 && !failure.TimedOut):
			event.Refusal = "transport"
		case elapsed < 0 || elapsed > allowProbeRetryWithin:
			event.Refusal = "slow_attempt"
		case retries >= allowProbeMaxRetries:
			event.Refusal = "budget_spent"
		case !allowProbeTimeLeft(ctx, s.now()):
			event.Refusal = "deadline"
		}
		if event.Refusal != "" {
			report(event)
			return first
		}
		if e := s.sleep(ctx, allowProbeBackoff); e != nil || ctx.Err() != nil {
			event.Refusal = "canceled"
			report(event)
			return first
		}
		// The comparison read is after the pause, just before attempt 2,
		// so a drop by a packet still in flight refuses the retry.
		atRetry, atRetryOK := read()
		if !baselineOK || !atRetryOK || !sameAllowProbeCounters(baseline, atRetry) {
			event.Refusal = "counters_changed"
			event.CountersUnavailable = !baselineOK || !atRetryOK
			if baselineOK && atRetryOK {
				event.ChangedCounters = changedAllowProbeCounters(baseline, atRetry)
			}
			report(event)
			return first
		}
		retries++
		record := &AllowProbeRetry{Stage: stage, BackoffMS: allowProbeBackoff.Milliseconds(), CountersBaseline: baseline, CountersAtRetry: atRetry}
		record.Attempts = append(record.Attempts, AllowProbeAttempt{ExitCode: failure.ExitCode, TimedOut: failure.TimedOut, DurationMS: elapsed.Milliseconds()})
		start = s.now()
		second := s.exec(ctx, stage)
		attempt := AllowProbeAttempt{DurationMS: s.now().Sub(start).Milliseconds(), Passed: second == nil}
		if second != nil {
			attempt.ExitCode = -1
			if errors.As(second, &failure) {
				attempt.ExitCode, attempt.TimedOut = failure.ExitCode, failure.TimedOut
			}
		}
		record.Attempts = append(record.Attempts, attempt)
		result.AllowRetry = record
		if second != nil {
			event.Outcome = allowRetryFailed
			report(event)
			return second
		}
		event.Outcome = allowRetryPassed
		report(event)
		result.setAllowStage(stage)
	}
	if retries == 0 {
		// Field evidence that the counter precondition is usable: which
		// counters moved across allow probes that all passed (normally none).
		event := AllowProbeRetryEvent{Outcome: allowRetryNotNeeded}
		end, endOK := read()
		if baselineOK && endOK {
			event.ChangedCounters = changedAllowProbeCounters(baseline, end)
		} else {
			event.CountersUnavailable = true
		}
		report(event)
	}
	return nil
}

func allowProbeTimeLeft(ctx context.Context, now time.Time) bool {
	deadline, ok := ctx.Deadline()
	return ok && deadline.Sub(now) >= allowProbeMinRemaining
}

func (n *NetworkEvidence) setAllowStage(stage string) {
	switch stage {
	case "dns-allow":
		n.DNS = true
	case "http-allow":
		n.HTTP = true
	case "tcp443-allow":
		n.TCP443 = true
	}
}

type allowProbeReportKey struct{}

// withAllowProbeRetryReport carries the helper's event sink to the
// qualification lane's network probe.
func withAllowProbeRetryReport(ctx context.Context, report func(AllowProbeRetryEvent)) context.Context {
	if report == nil {
		return ctx
	}
	return context.WithValue(ctx, allowProbeReportKey{}, report)
}

func allowProbeRetryReport(ctx context.Context) func(AllowProbeRetryEvent) {
	report, _ := ctx.Value(allowProbeReportKey{}).(func(AllowProbeRetryEvent))
	return report
}
