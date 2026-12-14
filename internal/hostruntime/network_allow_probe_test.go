package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/revs3frozen"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// allowGuest fakes the guest exec, both claim tables, the clock and the
// pause for runAllowProbes (docs/renewal-smoke-probe-retry.md, section 7).
type allowGuest struct {
	clock     time.Time
	results   map[string][]error         // per stage, per attempt; missing = pass
	durations map[string][]time.Duration // per stage, per attempt; missing = 100 ms
	execs     []string
	attempts  map[string]int
	// counters returns the read'th read (from 1) of both tables.
	counters    func(read int) (map[string]uint64, error)
	reads       int
	readsAtExec []int // number of execs done when each read happened
	readCost    time.Duration
	sleeps      []time.Duration
	onSleep     func()
	events      []AllowProbeRetryEvent
}

func newAllowGuest() *allowGuest {
	g := &allowGuest{clock: time.Now(), results: map[string][]error{}, durations: map[string][]time.Duration{}, attempts: map[string]int{}}
	quiet := quietAllowCounters()
	g.counters = func(int) (map[string]uint64, error) { return cloneCounters(quiet), nil }
	return g
}

func quietAllowCounters() map[string]uint64 {
	m := map[string]uint64{}
	for i, k := range AllowProbeRetryCounterKeys() {
		m[k] = uint64(i % 3)
	}
	return m
}

func cloneCounters(m map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func commandFailure(exit int, timedOut bool) error {
	return &allowProbeCommandFailure{ExitCode: exit, TimedOut: timedOut, err: errors.New("network guest execution failed")}
}

func (g *allowGuest) seams() allowProbeSeams {
	return allowProbeSeams{
		exec: func(_ context.Context, stage string) error {
			n := g.attempts[stage]
			g.attempts[stage]++
			g.execs = append(g.execs, stage)
			d := 100 * time.Millisecond
			if ds := g.durations[stage]; n < len(ds) {
				d = ds[n]
			}
			g.clock = g.clock.Add(d)
			if rs := g.results[stage]; n < len(rs) {
				return rs[n]
			}
			return nil
		},
		counters: func(context.Context) (map[string]uint64, error) {
			g.reads++
			g.readsAtExec = append(g.readsAtExec, len(g.execs))
			g.clock = g.clock.Add(g.readCost)
			return g.counters(g.reads)
		},
		now: func() time.Time { return g.clock },
		sleep: func(ctx context.Context, d time.Duration) error {
			g.sleeps = append(g.sleeps, d)
			g.clock = g.clock.Add(d)
			if g.onSleep != nil {
				g.onSleep()
			}
			return ctx.Err()
		},
		report: func(e AllowProbeRetryEvent) { g.events = append(g.events, e) },
	}
}

func allowCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func (g *allowGuest) run(t *testing.T, ctx context.Context, enabled bool) (*NetworkEvidence, error) {
	t.Helper()
	result := &NetworkEvidence{Mode: "restricted_ipv4_egress"}
	return result, runAllowProbes(ctx, result, "0123456789abcdef0123456789abcdef", enabled, g.seams())
}

// completeDenies finishes a network whose allow probes passed, as the deny
// probes would: every deny flag, and a final namespace read at or above
// every counter of the retry snapshot.
func completeDenies(n *NetworkEvidence) {
	n.PrivateDenied, n.MetadataDenied, n.GatewayDenied, n.OtherPortDenied, n.SpoofedIPDenied, n.SpoofedMACDenied, n.IPv6Denied = true, true, true, true, true, true, true
	n.FailedStage = ""
	n.Counters = map[string]uint64{"inter_vm_drops": 1}
	for _, name := range allowProbeNamespaceCounters {
		n.Counters[name] = 3
	}
	n.Counters["private_drops"] = 4
}

func (g *allowGuest) count(stage string) int { return g.attempts[stage] }

// T1–T3, and T4: one allow probe fails once (an exit status, or the guest's
// own timeout), counters unchanged, then passes.
func TestAllowProbeRetryRecoversOneCommandFailure(t *testing.T) {
	for _, stage := range allowProbeOrder {
		for _, first := range []*allowProbeCommandFailure{{ExitCode: 1}, {ExitCode: -1, TimedOut: true}, {ExitCode: 0, TimedOut: true}} {
			g := newAllowGuest()
			g.results[stage] = []error{&allowProbeCommandFailure{ExitCode: first.ExitCode, TimedOut: first.TimedOut, err: errors.New("failed")}}
			n, e := g.run(t, allowCtx(t), true)
			if e != nil {
				t.Fatal(stage, e)
			}
			for _, s := range allowProbeOrder {
				want := 1
				if s == stage {
					want = 2
				}
				if g.count(s) != want {
					t.Fatal(stage, s, g.count(s), g.execs)
				}
			}
			if !reflect.DeepEqual(g.sleeps, []time.Duration{time.Second}) || !n.DNS || !n.HTTP || !n.TCP443 {
				t.Fatal(stage, g.sleeps, n)
			}
			quiet := quietAllowCounters()
			want := &AllowProbeRetry{Stage: stage, BackoffMS: 1000, CountersBaseline: quiet, CountersAtRetry: quiet, Attempts: []AllowProbeAttempt{{ExitCode: first.ExitCode, TimedOut: first.TimedOut, DurationMS: 100}, {ExitCode: 0, DurationMS: 100, Passed: true}}}
			if !reflect.DeepEqual(n.AllowRetry, want) {
				t.Fatalf("%s: record %+v", stage, n.AllowRetry)
			}
			if len(g.events) != 1 || g.events[0].Outcome != "passed" || g.events[0].Stage != stage || g.events[0].Event != "qualification_probe_retry" || g.events[0].OperationID != "0123456789abcdef0123456789abcdef" {
				t.Fatal(stage, g.events)
			}
			completeDenies(n)
			if !qualificationNetworkPassed(n) {
				t.Fatal(stage, "retried network does not pass")
			}
			if persistentNetworkPassed(n) {
				t.Fatal(stage, "session proof accepted a retry record")
			}
		}
	}
}

// T5: both attempts fail. Exactly two attempts, never three.
func TestAllowProbeRetryBothAttemptsFail(t *testing.T) {
	g := newAllowGuest()
	g.results["dns-allow"] = []error{commandFailure(1, false), commandFailure(1, false), nil}
	n, e := g.run(t, allowCtx(t), true)
	var failure *allowProbeCommandFailure
	if !errors.As(e, &failure) || n.FailedStage != "dns-allow" || n.DNS || g.count("dns-allow") != 2 || len(g.execs) != 2 {
		t.Fatal(e, n.FailedStage, g.execs)
	}
	r := n.AllowRetry
	if r == nil || r.Stage != "dns-allow" || len(r.Attempts) != 2 || r.Attempts[0].Passed || r.Attempts[1].Passed || r.Attempts[1].ExitCode != 1 {
		t.Fatalf("%+v", r)
	}
	if len(g.events) != 1 || g.events[0].Outcome != "failed" {
		t.Fatal(g.events)
	}
	if !n.allowRetryConsistent() {
		t.Fatal("T5 failing form refused")
	}
}

// T6: a retried dns-allow passes, then http-allow fails: no second retry.
func TestAllowProbeRetryAtMostOncePerSmoke(t *testing.T) {
	g := newAllowGuest()
	g.results["dns-allow"] = []error{commandFailure(1, false)}
	g.results["http-allow"] = []error{commandFailure(1, false), nil}
	n, e := g.run(t, allowCtx(t), true)
	if e == nil || n.FailedStage != "http-allow" || g.count("http-allow") != 1 || g.count("tcp443-allow") != 0 || len(g.sleeps) != 1 {
		t.Fatal(e, n.FailedStage, g.execs, g.sleeps)
	}
	if n.AllowRetry == nil || n.AllowRetry.Stage != "dns-allow" || !n.AllowRetry.Attempts[1].Passed || !n.DNS || n.HTTP {
		t.Fatalf("%+v", n.AllowRetry)
	}
	if len(g.events) != 2 || g.events[1].Outcome != "refused" || g.events[1].Refusal != "budget_spent" || g.events[1].Stage != "http-allow" {
		t.Fatal(g.events)
	}
	if !n.allowRetryConsistent() {
		t.Fatal("T6 failing form refused")
	}
}

// T7: a counter moves between the baseline and the comparison read.
func TestAllowProbeRetryRefusedWhenCountersMove(t *testing.T) {
	g := newAllowGuest()
	g.results["dns-allow"] = []error{commandFailure(1, false), nil}
	base := quietAllowCounters()
	g.counters = func(read int) (map[string]uint64, error) {
		m := cloneCounters(base)
		if read > 1 {
			m["ns/other_drops"]++
		}
		return m, nil
	}
	n, e := g.run(t, allowCtx(t), true)
	if e == nil || n.AllowRetry != nil || g.count("dns-allow") != 1 || n.FailedStage != "dns-allow" {
		t.Fatal(e, n.AllowRetry, g.execs)
	}
	if len(g.events) != 1 || g.events[0].Refusal != "counters_changed" || !reflect.DeepEqual(g.events[0].ChangedCounters, []string{"ns/other_drops"}) || g.events[0].CountersUnavailable {
		t.Fatalf("%+v", g.events)
	}
}

// T8: a failed counter read (the baseline or the comparison) refuses too.
func TestAllowProbeRetryRefusedWhenCounterReadFails(t *testing.T) {
	for _, failing := range []int{1, 2} {
		g := newAllowGuest()
		g.results["http-allow"] = []error{commandFailure(1, false), nil}
		quiet := quietAllowCounters()
		g.counters = func(read int) (map[string]uint64, error) {
			if read == failing {
				return nil, errors.New("bounded network command failed")
			}
			return cloneCounters(quiet), nil
		}
		n, e := g.run(t, allowCtx(t), true)
		if e == nil || n.AllowRetry != nil || g.count("http-allow") != 1 {
			t.Fatal(failing, e, g.execs)
		}
		if len(g.events) != 1 || g.events[0].Refusal != "counters_changed" || !g.events[0].CountersUnavailable || g.events[0].ChangedCounters != nil {
			t.Fatalf("%d %+v", failing, g.events)
		}
	}
}

// A read that succeeds but lacks a key of the fixed set (or adds one) is
// unavailable, not a match: both reads may be short in the same way, and
// two equal partial maps must not let the probe retry.
func TestAllowProbeRetryRefusedWhenCounterKeySetIsWrong(t *testing.T) {
	for _, shape := range []string{"missing", "extra"} {
		g := newAllowGuest()
		g.results["http-allow"] = []error{commandFailure(1, false), nil}
		partial := quietAllowCounters()
		if shape == "missing" {
			delete(partial, "host/other_drops")
		} else {
			partial["ns/unknown_drops"] = 0
		}
		g.counters = func(int) (map[string]uint64, error) { return cloneCounters(partial), nil }
		n, e := g.run(t, allowCtx(t), true)
		if e == nil || n.AllowRetry != nil || g.count("http-allow") != 1 {
			t.Fatal(shape, e, g.execs)
		}
		if len(g.events) != 1 || g.events[0].Refusal != "counters_changed" || !g.events[0].CountersUnavailable {
			t.Fatalf("%s %+v", shape, g.events)
		}
	}
}

// T9: a transport error, or a result that is not a well-formed command
// failure, is final: one exec, no pause, no record.
func TestAllowProbeRetryNeverRetriesTransportFailures(t *testing.T) {
	for _, first := range []error{errors.New("network guest request failed: vsock handshake rejected"), context.DeadlineExceeded, errors.New("network guest execution failed (canceled=true)"), errors.New("network guest execution failed (truncated=true)"), &allowProbeCommandFailure{ExitCode: 0, err: errors.New("no failure")}} {
		g := newAllowGuest()
		g.results["tcp443-allow"] = []error{first, nil}
		n, e := g.run(t, allowCtx(t), true)
		if e != first || n.AllowRetry != nil || g.count("tcp443-allow") != 1 || len(g.sleeps) != 0 {
			t.Fatal(first, e, g.execs)
		}
		if len(g.events) != 1 || g.events[0].Refusal != "transport" {
			t.Fatal(first, g.events)
		}
	}
}

// T10: less than 30 s left on the run deadline, or no deadline at all.
func TestAllowProbeRetryNeedsDeadlineMargin(t *testing.T) {
	short, cancel := context.WithTimeout(context.Background(), 29*time.Second)
	defer cancel()
	for _, ctx := range []context.Context{short, context.Background()} {
		g := newAllowGuest()
		g.results["dns-allow"] = []error{commandFailure(1, false), nil}
		n, e := g.run(t, ctx, true)
		if e == nil || n.AllowRetry != nil || g.count("dns-allow") != 1 || len(g.sleeps) != 0 || len(g.events) != 1 || g.events[0].Refusal != "deadline" {
			t.Fatal(e, g.execs, g.events)
		}
	}
	// 30 s exactly is enough.
	g := newAllowGuest()
	g.results["dns-allow"] = []error{commandFailure(1, false), nil}
	ctx, stop := context.WithDeadline(context.Background(), g.clock.Add(100*time.Millisecond+allowProbeMinRemaining))
	defer stop()
	if n, e := g.run(t, ctx, true); e != nil || n.AllowRetry == nil {
		t.Fatal(e)
	}
}

// T11: cancellation during the pause ends the probe with the first failure.
func TestAllowProbeRetryCancelledDuringPause(t *testing.T) {
	g := newAllowGuest()
	first := commandFailure(1, false)
	g.results["dns-allow"] = []error{first, nil}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	g.onSleep = cancel
	n, e := g.run(t, ctx, true)
	if e != first || n.AllowRetry != nil || len(g.execs) != 1 || g.reads != 1 {
		t.Fatal(e, g.execs, g.reads)
	}
	if len(g.events) != 1 || g.events[0].Refusal != "canceled" {
		t.Fatal(g.events)
	}
}

// T12: without the opt-in, exactly today's sequence: one exec per stage, no
// counter reads, no pause, no record, no event.
func TestAllowProbeRetryOffIsSingleShot(t *testing.T) {
	g := newAllowGuest()
	if n, e := g.run(t, allowCtx(t), false); e != nil || len(g.execs) != 3 || g.reads != 0 || n.AllowRetry != nil || !n.DNS || !n.HTTP || !n.TCP443 {
		t.Fatal(e, g.execs, g.reads)
	}
	for _, stage := range allowProbeOrder {
		g := newAllowGuest()
		first := commandFailure(1, false)
		g.results[stage] = []error{first, nil}
		n, e := g.run(t, allowCtx(t), false)
		if e != first || n.FailedStage != stage || g.count(stage) != 1 || g.reads != 0 || len(g.sleeps) != 0 || len(g.events) != 0 || n.AllowRetry != nil {
			t.Fatal(stage, e, g.execs, g.reads)
		}
	}
}

// T29: a counter that moves only during the pause refuses the retry: the
// comparison read is after the pause, not right after attempt 1.
func TestAllowProbeRetryComparisonReadIsAfterPause(t *testing.T) {
	g := newAllowGuest()
	g.results["dns-allow"] = []error{commandFailure(1, false), nil}
	base := quietAllowCounters()
	moved := false
	g.onSleep = func() { moved = true }
	g.counters = func(int) (map[string]uint64, error) {
		m := cloneCounters(base)
		if moved {
			m["ns/other_drops"]++
		}
		return m, nil
	}
	n, e := g.run(t, allowCtx(t), true)
	if e == nil || n.AllowRetry != nil || g.count("dns-allow") != 1 {
		t.Fatal(e, g.execs)
	}
	if len(g.events) != 1 || g.events[0].Refusal != "counters_changed" || !reflect.DeepEqual(g.events[0].ChangedCounters, []string{"ns/other_drops"}) {
		t.Fatalf("%+v", g.events)
	}
}

// T30: a host-table counter alone, a missing key, an extra key and a
// decrease each refuse the retry.
func TestAllowProbeRetryComparesFullMapOfBothTables(t *testing.T) {
	for name, change := range map[string]func(map[string]uint64){
		"host counter": func(m map[string]uint64) { m["host/other_drops"]++ },
		"host private": func(m map[string]uint64) { m["host/private_drops"]++ },
		"missing key":  func(m map[string]uint64) { delete(m, "host/ipv6_drops") },
		"extra key":    func(m map[string]uint64) { m["ns/icmp_error_drops"] = 0 },
		"decrease":     func(m map[string]uint64) { m["ns/private_drops"] = 0; m["ns/conn_rate_drops"] = 0 },
		"limit":        func(m map[string]uint64) { m["ns/egress_packet_drops"]++ },
	} {
		g := newAllowGuest()
		g.results["http-allow"] = []error{commandFailure(4, false), nil}
		base := quietAllowCounters()
		base["ns/private_drops"], base["ns/conn_rate_drops"] = 7, 7
		g.counters = func(read int) (map[string]uint64, error) {
			m := cloneCounters(base)
			if read > 1 {
				change(m)
			}
			return m, nil
		}
		n, e := g.run(t, allowCtx(t), true)
		if e == nil || n.AllowRetry != nil || g.count("http-allow") != 1 || len(g.events) != 1 || g.events[0].Refusal != "counters_changed" {
			t.Fatal(name, e, g.execs, g.events)
		}
	}
}

// T31: a command failure slower than 3,500 ms is final; 3,500 ms exactly
// retries; an attempt 2 that passes after 4,999 ms gives a valid record.
func TestAllowProbeRetryFirstAttemptBound(t *testing.T) {
	g := newAllowGuest()
	g.results["dns-allow"] = []error{commandFailure(1, false), nil}
	g.durations["dns-allow"] = []time.Duration{3501 * time.Millisecond}
	n, e := g.run(t, allowCtx(t), true)
	if e == nil || n.AllowRetry != nil || g.count("dns-allow") != 1 || len(g.events) != 1 || g.events[0].Refusal != "slow_attempt" || g.events[0].FirstDurationMS != 3501 {
		t.Fatal(e, g.execs, g.events)
	}
	g = newAllowGuest()
	g.results["dns-allow"] = []error{commandFailure(1, false), nil}
	g.durations["dns-allow"] = []time.Duration{3500 * time.Millisecond, 4999 * time.Millisecond}
	n, e = g.run(t, allowCtx(t), true)
	if e != nil || n.AllowRetry == nil || n.AllowRetry.Attempts[0].DurationMS != 3500 || n.AllowRetry.Attempts[1].DurationMS != 4999 {
		t.Fatal(e, n.AllowRetry)
	}
	completeDenies(n)
	if !qualificationNetworkPassed(n) {
		t.Fatal("4,999 ms attempt 2 refused")
	}
}

// T32: the comparison is against the single baseline taken before
// dns-allow, even when a later probe is the one retried.
func TestAllowProbeRetrySingleBaselineBeforeDNS(t *testing.T) {
	g := newAllowGuest()
	g.results["http-allow"] = []error{commandFailure(1, false), nil}
	n, e := g.run(t, allowCtx(t), true)
	if e != nil || n.AllowRetry == nil || n.AllowRetry.Stage != "http-allow" {
		t.Fatal(e, n.AllowRetry)
	}
	if g.reads != 2 || !reflect.DeepEqual(g.readsAtExec, []int{0, 2}) {
		t.Fatal("baseline is not one read before dns-allow", g.reads, g.readsAtExec)
	}
}

// A counter read slower than its 500 ms bound counts as a change, so the
// added time stays within 5 s (the #627 review's aggregate budget).
func TestAllowProbeRetryCounterReadBound(t *testing.T) {
	g := newAllowGuest()
	g.results["dns-allow"] = []error{commandFailure(1, false), nil}
	g.readCost = 501 * time.Millisecond
	n, e := g.run(t, allowCtx(t), true)
	if e == nil || n.AllowRetry != nil || len(g.events) != 1 || g.events[0].Refusal != "counters_changed" || !g.events[0].CountersUnavailable {
		t.Fatal(e, g.events)
	}
	g = newAllowGuest()
	g.results["dns-allow"] = []error{commandFailure(1, false), nil}
	g.readCost = 500 * time.Millisecond
	g.durations["dns-allow"] = []time.Duration{3500 * time.Millisecond}
	start := g.clock
	n, e = g.run(t, allowCtx(t), true)
	// One baseline read (0.5 s), attempt 1 (3.5 s), the pause (1 s), the
	// comparison read (0.5 s), attempt 2 and the other two probes (0.1 s
	// each), and the not-needed read is skipped because a retry ran.
	if e != nil || n.AllowRetry == nil || g.clock.Sub(start) != 500*time.Millisecond+3500*time.Millisecond+time.Second+500*time.Millisecond+300*time.Millisecond {
		t.Fatal(e, g.clock.Sub(start))
	}
}

// The not-needed event is the lab acceptance evidence that the allow probes
// leave both tables quiet (section 7, lab acceptance 3).
func TestAllowProbeRetryNotNeededEventReportsChangedCounters(t *testing.T) {
	g := newAllowGuest()
	if n, e := g.run(t, allowCtx(t), true); e != nil || n.AllowRetry != nil || g.reads != 2 || !reflect.DeepEqual(g.readsAtExec, []int{0, 3}) {
		t.Fatal(e, g.reads, g.readsAtExec)
	}
	if len(g.events) != 1 || g.events[0].Outcome != "not_needed" || len(g.events[0].ChangedCounters) != 0 || g.events[0].CountersUnavailable || g.events[0].Stage != "" {
		t.Fatalf("%+v", g.events)
	}
	raw, _ := json.Marshal(g.events[0])
	if string(raw) != `{"version":1,"event":"qualification_probe_retry","operation_id":"0123456789abcdef0123456789abcdef","outcome":"not_needed"}` {
		t.Fatal(string(raw))
	}
	g = newAllowGuest()
	base := quietAllowCounters()
	g.counters = func(read int) (map[string]uint64, error) {
		m := cloneCounters(base)
		if read > 1 {
			m["host/other_drops"]++
			m["ns/other_drops"]++
		}
		return m, nil
	}
	if _, e := g.run(t, allowCtx(t), true); e != nil || len(g.events) != 1 || !reflect.DeepEqual(g.events[0].ChangedCounters, []string{"host/other_drops", "ns/other_drops"}) {
		t.Fatal(e, g.events)
	}
}

// The event carries fixed words, counter names and numbers only: never guest
// output, even when the failure text holds some.
func TestAllowProbeRetryEventCarriesNoGuestOutput(t *testing.T) {
	g := newAllowGuest()
	g.results["dns-allow"] = []error{&allowProbeCommandFailure{ExitCode: 1, err: errors.New(`network guest execution failed (stderr="SECRET-GUEST-TEXT")`)}, nil}
	g.durations["dns-allow"] = []time.Duration{3600 * time.Millisecond}
	g.run(t, allowCtx(t), true)
	raw, _ := json.Marshal(g.events)
	if bytes.Contains(raw, []byte("SECRET")) || !regexp.MustCompile(`^\[\{"version":1,"event":"qualification_probe_retry","operation_id":"[0-9a-f]{32}","stage":"dns-allow","outcome":"refused","refusal":"slow_attempt","first_exit_code":1,"first_duration_ms":3600\}\]$`).Match(raw) {
		t.Fatal(string(raw))
	}
}

// The retry record is not written for a refused retry, so its receipt is
// byte-identical to a failed receipt without the opt-in.
func TestAllowProbeRefusedRetryLeavesFailedEvidenceUnchanged(t *testing.T) {
	g := newAllowGuest()
	g.results["dns-allow"] = []error{errors.New("transport")}
	on, _ := g.run(t, allowCtx(t), true)
	g = newAllowGuest()
	g.results["dns-allow"] = []error{errors.New("transport")}
	off, _ := g.run(t, allowCtx(t), false)
	a, _ := json.Marshal(on)
	b, _ := json.Marshal(off)
	if !bytes.Equal(a, b) || bytes.Contains(a, []byte("allow_retry")) {
		t.Fatal(string(a), string(b))
	}
}

// The pinned key set equals every named counter the claim's two tables
// declare: the VM-namespace and the host-namespace pool policies.
func TestAllowProbeCounterKeysMatchPoolPolicy(t *testing.T) {
	declared := regexp.MustCompile(`(?m)^\s*counter ([a-z0-9_]+) \{ \}`)
	names := func(outer bool) []string {
		out := []string{}
		for _, m := range declared.FindAllStringSubmatch(poolPolicy("acpn_000000000000", "tap0", "acpi0000000000", outer, persistentPoolAddresses(3), runtimeprofile.DefaultNetworkLimits()), -1) {
			out = append(out, m[1])
		}
		sort.Strings(out)
		return out
	}
	if got := names(false); !reflect.DeepEqual(got, allowProbeNamespaceCounters) {
		t.Fatal("namespace table counters", got)
	}
	if got := names(true); !reflect.DeepEqual(got, allowProbeHostCounters) {
		t.Fatal("host table counters", got)
	}
	keys := AllowProbeRetryCounterKeys()
	if len(keys) != 18 || !sort.StringsAreSorted(keys) {
		t.Fatal(keys)
	}
}

// validRetryNetwork is a complete passing network whose dns-allow passed on
// its retried second attempt.
func validRetryNetwork() *NetworkEvidence {
	quiet := quietAllowCounters()
	n := &NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, AllowRetry: &AllowProbeRetry{Stage: "dns-allow", BackoffMS: 1000, CountersBaseline: quiet, CountersAtRetry: cloneCounters(quiet), Attempts: []AllowProbeAttempt{{ExitCode: 1, DurationMS: 3000}, {DurationMS: 120, Passed: true}}}}
	completeDenies(n)
	return n
}

// T18: allowRetryConsistent refuses each malformed record, and each refusal
// makes the network fail; it accepts the valid record and both failing forms.
func TestAllowRetryConsistencyRule(t *testing.T) {
	if n := validRetryNetwork(); !n.Passed() || !qualificationNetworkPassed(n) {
		t.Fatal("valid record refused")
	}
	for name, mutate := range map[string]func(*NetworkEvidence){
		"one attempt": func(n *NetworkEvidence) { n.AllowRetry.Attempts = n.AllowRetry.Attempts[:1] },
		"three attempts": func(n *NetworkEvidence) {
			n.AllowRetry.Attempts = append(n.AllowRetry.Attempts, n.AllowRetry.Attempts[1])
		},
		"no attempts":          func(n *NetworkEvidence) { n.AllowRetry.Attempts = nil },
		"deny stage":           func(n *NetworkEvidence) { n.AllowRetry.Stage = "private-deny" },
		"config stage":         func(n *NetworkEvidence) { n.AllowRetry.Stage = "net-config" },
		"unknown stage":        func(n *NetworkEvidence) { n.AllowRetry.Stage = "dns" },
		"attempt 1 passed":     func(n *NetworkEvidence) { n.AllowRetry.Attempts[0].Passed = true },
		"attempt 1 exit 0":     func(n *NetworkEvidence) { n.AllowRetry.Attempts[0].ExitCode = 0 },
		"maps differ in value": func(n *NetworkEvidence) { n.AllowRetry.CountersAtRetry["ns/other_drops"]++ },
		"maps differ in key":   func(n *NetworkEvidence) { delete(n.AllowRetry.CountersAtRetry, "host/other_drops") },
		"both maps lack key": func(n *NetworkEvidence) {
			delete(n.AllowRetry.CountersAtRetry, "host/other_drops")
			delete(n.AllowRetry.CountersBaseline, "host/other_drops")
		},
		"both maps extra key": func(n *NetworkEvidence) {
			n.AllowRetry.CountersAtRetry["ns/x"] = 0
			n.AllowRetry.CountersBaseline["ns/x"] = 0
		},
		"nil snapshots": func(n *NetworkEvidence) { n.AllowRetry.CountersAtRetry, n.AllowRetry.CountersBaseline = nil, nil },
		"snapshot above final": func(n *NetworkEvidence) {
			n.AllowRetry.CountersAtRetry["ns/other_drops"] = 4
			n.AllowRetry.CountersBaseline["ns/other_drops"] = 4
		},
		"final lacks counter":    func(n *NetworkEvidence) { delete(n.Counters, "conn_limit_drops") },
		"backoff 0":              func(n *NetworkEvidence) { n.AllowRetry.BackoffMS = 0 },
		"backoff 2000":           func(n *NetworkEvidence) { n.AllowRetry.BackoffMS = 2000 },
		"flag false":             func(n *NetworkEvidence) { n.DNS = false },
		"attempt 2 exit":         func(n *NetworkEvidence) { n.AllowRetry.Attempts[1].ExitCode = 1 },
		"attempt 2 timed out":    func(n *NetworkEvidence) { n.AllowRetry.Attempts[1].TimedOut = true },
		"attempt 2 failed":       func(n *NetworkEvidence) { n.AllowRetry.Attempts[1].Passed = false },
		"attempt 1 over 3500":    func(n *NetworkEvidence) { n.AllowRetry.Attempts[0].DurationMS = 3501 },
		"attempt 1 exit 256":     func(n *NetworkEvidence) { n.AllowRetry.Attempts[0].ExitCode = 256 },
		"attempt 1 exit -2":      func(n *NetworkEvidence) { n.AllowRetry.Attempts[0].ExitCode = -2 },
		"attempt 1 negative":     func(n *NetworkEvidence) { n.AllowRetry.Attempts[0].DurationMS = -1 },
		"attempt 2 over 5000":    func(n *NetworkEvidence) { n.AllowRetry.Attempts[1].DurationMS = 5001 },
		"attempt 2 negative":     func(n *NetworkEvidence) { n.AllowRetry.Attempts[1].DurationMS = -1 },
		"failed stage is stage":  func(n *NetworkEvidence) { n.FailedStage = "dns-allow" },
		"other stage flag false": func(n *NetworkEvidence) { n.AllowRetry.Stage = "http-allow"; n.HTTP = false },
	} {
		n := validRetryNetwork()
		mutate(n)
		if n.allowRetryConsistent() || n.Passed() || qualificationNetworkPassed(n) {
			t.Fatal(name, "accepted")
		}
		r := qualificationReceiptFixture()
		r.Evidence.Network = n
		if r.ValidSmokeEvidence() || r.ValidQualificationEvidence() {
			t.Fatal(name, "receipt accepted")
		}
	}
	// T5: attempt 2 failed at the retried stage.
	n := validRetryNetwork()
	n.DNS, n.HTTP, n.TCP443, n.FailedStage, n.Counters = false, false, false, "dns-allow", nil
	n.PrivateDenied, n.MetadataDenied, n.GatewayDenied, n.OtherPortDenied, n.SpoofedIPDenied, n.SpoofedMACDenied, n.IPv6Denied = false, false, false, false, false, false, false
	n.AllowRetry.Attempts[1] = AllowProbeAttempt{ExitCode: 1, DurationMS: 200}
	if !n.allowRetryConsistent() || n.Passed() {
		t.Fatal("T5 form")
	}
	n.FailedStage = "http-allow"
	if n.allowRetryConsistent() {
		t.Fatal("failed attempt 2 with another failed_stage accepted")
	}
	// A record never names a deny or configuration stage, even in the
	// failing form whose failed_stage is that stage.
	for _, stage := range []string{"private-deny", "metadata-deny", "gateway-deny", "port-deny", "inter-vm-deny", "spoof-ip-deny", "ipv6-deny", "spoof-mac-deny", "net-config", "spoof-ip-config", "ipv6-config", "restore-ip", "restore-network"} {
		n.AllowRetry.Stage, n.FailedStage = stage, stage
		if n.allowRetryConsistent() {
			t.Fatal("retry record for", stage, "accepted")
		}
	}
	// T6: attempt 2 passed and a later stage failed.
	n = validRetryNetwork()
	n.HTTP, n.TCP443, n.FailedStage, n.Counters = false, false, "http-allow", nil
	if !n.allowRetryConsistent() || n.Passed() {
		t.Fatal("T6 form")
	}
	// A deny stage failing after a passing retry, with the final read: the
	// monotonic check still applies.
	n = validRetryNetwork()
	n.SpoofedMACDenied, n.FailedStage = false, "spoof-mac-deny"
	if !n.allowRetryConsistent() {
		t.Fatal("later deny failure form")
	}
	n.Counters["other_drops"] = 0
	n.AllowRetry.CountersAtRetry["ns/other_drops"], n.AllowRetry.CountersBaseline["ns/other_drops"] = 1, 1
	if n.allowRetryConsistent() {
		t.Fatal("monotonic check skipped on a partial network")
	}
}

// T17: without a retry, evidence and receipts are byte-identical to the
// REV_S3 shape: the record and the profile field are omitempty.
func TestAllowRetryAbsentIsByteIdentical(t *testing.T) {
	r := qualificationReceiptFixture()
	current, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	var frozen revs3frozen.Receipt
	if e = revs3frozen.Decode(current, &frozen); e != nil {
		t.Fatal(e)
	}
	again, e := json.Marshal(frozen)
	if e != nil || !bytes.Equal(again, current) || bytes.Contains(current, []byte("allow_retry")) {
		t.Fatal(e, string(current))
	}
	p := Profile{Version: 1, Workspace: "/srv/shapebox", UID: 61001, GID: 61001, RestrictedNetwork: true}
	raw, _ := json.Marshal(p)
	var fp revs3frozen.Profile
	if e = revs3frozen.Decode(raw, &fp); e != nil {
		t.Fatal(e)
	}
	if again, _ = json.Marshal(fp); !bytes.Equal(again, raw) || bytes.Contains(raw, []byte("qualification_allow_probe_retry")) {
		t.Fatal(string(raw))
	}
	p.QualificationAllowProbeRetry = true
	if profileHash(p) == profileHash(Profile{Version: 1, Workspace: "/srv/shapebox", UID: 61001, GID: 61001, RestrictedNetwork: true}) {
		t.Fatal("opt-in does not change the profile digest")
	}
}

// T27: a REV_S3 strict reader accepts a receipt without a retry and refuses
// one with a retry.
func TestAllowRetryRefusedByREVS3Readers(t *testing.T) {
	r := qualificationReceiptFixture()
	r.Evidence.Network = validRetryNetwork()
	raw, _ := json.Marshal(r)
	var frozen revs3frozen.Receipt
	if e := revs3frozen.Decode(raw, &frozen); e == nil || !strings.Contains(e.Error(), "allow_retry") {
		t.Fatal("REV_S3 reader accepted a retry record", e)
	}
	var current Receipt
	if e := decode(raw, &current); e != nil || !reflect.DeepEqual(current.Evidence.Network.AllowRetry, r.Evidence.Network.AllowRetry) {
		t.Fatal(e)
	}
	if !current.ValidQualificationEvidence() {
		t.Fatal("decoded retried receipt invalid")
	}
}

// T28: a REV_S3 helper refuses a profile with the opt-in, and accepts one
// without it; the current decoder accepts both.
func TestAllowRetryProfileRefusedByREVS3Helper(t *testing.T) {
	without := []byte(`{"restricted_network":true,"version":1,"workspace":"/srv/shapebox","uid":61001,"gid":61001,"firecracker":{"path":"","sha256":""},"jailer":{"path":"","sha256":""},"kernel":{"path":"","sha256":""},"rootfs":{"path":"","sha256":""},"data_disk":{"path":"","sha256":""}}`)
	with := bytes.Replace(without, []byte(`{"restricted_network":true`), []byte(`{"qualification_allow_probe_retry":true,"restricted_network":true`), 1)
	var fp revs3frozen.Profile
	if e := revs3frozen.Decode(without, &fp); e != nil {
		t.Fatal(e)
	}
	if e := revs3frozen.Decode(with, &fp); e == nil {
		t.Fatal("REV_S3 helper loaded an opt-in profile")
	}
	var p Profile
	if e := decode(with, &p); e != nil || !p.QualificationAllowProbeRetry {
		t.Fatal(e)
	}
	if raw, _ := json.Marshal(p); !bytes.Equal(raw, with) {
		t.Fatal(string(raw))
	}
}

// The opt-in is valid only with the restricted network.
func TestAllowRetryProfileRequiresRestrictedNetwork(t *testing.T) {
	p := Profile{Version: 1, UID: 61001, GID: 61001, Workspace: "/nonexistent", QualificationAllowProbeRetry: true}
	if e := validateProfile(context.Background(), p); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
}

// Only the qualification lane's network may retry: sessions, checkpoint
// resume and ordinary profiles never do, whatever the profile says (T16's
// construction half; the Linux wiring test runs the probe).
func TestAllowRetryOnlyForOptedInQualificationLane(t *testing.T) {
	for _, c := range []struct {
		lane, optIn, want bool
	}{{true, true, true}, {true, false, false}, {false, true, false}, {false, false, false}} {
		p := Profile{QualificationAllowProbeRetry: c.optIn}
		if c.lane {
			p = qualificationLaneProfile(p)
		}
		if got := allowRetryEnabled(p); got != c.want {
			t.Fatal(c, got)
		}
	}
}

func qualificationReceiptFixture() Receipt {
	g := HostGeneration{Version: 1, BootID: "11111111-2222-4333-8444-555555555555", MachineIDHash: strings.Repeat("a", 64), Architecture: "amd64", Kernel: "6.12", CPUIdentitySHA256: strings.Repeat("b", 64), HelperSHA256: strings.Repeat("c", 64), ProfileSHA256: strings.Repeat("d", 64), WorkspaceInode: 7, FilesystemType: 0x58465342, PreflightPolicySHA256: strings.Repeat("e", 64), Artifacts: validArtifactPolicyFixture(strings.Repeat("c", 64))}
	start := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	network := validRetryNetwork()
	network.AllowRetry = nil
	return Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: strings.Repeat("0", 31) + "1", ProfileSHA256: g.ProfileSHA256, HostGeneration: &g, GenerationSHA256: g.hash(), StartedAt: start, CompletedAt: start.Add(16 * time.Second), Success: true, Evidence: Evidence{Storage: &StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, GuestReady: true, GuestBootID: "11111111-2222-4333-8444-555555555556", BlockProbeVerified: true, CleanupVerified: true, VMState: "Running", RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}, Network: network}}
}

func validArtifactPolicyFixture(helper string) *RuntimeArtifacts {
	return &RuntimeArtifacts{Architecture: "amd64", Helper: helper, Firecracker: strings.Repeat("1", 64), Jailer: strings.Repeat("2", 64), Kernel: strings.Repeat("3", 64), RootFS: strings.Repeat("4", 64), DataDisk: strings.Repeat("5", 64)}
}

// T5 (receipt half) and T20: the journal keeps the record exactly; a replay
// returns the identical receipt and never reruns the smoke.
func TestAllowRetryJournalReceiptAndReplay(t *testing.T) {
	for _, passing := range []bool{true, false} {
		p, f := fixture(t)
		p.RestrictedNetwork = true
		f.e.Network = validRetryNetwork()
		if !passing {
			n := f.e.Network
			n.DNS, n.HTTP, n.TCP443, n.FailedStage, n.Counters = false, false, false, "dns-allow", nil
			n.PrivateDenied, n.MetadataDenied, n.GatewayDenied, n.OtherPortDenied, n.SpoofedIPDenied, n.SpoofedMACDenied, n.IPv6Denied = false, false, false, false, false, false, false
			n.AllowRetry.Attempts[1] = AllowProbeAttempt{ExitCode: 1, DurationMS: 150}
			f.err = errors.New("network guest execution failed")
		}
		r, e := run(context.Background(), p, testID, f, fixedGeneration)
		if e != nil || r.Success != passing || r.Evidence.Network.AllowRetry == nil || !r.Evidence.CleanupVerified || (!passing && r.ErrorCode != "smoke_failed") {
			t.Fatal(passing, r, e)
		}
		raw, e := os.ReadFile(filepath.Join(p.Workspace, "operations", testID+".receipt.json"))
		if e != nil || !bytes.Contains(raw, []byte(`"allow_retry":{"stage":"dns-allow","backoff_ms":1000`)) {
			t.Fatal(e, string(raw))
		}
		again, e := run(context.Background(), p, testID, f, fixedGeneration)
		if e != nil || !reflect.DeepEqual(r, again) || f.calls != 1 {
			t.Fatal("retried receipt not replayed exactly", e, f.calls)
		}
	}
}

type crashingRunner struct{ calls int }

func (c *crashingRunner) Run(context.Context, Profile, string) (Evidence, error) {
	c.calls++
	panic("helper killed between allow-probe attempts")
}

// T19: a crash between the attempts leaves an intent without a receipt,
// which blocks the lane: the existing recovery path applies.
func TestAllowRetryCrashBetweenAttemptsBlocksLane(t *testing.T) {
	p, f := fixture(t)
	p.RestrictedNetwork = true
	crash := &crashingRunner{}
	func() {
		defer func() { _ = recover() }()
		_, _ = run(context.Background(), p, testID, crash, fixedGeneration)
	}()
	if _, e := os.Stat(filepath.Join(p.Workspace, "operations", testID+".intent.json")); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(p.Workspace, "operations", testID+".receipt.json")); !os.IsNotExist(e) {
		t.Fatal("receipt written by a crashed run", e)
	}
	for _, id := range []string{testID, "1123456789abcdef0123456789abcdef"} {
		if _, e := run(context.Background(), p, id, f, fixedGeneration); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal(id, e)
		}
	}
	if crash.calls != 1 || f.calls != 0 {
		t.Fatal("relaunched after a crash", crash.calls, f.calls)
	}
}

func TestIPv6ObservationReceiptCompatibility(t *testing.T) {
	r := qualificationReceiptFixture()
	r.Evidence.Network = validRetryNetwork()
	r.Evidence.Network.AllowRetry = nil
	if !r.ValidQualificationEvidence() {
		t.Fatal("invalid baseline")
	}
	original, err := json.Marshal(r)
	if err != nil || bytes.Contains(original, []byte("ipv6_observation")) {
		t.Fatal("diagnostic in baseline", err)
	}
	for _, v := range []IPv6Observation{IPv6ObservationIncomplete, IPv6ObservationUnverified, "unknown"} {
		n := r.Evidence.Network
		n.IPv6Observation = v
		if n.Passed() || r.ValidQualificationEvidence() {
			t.Fatal("contradictory evidence passed")
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var frozen revs3frozen.Receipt
		if e := revs3frozen.Decode(raw, &frozen); e == nil || !strings.Contains(e.Error(), "ipv6_observation") {
			t.Fatal("older reader did not reject extension", e)
		}
	}
}
