//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestprotocol"
)

// probeHost fakes the two claim tables and the namespace link listing that
// PersistentNetwork.Probe reads, and the guest that runs its probes. Deny
// probes fail and count a drop in the namespace table, as the real policy
// does, unless a test overrides them.
type probeHost struct {
	t          *testing.T
	table      string
	ns, host   map[string]uint64
	nsReads    int
	hostReads  int
	execs      map[string]int
	order      []string
	guest      map[string][]func() error // per probe ID, per attempt
	failLinks  bool
	sleeps     int
	afterSleep func()
	// probe models the deny-probe table (nil: absent); probeArgs records
	// each deny probe's guest command.
	probe                       map[string]uint64
	probeInstalls, probeDeletes int
	failProbeDelete             bool
	probeArgs                   map[string][]string
}

var denyCounter = map[string][]string{"private-deny": {"private_drops"}, "metadata-deny": {"private_drops"}, "gateway-deny": {"host_drops"}, "port-deny": {"other_drops"}, "inter-vm-deny": {"private_drops"}, "spoof-ip-deny": {"ip_spoof_drops"}, "ipv6-deny": {"ipv6_drops"}, "spoof-mac-deny": {"mac_spoof_drops", "mac_spoof_ipv4_drops"}}

func newProbeHost(t *testing.T, n *PersistentNetwork) *probeHost {
	h := newProbeHostTable(t, n.net.table)
	n.net.executor = h.run
	n.probeExec = h.exec
	n.probeSleep = func(ctx context.Context, d time.Duration) error {
		if d != time.Second {
			t.Fatal("pause", d)
		}
		h.sleeps++
		if h.afterSleep != nil {
			h.afterSleep()
		}
		return ctx.Err()
	}
	return h
}

func newProbeHostTable(t *testing.T, table string) *probeHost {
	h := &probeHost{t: t, table: table, ns: map[string]uint64{}, host: map[string]uint64{}, execs: map[string]int{}, guest: map[string][]func() error{}, probeArgs: map[string][]string{}}
	for _, name := range allowProbeNamespaceCounters {
		h.ns[name] = 0
	}
	for _, name := range allowProbeHostCounters {
		h.host[name] = 0
	}
	return h
}

var probeHostCounter = regexp.MustCompile(`(?m)^ counter ([a-z0-9_]+) \{ \}$`)

func (h *probeHost) run(_ context.Context, input string, binary string, args ...string) ([]byte, error) {
	inNS := false
	if binary == "/usr/sbin/ip" && len(args) >= 4 && args[0] == "netns" && args[1] == "exec" {
		inNS, binary, args = true, args[3], args[4:]
	}
	joined := strings.Join(args, " ")
	switch {
	case inNS && binary == "/usr/sbin/ip" && joined == "-j link show":
		if h.failLinks {
			return nil, errors.New("bounded network command failed")
		}
		return []byte(`[{"ifname":"lo","ifindex":1},{"ifname":"tap0","ifindex":3,"address":"06:11:22:33:44:55"}]`), nil
	case inNS && binary == "/usr/sbin/nft" && joined == "-j list tables":
		objects := []any{map[string]any{"table": map[string]any{"family": "inet", "name": h.table}}, map[string]any{"table": map[string]any{"family": "arp", "name": h.table}}}
		if h.probe != nil {
			objects = append(objects, map[string]any{"table": map[string]any{"family": "inet", "name": denyProbeTable}})
		}
		return json.Marshal(map[string]any{"nftables": objects})
	case inNS && binary == "/usr/sbin/nft" && joined == "-f -":
		if h.probe != nil || !strings.HasPrefix(input, "create table inet "+denyProbeTable+"\n") {
			return nil, errors.New("bounded network command failed")
		}
		h.probe, h.probeInstalls = map[string]uint64{}, h.probeInstalls+1
		h.order = append(h.order, "probe-table-install")
		for _, m := range probeHostCounter.FindAllStringSubmatch(input, -1) {
			h.probe[m[1]] = 0
		}
		return nil, nil
	case inNS && binary == "/usr/sbin/nft" && joined == "-j list table inet "+denyProbeTable:
		if h.probe == nil {
			return nil, errors.New("bounded network command failed")
		}
		objects := []any{map[string]any{"table": map[string]any{"family": "inet", "name": denyProbeTable}}}
		for name, packets := range h.probe {
			objects = append(objects, map[string]any{"counter": map[string]any{"family": "inet", "table": denyProbeTable, "name": name, "packets": packets, "bytes": packets * 60}})
		}
		return json.Marshal(map[string]any{"nftables": objects})
	case inNS && binary == "/usr/sbin/nft" && joined == "delete table inet "+denyProbeTable:
		if h.probe == nil || h.failProbeDelete {
			return nil, errors.New("bounded network command failed")
		}
		h.probe, h.probeDeletes = nil, h.probeDeletes+1
		h.order = append(h.order, "probe-table-delete")
		return nil, nil
	case binary == "/usr/sbin/nft" && joined == "-j list table inet "+h.table:
		counters := h.host
		if inNS {
			counters, h.nsReads = h.ns, h.nsReads+1
		} else {
			h.hostReads++
		}
		objects := []any{map[string]any{"table": map[string]any{"family": "inet", "name": h.table}}}
		for name, packets := range counters {
			objects = append(objects, map[string]any{"counter": map[string]any{"family": "inet", "table": h.table, "name": name, "packets": packets, "bytes": packets * 60}})
		}
		return json.Marshal(map[string]any{"nftables": objects})
	}
	return nil, fmt.Errorf("unexpected %s %s", binary, joined)
}

func (h *probeHost) exec(_ context.Context, _, id string, argv []string) ([]byte, error) {
	n := h.execs[id]
	h.execs[id]++
	h.order = append(h.order, id)
	if _, deny := denyCounter[id]; deny {
		h.probeArgs[id] = argv
	}
	if steps := h.guest[id]; n < len(steps) {
		return nil, steps[n]()
	}
	if counters, deny := denyCounter[id]; deny {
		for _, name := range counters {
			h.ns[name]++
		}
		// The probe's own packet reached the dropping chain and stopped there.
		if h.probe != nil {
			h.probe[denyProbeCounter(id, "before")]++
		}
		return nil, &allowProbeCommandFailure{ExitCode: 1, err: errors.New("network guest execution failed (exit=1)")}
	}
	return nil, nil
}

func probeFixture(t *testing.T, profile Profile) (*PersistentNetwork, *probeHost) {
	t.Helper()
	id := "0123456789abcdef0123456789abcdef"
	profile.networkWorkspace = privatePoolWorkspace(t)
	namespace := "ac-persistent-" + id
	if profile.qualificationNetwork {
		namespace = "ac-qualification-" + id
	}
	n, e := newProfilePersistentNetwork(profile, id, namespace)
	if e != nil {
		t.Fatal(e)
	}
	n.claim.Slot, n.allocated, n.active = 3, true, true
	return n, newProbeHost(t, n)
}

func optedInLane() Profile {
	return qualificationLaneProfile(Profile{Version: 1, RestrictedNetwork: true, QualificationAllowProbeRetry: true})
}

func probeCtx(t *testing.T) (context.Context, *[]AllowProbeRetryEvent) {
	t.Helper()
	events := &[]AllowProbeRetryEvent{}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	return withAllowProbeRetryReport(ctx, func(e AllowProbeRetryEvent) { *events = append(*events, e) }), events
}

func failOnce(exit int) []func() error {
	return []func() error{func() error {
		return &allowProbeCommandFailure{ExitCode: exit, err: fmt.Errorf("network guest execution failed (exit=%d)", exit)}
	}}
}

// The whole probe passes on an opted-in lane, and an allow blip is retried
// with both tables in the record (the "read only the namespace table"
// mutation leaves the key set incomplete and refuses the retry).
func TestPersistentProbeRetriesAllowBlipOnOptedInLane(t *testing.T) {
	n, h := probeFixture(t, optedInLane())
	if !n.allowRetry {
		t.Fatal("opted-in lane network does not retry")
	}
	h.guest["dns-allow"] = failOnce(1)
	ctx, events := probeCtx(t)
	result, e := n.Probe(ctx, "/nonexistent/vsock")
	if e != nil || !qualificationNetworkPassed(result) || persistentNetworkPassed(result) {
		t.Fatalf("%v %+v", e, result)
	}
	r := result.AllowRetry
	if r == nil || r.Stage != "dns-allow" || h.execs["dns-allow"] != 2 || h.sleeps != 1 || !reflect.DeepEqual(r.CountersBaseline, r.CountersAtRetry) {
		t.Fatalf("%+v %v", r, h.execs)
	}
	if !allowProbeCounterKeySet(r.CountersAtRetry) || r.CountersAtRetry["host/other_drops"] != 0 {
		t.Fatal("record lacks the host table", r.CountersAtRetry)
	}
	if h.hostReads != 2 || len(*events) != 1 || (*events)[0].Outcome != "passed" || (*events)[0].OperationID != n.claim.ID {
		t.Fatal(h.hostReads, *events)
	}
	for id, count := range h.execs {
		if id != "dns-allow" && count != 1 {
			t.Fatal(id, count)
		}
	}
}

// A drop counted only by the host-namespace table during the pause refuses
// the retry at the Probe level.
func TestPersistentProbeHostTableDropRefusesRetry(t *testing.T) {
	n, h := probeFixture(t, optedInLane())
	h.guest["http-allow"] = failOnce(1)
	h.afterSleep = func() { h.host["other_drops"]++ }
	ctx, events := probeCtx(t)
	result, e := n.Probe(ctx, "/nonexistent/vsock")
	if e == nil || result.FailedStage != "http-allow" || result.AllowRetry != nil || h.execs["http-allow"] != 1 {
		t.Fatal(e, result)
	}
	if len(*events) != 1 || !reflect.DeepEqual((*events)[0].ChangedCounters, []string{"host/other_drops"}) {
		t.Fatal(*events)
	}
}

// T13 and T14: a deny probe that connects, or that fails without its counter
// increasing, fails at once with exactly one exec, even with the opt-in on.
func TestPersistentProbeDenyProbesNeverRetry(t *testing.T) {
	for id := range denyCounter {
		for _, mode := range []string{"connects", "uncounted"} {
			n, h := probeFixture(t, optedInLane())
			if mode == "connects" {
				h.guest[id] = []func() error{func() error { return nil }}
			} else {
				h.guest[id] = failOnce(1)
			}
			ctx, _ := probeCtx(t)
			result, e := n.Probe(ctx, "/nonexistent/vsock")
			if e == nil || result.FailedStage != id || h.execs[id] != 1 || h.sleeps != 0 {
				t.Fatal(id, mode, e, result.FailedStage, h.execs)
			}
			if result.AllowRetry != nil || qualificationNetworkPassed(result) {
				t.Fatal(id, mode, "deny failure passed or recorded")
			}
		}
	}
}

// T15: every configuration step fails once and is never retried.
func TestPersistentProbeConfigurationStepsNeverRetry(t *testing.T) {
	for _, id := range []string{"net-config", "spoof-ip-config", "ipv6-config", "restore-ip"} {
		n, h := probeFixture(t, optedInLane())
		h.guest[id] = failOnce(1)
		ctx, _ := probeCtx(t)
		result, e := n.Probe(ctx, "/nonexistent/vsock")
		if e == nil || result.FailedStage != id || h.execs[id] != 1 || h.sleeps != 0 || result.AllowRetry != nil {
			t.Fatal(id, e, result.FailedStage, h.execs)
		}
	}
	n, h := probeFixture(t, optedInLane())
	h.guest["restore-network"] = failOnce(1)
	ctx, _ := probeCtx(t)
	if result, e := n.Probe(ctx, "/nonexistent/vsock"); e == nil || result.FailedStage != "restore-network" || h.execs["restore-network"] != 1 {
		t.Fatal(e, h.execs)
	}
	n, h = probeFixture(t, optedInLane())
	h.failLinks = true
	if result, e := n.Probe(ctx, "/nonexistent/vsock"); e == nil || result.FailedStage != "gateway-mac-observation" || len(h.order) != 0 {
		t.Fatal(e, h.order)
	}
}

// T16 and T12: persistent sessions, checkpoint resume and a lane that did
// not opt in keep single-shot allow probes, and read no counters for them.
func TestPersistentProbeSessionsNeverRetry(t *testing.T) {
	for name, profile := range map[string]Profile{
		"session with opt-in": {Version: 1, RestrictedNetwork: true, QualificationAllowProbeRetry: true},
		"lane without opt-in": qualificationLaneProfile(Profile{Version: 1, RestrictedNetwork: true}),
	} {
		for _, stage := range allowProbeOrder {
			n, h := probeFixture(t, profile)
			if n.allowRetry {
				t.Fatal(name, "retry enabled")
			}
			h.guest[stage] = failOnce(1)
			ctx, events := probeCtx(t)
			result, e := n.Probe(ctx, "/nonexistent/vsock")
			if e == nil || result.FailedStage != stage || h.execs[stage] != 1 || h.sleeps != 0 || result.AllowRetry != nil || len(*events) != 0 {
				t.Fatal(name, stage, e, h.execs)
			}
			if h.hostReads != 0 || h.nsReads != 0 {
				t.Fatal(name, stage, "counter reads without the opt-in", h.hostReads, h.nsReads)
			}
		}
		n, h := probeFixture(t, profile)
		ctx, _ := probeCtx(t)
		if result, e := n.Probe(ctx, "/nonexistent/vsock"); e != nil || !persistentNetworkPassed(result) || h.hostReads != 0 {
			t.Fatal(name, e, h.hostReads)
		}
	}
	// A checkpoint restore launches from the checkpoint's own profile,
	// never the lane's.
	n, _ := probeFixture(t, Profile{Version: 1, RestrictedNetwork: true, QualificationAllowProbeRetry: true, PersistentNetworkMode: "restricted_ipv4_egress"})
	if n.allowRetry {
		t.Fatal("restore network retries")
	}
}

// Only a complete, well-formed command failure is typed as retryable.
func TestPoolProbeResultTypesOnlyCommandFailures(t *testing.T) {
	for name, c := range map[string]struct {
		exec  *guestprotocol.ExecResult
		typed bool
	}{
		"exit":      {&guestprotocol.ExecResult{ExitCode: 1}, true},
		"timed out": {&guestprotocol.ExecResult{ExitCode: -1, TimedOut: true}, true},
		"canceled":  {&guestprotocol.ExecResult{ExitCode: 1, Canceled: true}, false},
		"truncated": {&guestprotocol.ExecResult{ExitCode: 1, Truncated: true}, false},
		"oversize":  {&guestprotocol.ExecResult{ExitCode: 1, Stderr: []byte(strings.Repeat("x", 4097))}, false},
		"missing":   {nil, false},
	} {
		e := poolProbeResultError(guestprotocol.Response{Exec: c.exec})
		var failure *allowProbeCommandFailure
		if e == nil || errors.As(e, &failure) != c.typed {
			t.Fatal(name, e)
		}
		if c.typed && (failure.ExitCode != c.exec.ExitCode || failure.TimedOut != c.exec.TimedOut || !strings.Contains(e.Error(), "network guest execution failed")) {
			t.Fatal(name, failure)
		}
	}
	// A guest request that cannot connect is a transport failure.
	if _, e := poolProbeExec(context.Background(), "/nonexistent/vsock", "dns-allow", []string{"/bin/busybox", "true"}); e == nil || errors.As(e, new(*allowProbeCommandFailure)) {
		t.Fatal(e)
	}
}

// allowProbeCounters reads the namespace table through ip netns exec and
// the host table directly, and refuses a table without the guest counters.
func TestAllowProbeCountersReadsBothClaimTables(t *testing.T) {
	n, h := probeFixture(t, optedInLane())
	h.ns["other_drops"], h.host["private_drops"] = 7, 9
	m, e := n.allowProbeCounters(context.Background())
	if e != nil || !allowProbeCounterKeySet(m) || m["ns/other_drops"] != 7 || m["host/private_drops"] != 9 || m["host/other_drops"] != 0 || h.nsReads != 1 || h.hostReads != 1 {
		t.Fatal(e, m)
	}
	delete(h.host, "other_drops")
	if _, e = n.allowProbeCounters(context.Background()); e == nil {
		t.Fatal("host table without other_drops accepted")
	}
}

// The qualification lane hands the installed retry-event sink to the smoke
// it runs (the probe reads it from the run context); without one, nothing.
func TestRunQualificationPassesProbeRetryReport(t *testing.T) {
	f, _ := historyFleet(t)
	var events []AllowProbeRetryEvent
	if err := f.SetQualificationProbeRetryReport(func(e AllowProbeRetryEvent) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	policy := func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }
	stop := errors.New("stop")
	reached := 0
	execute := func(ctx context.Context, _ Profile, id string, _ PolicyObserver) (Receipt, error) {
		if report := allowProbeRetryReport(ctx); report != nil {
			reached++
			report(AllowProbeRetryEvent{OperationID: id, Outcome: "not_needed"})
		}
		return Receipt{}, stop
	}
	if _, err := f.runQualification(context.Background(), retentionID(700), policy, execute); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if reached != 1 || len(events) != 1 || events[0].OperationID != retentionID(700) {
		t.Fatal("sink not passed to the smoke", reached, events)
	}
	if err := f.SetQualificationProbeRetryReport(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.runQualification(context.Background(), retentionID(701), policy, execute); !errors.Is(err, stop) || reached != 1 {
		t.Fatal("sink after removal", err, reached)
	}
}
