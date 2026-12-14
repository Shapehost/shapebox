package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// vmmExitLookupError is the helper client's 409 lookup rejection as the
// report pass sees it: a typed class (VMMExitCauser) and an error text that
// must never leave the node.
type vmmExitLookupError struct{ class string }

func (e *vmmExitLookupError) Error() string { return "helper probe rejected: guest-console-marker" }
func (e *vmmExitLookupError) VMMExitClass() (string, bool) {
	return e.class, e.class != ""
}

type vmmExitCP struct {
	mu      sync.Mutex
	bodies  [][]byte
	status  int
	body    string
	unknown []string
	// notRecorded makes a 200 answer {"recorded":false}.
	notRecorded bool
}

func (s *vmmExitCP) reports() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.bodies...)
}

// vmmExitClient returns a client with one received assignment whose helper
// lookup answers *lookup, against a CP that answers the vmm-exit route with
// cp.status (200: recorded).
func vmmExitClient(t *testing.T, command machines.Command, lookup *error, cp *vmmExitCP) *Client {
	t.Helper()
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		if r.URL.Path != "/v1/nodes/commands/vmm-exit" {
			cp.unknown = append(cp.unknown, r.URL.Path)
			http.Error(w, "unexpected", 500)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		cp.bodies = append(cp.bodies, raw)
		if cp.status != 200 {
			http.Error(w, cp.body, cp.status)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"recorded": !cp.notRecorded, "replayed": len(cp.bodies) > 1})
	}))
	c := open()
	t.Cleanup(func() { c.Close() })
	seedRuntimeInbox(t, c, command)
	configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		return nil, *lookup
	}, nil, nil)
	return c
}

func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &logs
}

// INS-40: a classified dead VMM is reported once for the node's own
// operation with exactly the fixed fields; the lookup failure still fails
// the pass, and nothing else reaches the CP.
func TestReconcileRuntimesReportsClassifiedVMMExitOnce(t *testing.T) {
	command := testAssignedCommand()
	lookup := error(&vmmExitLookupError{class: hostruntime.VMMExitOOMOwnLimit})
	cp := &vmmExitCP{status: 200}
	c := vmmExitClient(t, command, &lookup, cp)
	logs := captureSlog(t)
	for i := 0; i < 3; i++ {
		if e := c.ReconcileRuntimes(context.Background()); e == nil || !errors.Is(e, lookup) {
			t.Fatalf("pass %d: lookup failure no longer fails the pass: %v", i, e)
		}
	}
	bodies := cp.reports()
	if len(bodies) != 1 || len(cp.unknown) != 0 {
		t.Fatalf("reports %d, other CP calls %v", len(bodies), cp.unknown)
	}
	var fields map[string]any
	if e := json.Unmarshal(bodies[0], &fields); e != nil {
		t.Fatal(e)
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "class,command_sha256,operation_id,version" {
		t.Fatal("report carries other fields", keys)
	}
	var got machines.VMMExitReport
	d := json.NewDecoder(bytes.NewReader(bodies[0]))
	d.DisallowUnknownFields()
	if d.Decode(&got) != nil {
		t.Fatal("undecodable report")
	}
	if want := (machines.VMMExitReport{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Class: hostruntime.VMMExitOOMOwnLimit}); got != want {
		t.Fatalf("report\n got %+v\nwant %+v", got, want)
	}
	out := logs.String()
	if strings.Count(out, `"msg":"persistent_vmm_exit_observed"`) != 1 || strings.Count(out, `"msg":"persistent_vmm_exit_report"`) != 1 || !strings.Contains(out, `"outcome":"recorded"`) || !strings.Contains(out, `"class":"oom_killed_own_limit"`) {
		t.Fatal("journal", out)
	}
	// Provenance: the helper's error text never leaves the node, in the
	// report or the node's own events.
	if bytes.Contains(bodies[0], []byte("guest-console-marker")) || strings.Contains(out, "guest-console-marker") {
		t.Fatal("helper error text carried", string(bodies[0]), out)
	}

	// A later, different class (for example once the owner is reaped) is
	// reported once more.
	lookup = &vmmExitLookupError{class: hostruntime.VMMExitSignaled}
	c.ReconcileRuntimes(context.Background())
	c.ReconcileRuntimes(context.Background())
	if bodies = cp.reports(); len(bodies) != 2 || !bytes.Contains(bodies[1], []byte(`"class":"signaled"`)) {
		t.Fatalf("class change: %d reports", len(bodies))
	}
}

// A REV_S3 helper sends no class, and an unclassified lookup failure or a
// suspended source sends nothing.
func TestReconcileRuntimesUnclassifiedLookupSendsNothing(t *testing.T) {
	command := testAssignedCommand()
	for name, lookup := range map[string]error{
		"rev_s3 helper": errors.New("helper probe rejected"),
		"empty class":   &vmmExitLookupError{},
		"invalid class": &vmmExitLookupError{class: "oom"},
		"suspended":     suspendedLookupError(command),
	} {
		t.Run(name, func(t *testing.T) {
			cp := &vmmExitCP{status: 200}
			c := vmmExitClient(t, command, &lookup, cp)
			logs := captureSlog(t)
			c.ReconcileRuntimes(context.Background())
			if n := len(cp.reports()); n != 0 || len(cp.unknown) != 0 {
				t.Fatal("report sent", n, cp.unknown)
			}
			if strings.Contains(logs.String(), "persistent_vmm_exit") {
				t.Fatal("event without a class", logs.String())
			}
		})
	}
}

// A CP without the route (REV_S3: 403 invalid_origin from its browser
// router; 404 from a CP without a store) and every other non-retryable
// refusal is sent once and logged once, never retried.
func TestReconcileRuntimesVMMExitRefusalIsNotRetried(t *testing.T) {
	command := testAssignedCommand()
	for _, tc := range []struct {
		status        int
		body, outcome string
	}{
		{403, `{"error":"invalid_origin"}`, `"outcome":"not_recorded","status":403`},
		{404, `{"error":"not_found"}`, `"outcome":"unsupported","status":404`},
		{400, `{"error":"invalid_request"}`, `"outcome":"not_recorded","status":400`},
		{409, `{"error":"conflict"}`, `"outcome":"not_recorded","status":409`},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			lookup := error(&vmmExitLookupError{class: hostruntime.VMMExitOOMAncestor})
			cp := &vmmExitCP{status: tc.status, body: tc.body}
			c := vmmExitClient(t, command, &lookup, cp)
			logs := captureSlog(t)
			for i := 0; i < 4; i++ {
				if e := c.ReconcileRuntimes(context.Background()); !errors.Is(e, lookup) {
					t.Fatal("pass outcome changed", e)
				}
			}
			// Even long after, a definitive refusal is not resent.
			c.lifecycleMu.Lock()
			a := c.vmmExits[command.OperationID]
			a.at = a.at.Add(-2 * vmmExitRetryInterval)
			c.vmmExits[command.OperationID] = a
			c.lifecycleMu.Unlock()
			c.ReconcileRuntimes(context.Background())
			if n := len(cp.reports()); n != 1 {
				t.Fatalf("reports %d, want exactly one", n)
			}
			out := logs.String()
			if strings.Count(out, `"msg":"persistent_vmm_exit_report"`) != 1 || !strings.Contains(out, tc.outcome) {
				t.Fatalf("want one %s line: %s", tc.outcome, out)
			}
		})
	}
}

// A retryable answer (5xx, 429) is retried, but no sooner than
// vmmExitRetryInterval, and logged again only when its outcome changes.
func TestReconcileRuntimesVMMExitRetryIsSpaced(t *testing.T) {
	command := testAssignedCommand()
	lookup := error(&vmmExitLookupError{class: hostruntime.VMMExitExited})
	cp := &vmmExitCP{status: 503, body: `{"error":"unavailable"}`}
	c := vmmExitClient(t, command, &lookup, cp)
	logs := captureSlog(t)
	age := func() {
		c.lifecycleMu.Lock()
		a := c.vmmExits[command.OperationID]
		a.at = a.at.Add(-vmmExitRetryInterval - time.Second)
		c.vmmExits[command.OperationID] = a
		c.lifecycleMu.Unlock()
	}
	c.ReconcileRuntimes(context.Background())
	c.ReconcileRuntimes(context.Background())
	if n := len(cp.reports()); n != 1 {
		t.Fatalf("retried inside the interval: %d", n)
	}
	age()
	c.ReconcileRuntimes(context.Background())
	if n := len(cp.reports()); n != 2 {
		t.Fatalf("not retried after the interval: %d", n)
	}
	if n := strings.Count(logs.String(), `"msg":"persistent_vmm_exit_report"`); n != 1 {
		t.Fatalf("unchanged retry outcome logged %d times", n)
	}
	cp.mu.Lock()
	cp.status = 200
	cp.mu.Unlock()
	age()
	c.ReconcileRuntimes(context.Background())
	age()
	c.ReconcileRuntimes(context.Background())
	if n := len(cp.reports()); n != 3 {
		t.Fatalf("recorded report resent: %d", n)
	}
	if !strings.Contains(logs.String(), `"outcome":"recorded"`) {
		t.Fatal(logs.String())
	}
	// #713 review: the class is journaled once, however often it is sent.
	if n := strings.Count(logs.String(), `"msg":"persistent_vmm_exit_observed"`); n != 1 {
		t.Fatalf("observation journaled %d times", n)
	}
}

// #713 review: a 200 that does not say recorded is final too, and logged
// as not recorded, without a status.
func TestReconcileRuntimesVMMExitUnrecordedAnswerIsFinal(t *testing.T) {
	command := testAssignedCommand()
	lookup := error(&vmmExitLookupError{class: hostruntime.VMMExitExited})
	cp := &vmmExitCP{status: 200, notRecorded: true}
	c := vmmExitClient(t, command, &lookup, cp)
	logs := captureSlog(t)
	c.ReconcileRuntimes(context.Background())
	c.lifecycleMu.Lock()
	a := c.vmmExits[command.OperationID]
	a.at = a.at.Add(-2 * vmmExitRetryInterval)
	c.vmmExits[command.OperationID] = a
	c.lifecycleMu.Unlock()
	c.ReconcileRuntimes(context.Background())
	if n := len(cp.reports()); n != 1 {
		t.Fatalf("reports %d, want one", n)
	}
	out := logs.String()
	if !strings.Contains(out, `"outcome":"not_recorded"}`) || strings.Contains(out, `"outcome":"recorded"`) {
		t.Fatal(out)
	}
}

func TestPruneVMMExitsForgetsRemovedOperations(t *testing.T) {
	c := &Client{vmmExits: map[string]vmmExitAttempt{"a": {done: true}, "b": {done: true}}}
	c.pruneVMMExits(map[string]machines.Command{"b": {}})
	if _, ok := c.vmmExits["a"]; ok || len(c.vmmExits) != 1 {
		t.Fatal(c.vmmExits)
	}
}

// #713 review: with lifecycle reconciliation (the installed configuration)
// the run loop never calls ReconcileRuntimes; the lifecycle lookup path
// reports the class too, once, sharing the report pass's record, and takes
// no desired-state action or helper start/stop on that assignment.
func TestReconcileLifecycleReportsClassifiedVMMExitOnce(t *testing.T) {
	command := testAssignedCommand()
	lookup := error(&vmmExitLookupError{class: hostruntime.VMMExitOOMOwnLimit})
	var mu sync.Mutex
	paths := map[string]int{}
	var bodies [][]byte
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths[r.URL.Path]++
		switch r.URL.Path {
		case "/v1/nodes/commands/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/commands/vmm-exit":
			raw, _ := io.ReadAll(r.Body)
			bodies = append(bodies, raw)
			json.NewEncoder(w).Encode(map[string]any{"recorded": true, "replayed": false})
		default:
			http.Error(w, "unexpected", 500)
		}
	}))
	c := open()
	t.Cleanup(func() { c.Close() })
	seedRuntimeInbox(t, c, command)
	helper := 0
	configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		return nil, lookup
	}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		helper++
		return hostruntime.PersistentStatus{}, errors.New("unexpected start")
	}, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
		helper++
		return hostruntime.PersistentStatus{}, errors.New("unexpected stop")
	})
	// A record of an operation no longer in the inbox is dropped by the
	// lifecycle pass as well.
	stale := strings.Repeat("f", 32)
	c.lifecycleMu.Lock()
	c.vmmExits = map[string]vmmExitAttempt{stale: {class: hostruntime.VMMExitExited, done: true}}
	c.lifecycleMu.Unlock()
	logs := captureSlog(t)
	for i := 0; i < 3; i++ {
		if e := c.ReconcileLifecycle(context.Background()); !errors.Is(e, lookup) {
			t.Fatalf("pass %d: lookup failure no longer fails the pass: %v", i, e)
		}
	}
	mu.Lock()
	lifecycleReports := len(bodies)
	mu.Unlock()
	if lifecycleReports != 1 {
		t.Fatalf("lifecycle reconciliation sent %d reports, want 1", lifecycleReports)
	}
	c.lifecycleMu.Lock()
	_, kept := c.vmmExits[stale]
	c.lifecycleMu.Unlock()
	if kept {
		t.Fatal("lifecycle pass kept a record of an operation outside the inbox")
	}
	c.ReconcileRuntimes(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 || !bytes.Contains(bodies[0], []byte(`"class":"oom_killed_own_limit"`)) || !bytes.Contains(bodies[0], []byte(command.OperationID)) {
		t.Fatalf("reports %d: %q", len(bodies), bodies)
	}
	if helper != 0 || paths["/v1/nodes/commands/desired"] != 0 || paths["/v1/nodes/commands/observe"] != 0 {
		t.Fatal("lifecycle acted on the dead VMM", helper, paths)
	}
	if n := strings.Count(logs.String(), `"msg":"persistent_vmm_exit_report"`); n != 1 {
		t.Fatalf("report outcome logged %d times", n)
	}
}

// #713 review: a 429 is retried like a 5xx, and neither is resent before
// the ten-minute floor, however often the pass runs.
func TestReconcileRuntimesVMMExitRetryFloor(t *testing.T) {
	command := testAssignedCommand()
	for _, status := range []int{429, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			lookup := error(&vmmExitLookupError{class: hostruntime.VMMExitExited})
			cp := &vmmExitCP{status: status, body: `{"error":"busy"}`}
			c := vmmExitClient(t, command, &lookup, cp)
			age := func(d time.Duration) {
				c.lifecycleMu.Lock()
				a := c.vmmExits[command.OperationID]
				a.at = a.at.Add(-d)
				c.vmmExits[command.OperationID] = a
				c.lifecycleMu.Unlock()
			}
			c.ReconcileRuntimes(context.Background())
			age(9 * time.Minute)
			c.ReconcileRuntimes(context.Background())
			if n := len(cp.reports()); n != 1 {
				t.Fatalf("resent before ten minutes: %d", n)
			}
			age(time.Minute + time.Second)
			c.ReconcileRuntimes(context.Background())
			if n := len(cp.reports()); n != 2 {
				t.Fatalf("%d answer not retried after ten minutes: %d", status, n)
			}
		})
	}
}

// #713 review: the report pass, like lifecycle reconciliation, drops the
// record of an operation that left the command inbox.
func TestReconcileRuntimesPrunesVMMExitRecord(t *testing.T) {
	command := testAssignedCommand()
	lookup := error(&vmmExitLookupError{class: hostruntime.VMMExitExited})
	c := vmmExitClient(t, command, &lookup, &vmmExitCP{status: 200})
	stale := strings.Repeat("f", 32)
	c.lifecycleMu.Lock()
	c.vmmExits = map[string]vmmExitAttempt{stale: {class: hostruntime.VMMExitExited, done: true}}
	c.lifecycleMu.Unlock()
	c.ReconcileRuntimes(context.Background())
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if _, kept := c.vmmExits[stale]; kept {
		t.Fatal("report pass kept a record of an operation outside the inbox")
	}
	if _, ok := c.vmmExits[command.OperationID]; !ok {
		t.Fatal("current operation's record dropped")
	}
}

// #713 review: the lifecycle lookup's budget may already be spent when the
// helper answers; the report gets its own bound and is still delivered.
func TestReportVMMExitOutlivesExpiredLookupContext(t *testing.T) {
	command := testAssignedCommand()
	lookup := error(&vmmExitLookupError{class: hostruntime.VMMExitOOMOwnLimit})
	cp := &vmmExitCP{status: 200}
	c := vmmExitClient(t, command, &lookup, cp)
	spent, cancel := context.WithCancel(context.Background())
	cancel()
	c.lifecycleMu.Lock()
	c.reportVMMExit(spent, command, lookup)
	a := c.vmmExits[command.OperationID]
	c.lifecycleMu.Unlock()
	if n := len(cp.reports()); n != 1 || a.outcome != "recorded" || !a.done {
		t.Fatalf("reports %d, attempt %+v", n, a)
	}
}

func TestVMMExitObservationExcludesDeliveryRetries(t *testing.T) {
	command := testAssignedCommand()
	lookup := error(&vmmExitLookupError{class: hostruntime.VMMExitOOMAncestor})
	cp := &vmmExitCP{status: 503}
	c := vmmExitClient(t, command, &lookup, cp)
	var observed []string
	c.SetVMMExitObserver(func(class string) { observed = append(observed, class) })
	report := func() {
		t.Helper()
		if err := c.ReconcileRuntimes(t.Context()); !errors.Is(err, lookup) {
			t.Fatal(err)
		}
	}
	report()
	report()
	c.lifecycleMu.Lock()
	attempt := c.vmmExits[command.OperationID]
	attempt.at = attempt.at.Add(-2 * vmmExitRetryInterval)
	c.vmmExits[command.OperationID] = attempt
	c.lifecycleMu.Unlock()
	report()
	if len(cp.reports()) != 2 || len(observed) != 1 || observed[0] != hostruntime.VMMExitOOMAncestor {
		t.Fatal("delivery retries counted", observed)
	}
	lookup = &vmmExitLookupError{class: "not-a-class"}
	report()
	lookup = &vmmExitLookupError{class: hostruntime.VMMExitSignaled}
	report()
	c.SetVMMExitObserver(nil)
	lookup = &vmmExitLookupError{class: hostruntime.VMMExitExited}
	report()
	if len(observed) != 2 || observed[1] != hostruntime.VMMExitSignaled {
		t.Fatal("wrong observations", observed)
	}
}
