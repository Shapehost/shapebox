package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// suspendCausedRejection is a helper refusal that carries a typed cause, as the
// localhelper client's HelperRejection does for the cause header.
type suspendCausedRejection struct{ cause hostruntime.FailureCause }

func (e suspendCausedRejection) Error() string { return "helper probe rejected" }
func (e suspendCausedRejection) FailureCause() (hostruntime.FailureCause, bool) {
	return e.cause, true
}

type suspendFailureHarness struct {
	t                                  *testing.T
	command                            hostruntime.SuspendCommand
	result                             hostruntime.SuspendResult
	grants, suspends, lookups, reports int
	completions                        int
	reportStatus                       []int // status per report call; 0 = 200 recorded
	lastReport                         machines.SuspendFailureReport
	open                               func() *Client
	suspendErr                         func(int) error
	// lookup, when set, answers SuspendLookup; by default no receipt.
	lookup func(int) (hostruntime.SuspendResult, bool, error)
	// receipt is the receipt the CP acknowledges on suspend-complete.
	receipt *hostruntime.SuspendResult
}

func newSuspendFailureHarness(t *testing.T, suspendErr func(int) error, reportStatus ...int) *suspendFailureHarness {
	t.Helper()
	command, result := nodeCheckpointFixture()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	x := &suspendFailureHarness{t: t, command: command, result: result, suspendErr: suspendErr, reportStatus: reportStatus}
	x.open, _ = commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: command.CheckpointID, NodeID: command.Source.NodeID, State: "suspending", SuspendCommand: &command}})
		case "/v1/nodes/checkpoints/suspend-authorize":
			x.grants++
			now := time.Now().UTC()
			g, e := signer.SignCheckpoint(executiongrant.CheckpointSuspendScope, command.SHA256(), command.Source.NodeID, command.Source.NodeGenerationSHA256, command.Source.SuspendOperationID, now, now.Add(30*time.Second))
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(map[string]any{"grant": g})
		case "/v1/nodes/checkpoints/suspend-failure":
			x.reports++
			var in machines.SuspendFailureReport
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.Valid() {
				t.Error("invalid report")
			}
			x.lastReport = in
			status := 0
			if len(x.reportStatus) >= x.reports {
				status = x.reportStatus[x.reports-1]
			}
			if status != 0 {
				http.Error(w, `{"error":"x"}`, status)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"recorded": true, "replay": false})
		case "/v1/nodes/checkpoints/suspend-complete":
			x.completions++
			if x.receipt == nil {
				t.Error("unexpected suspend completion")
				http.Error(w, "unexpected", 500)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: command.CheckpointID, NodeID: command.Source.NodeID, State: "suspended", SuspendReceipt: x.receipt}})
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	return x
}

func (x *suspendFailureHarness) reconcile() error {
	c := x.open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	c.SetCheckpointRuntime(CheckpointRuntime{SuspendLookup: func(context.Context, string, hostruntime.SuspendCommand) (hostruntime.SuspendResult, bool, error) {
		x.lookups++
		if x.lookup != nil {
			return x.lookup(x.lookups)
		}
		return hostruntime.SuspendResult{}, false, nil
	}, Suspend: func(context.Context, string, hostruntime.SuspendCommand, executiongrant.Grant) (hostruntime.SuspendResult, error) {
		x.suspends++
		return hostruntime.SuspendResult{}, x.suspendErr(x.suspends)
	}})
	return c.ReconcileCheckpoints(context.Background())
}

func retainedCause(stage, class string) error {
	return suspendCausedRejection{hostruntime.FailureCause{Version: 1, Stage: stage, Class: class}}
}

// CKP-105 follow-up S1: a cause that leaves the intent retained (a stage
// after the intent, or intent_retained) is reported once and ends the
// suspend's retries: no further authorize request or suspend call, and no
// error from later passes (no 2 s loop, W3″). Only the read-only receipt
// lookup still runs (TestCheckpointSuspendRetainedReceiptStillAdopted).
func TestCheckpointSuspendRetainedCauseStopsRetries(t *testing.T) {
	for _, tc := range []struct{ name, stage, class string }{
		{"snapshot create", "snapshot_create", "deadline_exceeded"},
		{"intent retained", "unknown", hostruntime.SuspendIntentRetainedClass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newSuspendFailureHarness(t, func(int) error { return retainedCause(tc.stage, tc.class) })
			if e := x.reconcile(); e == nil || !strings.Contains(e.Error(), "helper probe rejected") {
				t.Fatal("first failure hidden", e)
			}
			if x.grants != 1 || x.suspends != 1 || x.reports != 1 {
				t.Fatalf("first pass: grants %d suspends %d reports %d", x.grants, x.suspends, x.reports)
			}
			want := machines.SuspendFailureReport{Version: 1, CheckpointID: x.command.CheckpointID, OperationID: x.command.Source.SuspendOperationID, CommandSHA256: x.command.SHA256(), Cause: hostruntime.FailureCause{Version: 1, Stage: tc.stage, Class: tc.class}}
			if x.lastReport != want {
				t.Fatalf("report %+v, want %+v", x.lastReport, want)
			}
			for i := 0; i < 3; i++ {
				if e := x.reconcile(); e != nil {
					t.Fatal("retained suspend still fails the delivery", e)
				}
			}
			if x.grants != 1 || x.suspends != 1 || x.reports != 1 {
				t.Fatalf("after retained: grants %d suspends %d reports %d", x.grants, x.suspends, x.reports)
			}
		})
	}
}

// A receipt write whose directory sync failed (stage "receipt") can leave a
// complete receipt on disk: the helper reports a retained cause, but the
// read-only receipt lookup still runs on later passes and adopts the receipt,
// so the suspend completes instead of staying held (PR #850 review). A lookup
// error or a missing receipt keeps the retained behavior: no authorize
// request and no suspend call.
func TestCheckpointSuspendRetainedReceiptStillAdopted(t *testing.T) {
	x := newSuspendFailureHarness(t, func(int) error { return retainedCause("receipt", "unknown") })
	result := x.result
	x.receipt = &result
	x.lookup = func(n int) (hostruntime.SuspendResult, bool, error) {
		switch n {
		case 1:
			return hostruntime.SuspendResult{}, false, nil
		case 2:
			return hostruntime.SuspendResult{}, false, errors.New("helper unavailable")
		case 3:
			return hostruntime.SuspendResult{}, false, nil
		}
		return result, true, nil
	}
	if e := x.reconcile(); e == nil {
		t.Fatal("first failure hidden")
	}
	for i := 0; i < 2; i++ {
		if e := x.reconcile(); e != nil {
			t.Fatal("retained suspend still fails the delivery", e)
		}
	}
	if x.grants != 1 || x.suspends != 1 || x.reports != 1 || x.completions != 0 {
		t.Fatalf("before the receipt: grants %d suspends %d reports %d completions %d", x.grants, x.suspends, x.reports, x.completions)
	}
	if e := x.reconcile(); e != nil {
		t.Fatal(e)
	}
	if x.grants != 1 || x.suspends != 1 || x.completions != 1 || x.lookups != 4 {
		t.Fatalf("receipt not adopted: grants %d suspends %d completions %d lookups %d", x.grants, x.suspends, x.completions, x.lookups)
	}
	c := x.open()
	defer c.Close()
	records, e := c.readCheckpoints()
	if e != nil || len(records) != 1 {
		t.Fatal(records, e)
	}
	for _, r := range records {
		if !r.Completed || r.SuspendResult == nil {
			t.Fatal("adopted receipt not durable")
		}
	}
}

// A CP without the route (404, or 403 from an old router) drops the report;
// the node still stops. A transient failure retries only the report.
func TestCheckpointSuspendFailureReportOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  []int
		reports int
		saved   string
	}{
		{"unsupported 404", []int{404}, 1, "unsupported"},
		{"old router 403", []int{403}, 1, "unsupported"},
		{"refused 409", []int{409}, 1, "refused"},
		{"transient then recorded", []int{503, 502}, 3, "recorded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newSuspendFailureHarness(t, func(int) error { return retainedCause("copy", "recovery_required") }, tc.status...)
			x.reconcile()
			for i := 0; i < 4; i++ {
				if e := x.reconcile(); e != nil {
					t.Fatal(e)
				}
			}
			if x.suspends != 1 || x.grants != 1 || x.reports != tc.reports {
				t.Fatalf("suspends %d grants %d reports %d", x.suspends, x.grants, x.reports)
			}
			c := x.open()
			defer c.Close()
			r, e := c.readSuspendFailure(checkpointState{CheckpointID: x.command.CheckpointID, SHA256: x.command.SHA256()})
			if e != nil || r == nil || r.Reported != tc.saved {
				t.Fatalf("record %+v %v", r, e)
			}
		})
	}
}

// Every other suspend failure keeps today's behavior: a refusal before the
// intent, a lost response without a cause (an old helper sends none) or an
// invalid cause retries on the next pass, and is never reported.
func TestCheckpointSuspendOtherFailuresStillRetry(t *testing.T) {
	for name, err := range map[string]error{
		"before the intent": retainedCause("unknown", "profile_conflict"),
		"no cause":          errors.New("helper probe rejected"),
		"invalid cause":     suspendCausedRejection{hostruntime.FailureCause{Version: 1, Stage: "copy", Class: hostruntime.SuspendIntentRetainedClass}},
	} {
		t.Run(name, func(t *testing.T) {
			x := newSuspendFailureHarness(t, func(int) error { return err })
			for i := 0; i < 3; i++ {
				if e := x.reconcile(); e == nil {
					t.Fatal("failure hidden")
				}
			}
			if x.suspends != 3 || x.reports != 0 {
				t.Fatalf("suspends %d reports %d", x.suspends, x.reports)
			}
		})
	}
}

// The record directory is separate from the checkpoint journal (whose
// records stay byte-identical), bounded, strict, and pruned with its suspend.
func TestCheckpointSuspendFailureRecords(t *testing.T) {
	x := newSuspendFailureHarness(t, func(int) error { return retainedCause("snapshot_create", "deadline_exceeded") })
	x.reconcile()
	c := x.open()
	defer c.Close()
	records, e := c.readCheckpoints()
	if e != nil || len(records) != 1 {
		t.Fatal(records, e)
	}
	for _, r := range records {
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), "suspend_failure") || strings.Contains(string(raw), "snapshot_create") {
			t.Fatal("the checkpoint journal record changed shape", string(raw))
		}
	}
	dir := filepath.Join(c.cfg.StateDirectory, suspendFailureDirectory)
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 1 || entries[0].Name() != x.command.SHA256()+".json" {
		t.Fatal(entries, e)
	}
	// A record naming another checkpoint stops the delivery.
	path := filepath.Join(dir, entries[0].Name())
	raw, _ := os.ReadFile(path)
	if e = os.WriteFile(path, []byte(strings.Replace(string(raw), x.command.CheckpointID, strings.Repeat("e", 32), 1)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = c.readSuspendFailure(checkpointState{CheckpointID: x.command.CheckpointID, SHA256: x.command.SHA256()}); e == nil {
		t.Fatal("foreign record accepted")
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	// Live: kept. Without its journal record: pruned.
	if e = c.pruneSuspendFailures(records); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(path); e != nil {
		t.Fatal("live record pruned", e)
	}
	if e = c.pruneSuspendFailures(map[string]checkpointState{}); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("stale record kept", e)
	}
	// Bounded.
	for i := 0; i < suspendFailureRecordLimit; i++ {
		r := suspendFailureRecord{Version: 1, CheckpointID: x.command.CheckpointID, CommandSHA256: strings.Repeat("0", 60) + string("0123456789abcdef"[i/16]) + string("0123456789abcdef"[i%16]) + "00", Cause: hostruntime.FailureCause{Version: 1, Stage: "copy", Class: "unknown"}}
		if e = c.saveSuspendFailure(r); e != nil {
			t.Fatal(i, e)
		}
	}
	over := suspendFailureRecord{Version: 1, CheckpointID: x.command.CheckpointID, CommandSHA256: strings.Repeat("f", 64), Cause: hostruntime.FailureCause{Version: 1, Stage: "copy", Class: "unknown"}}
	if e = c.saveSuspendFailure(over); e == nil {
		t.Fatal("record bound not enforced")
	}
	// A record whose cause is not a retained suspend cause is never written.
	bad := over
	bad.Cause = hostruntime.FailureCause{Version: 1, Stage: "unknown", Class: "busy"}
	if e = c.saveSuspendFailure(bad); e == nil {
		t.Fatal("non-retained cause saved")
	}
}
