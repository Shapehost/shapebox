package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// ownershipUncertain is the shape of the helper's 409 lookup answer
// (localhelper.HelperRejection): fixed text, typed through errors.As.
type ownershipUncertain struct{ conflict bool }

func (e *ownershipUncertain) Error() string            { return "helper probe rejected" }
func (e *ownershipUncertain) OwnershipUncertain() bool { return e.conflict }

type supersededLookupCase struct {
	lifecycleErr error
	paths        map[string]int
	helper       map[string]int
	inspected    int
}

// runSupersededLookupCase runs one lifecycle pass for command, whose helper
// lookup fails with lookupErr, against a CP that answers desired with answer.
func runSupersededLookupCase(t *testing.T, command machines.Command, lookupErr error, answer func(http.ResponseWriter)) supersededLookupCase {
	t.Helper()
	var mu sync.Mutex
	out := supersededLookupCase{paths: map[string]int{}, helper: map[string]int{}}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		out.paths[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/nodes/commands/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/commands/desired":
			answer(w)
		default:
			// Recovery and refusal probes, observations and authority are
			// all refused; the counts show whether they were asked.
			http.Error(w, "denied", 403)
		}
	}))
	c := open()
	t.Cleanup(func() { c.Close() })
	seedRuntimeInbox(t, c, command)
	configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		return nil, lookupErr
	}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		mu.Lock()
		out.helper["start"]++
		mu.Unlock()
		return hostruntime.PersistentStatus{}, errors.New("unexpected start")
	}, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
		mu.Lock()
		out.helper["stop"]++
		mu.Unlock()
		return hostruntime.PersistentStatus{}, errors.New("unexpected stop")
	})
	c.runtimeInspect = func(context.Context, string, string) (hostruntime.PersistentStatus, error) {
		mu.Lock()
		out.inspected++
		mu.Unlock()
		return hostruntime.PersistentStatus{}, hostruntime.ErrRecoveryRequired
	}
	out.lifecycleErr = c.ReconcileLifecycle(context.Background())
	mu.Lock()
	defer mu.Unlock()
	return out
}

func answerDesired(state string, edit func(*machines.DesiredState), command machines.Command) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		d := lifecycleDesired(command, state)
		if state == "superseded" || state == "deleted" {
			d.DeleteOperationID = ""
		}
		if edit != nil {
			edit(&d)
		}
		json.NewEncoder(w).Encode(d)
	}
}

func noAuthority(t *testing.T, r supersededLookupCase) {
	t.Helper()
	if len(r.helper) != 0 {
		t.Fatal("helper action", r.helper)
	}
	for path := range r.paths {
		if strings.HasPrefix(path, "/v1/nodes/commands/authorize-") {
			t.Fatal("authority requested", path)
		}
	}
}

// CKP-113: the helper refuses the lookup of an older op of a checkpoint
// lineage ("runtime ownership uncertain"). When the CP answers superseded the
// op is settled: no failure, no action.
func TestLifecycleRefusedLookupOfSupersededOpIsSettled(t *testing.T) {
	command := testAssignedCommand()
	r := runSupersededLookupCase(t, command, &ownershipUncertain{conflict: true}, answerDesired("superseded", nil, command))
	if r.lifecycleErr != nil {
		t.Fatal("superseded op still fails", r.lifecycleErr)
	}
	if r.paths["/v1/nodes/commands/desired"] != 1 || r.paths["/v1/nodes/commands/observe"] != 0 {
		t.Fatal(r.paths)
	}
	noAuthority(t, r)
}

// Every other answer keeps the refused lookup's failure and its text.
func TestLifecycleRefusedLookupStillFailsUnlessSuperseded(t *testing.T) {
	command := testAssignedCommand()
	otherAssignment := func(d *machines.DesiredState) { d.AssignmentID = strings.Repeat("9", 32) }
	for name, tc := range map[string]struct {
		lookupErr error
		answer    func(http.ResponseWriter)
		desired   int
	}{
		"running":           {&ownershipUncertain{conflict: true}, answerDesired("running", nil, command), 1},
		"deleted":           {&ownershipUncertain{conflict: true}, answerDesired("deleted", nil, command), 1},
		"suspended":         {&ownershipUncertain{conflict: true}, answerDesired("suspended", nil, command), 1},
		"reboot_fenced":     {&ownershipUncertain{conflict: true}, answerDesired("reboot_fenced", nil, command), 1},
		"other assignment":  {&ownershipUncertain{conflict: true}, answerDesired("superseded", otherAssignment, command), 1},
		"other operation":   {&ownershipUncertain{conflict: true}, answerDesired("superseded", func(d *machines.DesiredState) { d.OperationID = strings.Repeat("9", 32) }, command), 1},
		"other hash":        {&ownershipUncertain{conflict: true}, answerDesired("superseded", func(d *machines.DesiredState) { d.CommandSHA256 = strings.Repeat("e", 64) }, command), 1},
		"other machine":     {&ownershipUncertain{conflict: true}, answerDesired("superseded", func(d *machines.DesiredState) { d.MachineID = strings.Repeat("9", 32) }, command), 1},
		"other node":        {&ownershipUncertain{conflict: true}, answerDesired("superseded", func(d *machines.DesiredState) { d.NodeID = "other-node" }, command), 1},
		"negative revision": {&ownershipUncertain{conflict: true}, answerDesired("superseded", func(d *machines.DesiredState) { d.DesiredRevision = -1 }, command), 1},
		"cp failure":        {&ownershipUncertain{conflict: true}, func(w http.ResponseWriter) { http.Error(w, "unavailable", 503) }, 1},
		// Only the helper's typed 409 asks the CP: any other lookup failure
		// is returned as before, with no desired poll.
		"not a conflict": {&ownershipUncertain{conflict: false}, answerDesired("superseded", nil, command), 0},
		"untyped":        {errors.New("helper probe rejected"), answerDesired("superseded", nil, command), 0},
	} {
		t.Run(name, func(t *testing.T) {
			r := runSupersededLookupCase(t, command, tc.lookupErr, tc.answer)
			if r.lifecycleErr == nil || !strings.Contains(r.lifecycleErr.Error(), "assignment "+command.OperationID+": helper probe rejected") {
				t.Fatal("refused lookup hidden", r.lifecycleErr)
			}
			if r.paths["/v1/nodes/commands/desired"] < tc.desired || (tc.desired == 0 && r.paths["/v1/nodes/commands/desired"] != 0) {
				t.Fatal(r.paths)
			}
			noAuthority(t, r)
		})
	}
}

// The rotating recovery probe skips a v5 op the CP answered superseded in the
// same pass: the CP grants no recovery probe for a non-current op.
func TestLifecycleRecoveryProbeSkipsSupersededOp(t *testing.T) {
	command, _ := checkpointLifecycleFixture(t)
	for name, tc := range map[string]struct {
		state string
		probe bool
	}{
		"superseded": {"superseded", false},
		// Unchanged for any other answer: the probe still runs.
		"running": {"running", true},
	} {
		t.Run(name, func(t *testing.T) {
			r := runSupersededLookupCase(t, command, &ownershipUncertain{conflict: true}, answerDesired(tc.state, nil, command))
			asked := r.paths["/v1/nodes/checkpoints/recovery-probe"] != 0 || r.inspected != 0
			if asked != tc.probe {
				t.Fatal("recovery probe", tc.state, r.paths, r.inspected)
			}
			if tc.state == "superseded" && r.lifecycleErr != nil {
				t.Fatal(r.lifecycleErr)
			}
			noAuthority(t, r)
		})
	}
}

// An op answered superseded through the ordinary path (its lookup succeeded)
// is skipped by the probe too.
func TestNextRecoveryProbeSkipsSuperseded(t *testing.T) {
	current, _ := checkpointLifecycleFixture(t)
	old := current
	old.OperationID = strings.Repeat("0", 32)
	commands := map[string]machines.Command{old.OperationID: old, current.OperationID: current}
	ids := []string{old.OperationID, current.OperationID}
	if got := nextRecoveryProbe(ids, commands, "", map[string]bool{old.OperationID: true}); got != current.OperationID {
		t.Fatal(got)
	}
	if got := nextRecoveryProbe(ids, commands, current.OperationID, map[string]bool{old.OperationID: true}); got != current.OperationID {
		t.Fatal("wrap selected a superseded op", got)
	}
	if got := nextRecoveryProbe(ids, commands, "", map[string]bool{old.OperationID: true, current.OperationID: true}); got != "" {
		t.Fatal("all superseded still probed", got)
	}
	if got := nextRecoveryProbe(ids, commands, "", nil); got != old.OperationID {
		t.Fatal(got)
	}
}

// reconcileAssignmentMode records a superseded answer for this pass only.
func TestLifecycleOrdinarySupersededAnswerIsNoted(t *testing.T) {
	command := testAssignedCommand()
	running := runtimeStatusFixture(command)
	for _, state := range []string{"superseded", "suspended"} {
		t.Run(state, func(t *testing.T) {
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/commands/desired":
					json.NewEncoder(w).Encode(lifecycleDesired(command, state))
				case "/v1/nodes/commands/observe":
					acceptRuntimeReport(t, w, r, command)
				default:
					http.Error(w, "unexpected", 500)
				}
			}))
			c := open()
			defer c.Close()
			seedRuntimeInbox(t, c, command)
			configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
				s := running
				return &s, nil
			}, nil, nil)
			budget := &recoveryProbeBudget{}
			ctx := context.WithValue(context.Background(), recoveryProbeBudgetKey{}, budget)
			if err := c.reconcileLifecycleAssignment(ctx, command); err != nil {
				t.Fatal(err)
			}
			if budget.superseded[command.OperationID] != (state == "superseded") {
				t.Fatal(budget.superseded)
			}
		})
	}
}
