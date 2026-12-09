package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/machines"
)

func nodeJobCommand(id byte) guestexecjob.Command {
	now := time.Now().UTC()
	start := testAssignedCommand()
	return guestexecjob.Command{Kind: guestexecjob.Kind, Version: 1, JobID: strings.Repeat(string(id), 32), ProjectID: strings.Repeat("b", 32), MachineID: start.MachineID, AssignmentID: start.AssignmentID, StartOperationID: start.OperationID, StartCommandSHA256: start.SHA256(), NodeID: start.NodeID, NodeGenerationSHA256: start.NodeGeneration, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/usr/bin/apt-get", "install", "-y", "private-package"}, Env: []string{}, Cwd: "/", MaxRuntimeMS: 120000, TailBytes: 1024, IssuedAt: now, ExpiresAt: now.Add(guestexecjob.CommandLifetime)}
}

// fakeJobCP is a control plane holding desired job state; it hands out
// next/authorize/report exactly like the real store contract.
type fakeJobCP struct {
	t        *testing.T
	mu       sync.Mutex
	signer   *executiongrant.Signer
	jobs     map[string]*fakeJob
	order    []string
	denied   map[string]bool
	reports  []guestexecjob.Observation
	dropNext int
}
type fakeJob struct {
	command guestexecjob.Command
	state   string
	cancel  bool
}

func newFakeJobCP(t *testing.T, commands ...guestexecjob.Command) *fakeJobCP {
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	f := &fakeJobCP{t: t, signer: signer, jobs: map[string]*fakeJob{}, denied: map[string]bool{}}
	for _, c := range commands {
		f.jobs[c.JobID] = &fakeJob{command: c, state: guestexecjob.StatePending}
		f.order = append(f.order, c.JobID)
	}
	return f
}

func (f *fakeJobCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/v1/nodes/exec-jobs/next":
		work := []machines.ExecJobWork{}
		for _, id := range f.order {
			j := f.jobs[id]
			if guestexecjob.Terminal(j.state) {
				continue
			}
			action := guestexecjob.ActionObserve
			if j.cancel {
				action = guestexecjob.ActionCancel
			} else if j.state == guestexecjob.StatePending {
				action = guestexecjob.ActionStart
			}
			work = append(work, machines.ExecJobWork{Action: action, Command: j.command})
		}
		json.NewEncoder(w).Encode(map[string]any{"jobs": work})
	case "/v1/nodes/exec-jobs/authorize":
		var in struct {
			JobID         string `json:"job_id"`
			CommandSHA256 string `json:"command_sha256"`
			Action        string `json:"action"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		j := f.jobs[in.JobID]
		if j == nil || f.denied[in.JobID] {
			http.Error(w, "unauthorized", 403)
			return
		}
		g, e := f.signer.SignExecJob(executiongrant.ExecJobScope(in.Action), in.CommandSHA256, j.command.NodeID, j.command.NodeGenerationSHA256, j.command.StartOperationID, in.JobID, time.Now())
		if e != nil {
			http.Error(w, "bad", 400)
			return
		}
		json.NewEncoder(w).Encode(g)
	case "/v1/nodes/exec-jobs/report":
		var in struct {
			JobID         string                   `json:"job_id"`
			CommandSHA256 string                   `json:"command_sha256"`
			Observation   guestexecjob.Observation `json:"observation"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		j := f.jobs[in.JobID]
		if j == nil || in.Observation.ValidateFor(j.command) != nil {
			f.t.Error("invalid report")
			http.Error(w, "bad", 400)
			return
		}
		if f.dropNext > 0 {
			// Recorded, but the reply is lost: the node must not care.
			f.dropNext--
			j.state = in.Observation.State
			http.Error(w, "reply lost", 503)
			return
		}
		f.reports = append(f.reports, in.Observation)
		j.state = in.Observation.State
		json.NewEncoder(w).Encode(machines.ExecJobReportResult{JobID: in.JobID, State: j.state, CancelRequested: j.cancel})
	default:
		http.NotFound(w, r)
	}
}

// fakeJobHelper stands in for the helper + guest: one-shot start per job.
type fakeJobHelper struct {
	mu      sync.Mutex
	starts  map[string]int
	calls   []string
	state   map[string]string
	elapsed int64
	fail    map[string]bool
}

func (h *fakeJobHelper) run(_ context.Context, _ string, action string, c guestexecjob.Command, g executiongrant.Grant) (guestexecjob.Observation, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, action+":"+c.JobID[:1])
	if g.Payload.Scope != executiongrant.ExecJobScope(action) {
		return guestexecjob.Observation{}, errors.New("scope")
	}
	if h.fail[c.JobID] {
		return guestexecjob.Observation{}, errors.New("helper unavailable")
	}
	if action == guestexecjob.ActionStart && h.state[c.JobID] == "" {
		h.starts[c.JobID]++
		h.state[c.JobID] = guestexecjob.StateRunning
	}
	if action == guestexecjob.ActionCancel && h.state[c.JobID] == guestexecjob.StateRunning {
		h.state[c.JobID] = guestexecjob.StateCanceled
	}
	hash, _ := c.SHA256()
	o := guestexecjob.Observation{Version: 1, JobID: c.JobID, CommandSHA256: hash, State: h.state[c.JobID], AgentEpoch: strings.Repeat("e", 32), ElapsedMS: h.elapsed, ObservedAt: time.Now().UTC(), CancelRequested: h.state[c.JobID] == guestexecjob.StateCanceled}
	if o.State == "" {
		return guestexecjob.Refusal(c, guestexecjob.StateUnknown, guestexecjob.ErrorJobNotFound, time.Now())
	}
	return o, nil
}

func newFakeJobHelper() *fakeJobHelper {
	return &fakeJobHelper{starts: map[string]int{}, state: map[string]string{}, fail: map[string]bool{}}
}

func TestExecJobWorkerStartsObservesCancelsAndSurvivesAgentRestart(t *testing.T) {
	command := nodeJobCommand('a')
	cp := newFakeJobCP(t, command)
	open, _ := commandClientFixture(t, cp)
	helper := newFakeJobHelper()
	c := open()
	c.SetRuntimeExecJob(helper.run)
	cp.mu.Lock()
	cp.dropNext = 1 // the start's report reply is lost
	cp.mu.Unlock()
	if e := c.ReconcileExecJobs(context.Background()); !errors.Is(e, errExecJobStep) {
		t.Fatalf("lost report reply not retried: %v", e)
	}
	// The agent restarts (fresh client, reloaded identity: the same path a
	// certificate rotation takes). The job keeps running and is observed.
	c.Close()
	c = open()
	defer c.Close()
	c.SetRuntimeExecJob(helper.run)
	if e := c.ReconcileExecJobs(context.Background()); e != nil {
		t.Fatal(e)
	}
	cp.mu.Lock()
	cp.jobs[command.JobID].cancel = true
	cp.mu.Unlock()
	if e := c.ReconcileExecJobs(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.ReconcileExecJobs(context.Background()); e != nil {
		t.Fatal(e)
	}
	helper.mu.Lock()
	calls := strings.Join(helper.calls, ",")
	starts := helper.starts[command.JobID]
	helper.mu.Unlock()
	if calls != "start:a,observe:a,cancel:a" || starts != 1 {
		t.Fatalf("calls=%s starts=%d", calls, starts)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.reports) != 2 || cp.reports[0].State != guestexecjob.StateRunning || cp.reports[1].State != guestexecjob.StateCanceled || cp.jobs[command.JobID].state != guestexecjob.StateCanceled {
		t.Fatalf("reports: %+v", cp.reports)
	}
}

func TestExecJobWorkerReportsRefusalAndIsolatesFailures(t *testing.T) {
	denied, broken, healthy := nodeJobCommand('d'), nodeJobCommand('e'), nodeJobCommand('f')
	cp := newFakeJobCP(t, denied, broken, healthy)
	cp.denied[denied.JobID] = true
	open, _ := commandClientFixture(t, cp)
	helper := newFakeJobHelper()
	helper.fail[broken.JobID] = true
	c := open()
	defer c.Close()
	c.SetRuntimeExecJob(helper.run)
	if e := c.ReconcileExecJobs(context.Background()); !errors.Is(e, errExecJobStep) {
		t.Fatalf("broken helper not reported as a step failure: %v", e)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.jobs[denied.JobID].state != guestexecjob.StateRejected || cp.jobs[healthy.JobID].state != guestexecjob.StateRunning || cp.jobs[broken.JobID].state != guestexecjob.StatePending {
		t.Fatalf("states: %s %s %s", cp.jobs[denied.JobID].state, cp.jobs[healthy.JobID].state, cp.jobs[broken.JobID].state)
	}
	for _, call := range helper.calls {
		if strings.HasSuffix(call, ":d") {
			t.Fatal("unauthorized start reached the helper")
		}
	}
	if r := cp.reports[0]; r.JobID != denied.JobID || r.ErrorCode != guestexecjob.ErrorUnauthorized {
		t.Fatalf("refusal: %+v", r)
	}
}

func TestExecJobWorkerCancelsOverrunAndRefusesForeignWork(t *testing.T) {
	command := nodeJobCommand('a')
	cp := newFakeJobCP(t, command)
	open, _ := commandClientFixture(t, cp)
	helper := newFakeJobHelper()
	c := open()
	defer c.Close()
	c.SetRuntimeExecJob(helper.run)
	if e := c.ReconcileExecJobs(context.Background()); e != nil {
		t.Fatal(e)
	}
	// The guest failed to enforce its bound: the node cancels as a backstop.
	helper.mu.Lock()
	helper.elapsed = command.MaxRuntimeMS + (guestexecjob.CancelGrace + guestexecjob.ObservationSlack).Milliseconds() + 1
	helper.mu.Unlock()
	if e := c.ReconcileExecJobs(context.Background()); e != nil {
		t.Fatal(e)
	}
	helper.mu.Lock()
	calls := strings.Join(helper.calls, ",")
	helper.mu.Unlock()
	cp.mu.Lock()
	state := cp.jobs[command.JobID].state
	cp.mu.Unlock()
	if calls != "start:a,observe:a,cancel:a" || state != guestexecjob.StateCanceled {
		t.Fatalf("overrun not canceled: calls=%s state=%s", calls, state)
	}
	// Work assigned to another node is refused before any authority request.
	foreign := nodeJobCommand('c')
	foreign.NodeID = "other-node"
	cp2 := newFakeJobCP(t, foreign)
	open2, _ := commandClientFixture(t, cp2)
	c2 := open2()
	defer c2.Close()
	h2 := newFakeJobHelper()
	c2.SetRuntimeExecJob(h2.run)
	if e := c2.ReconcileExecJobs(context.Background()); !errors.Is(e, errExecJobStep) || len(h2.calls) != 0 {
		t.Fatalf("foreign work: %v %v", e, h2.calls)
	}
}
