package soak

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/streamdriver"
	"github.com/shapehost/shapebox/internal/userclient"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// RunInfo is written to run.json at start and rewritten at the end.
type RunInfo struct {
	RecordVersion int            `json:"record_version,omitempty"`
	Records       RecordManifest `json:"records,omitempty"`
	RunID         string         `json:"run_id"`
	Started       time.Time      `json:"started"`
	SteadyStart   time.Time      `json:"steady_start,omitempty"`
	DrainStart    time.Time      `json:"drain_start,omitempty"`
	Finished      time.Time      `json:"finished,omitempty"`
	// DrainRemaining counts harness-created machines and snapshots still
	// present when the drain gave up, including unresolved admissions.
	DrainRemaining int `json:"drain_remaining"`
	// Interrupted is set when a signal (or caller cancellation) ended the
	// steady phase early. The drain still runs; the report fails.
	Interrupted    bool     `json:"interrupted,omitempty"`
	Duration       Duration `json:"duration"`
	Workers        int      `json:"workers"`
	SessionWorkers int      `json:"session_workers"`
	MaxMachines    int      `json:"max_machines"`
	Mix            Mix      `json:"mix"`
	// PressureSizeCheck identifies the built-in command without storing custom argv.
	PressureSizeCheck bool           `json:"pressure_size_check,omitempty"`
	SnapshotBudget    SnapshotBudget `json:"snapshot_budget,omitempty"`
	SnapshotAttempts  int            `json:"snapshot_attempts"`
	// Stream echoes the stream action's configuration when one is set.
	Stream     *StreamConfig `json:"stream,omitempty"`
	Targets    []string      `json:"targets"`
	Tolerances Tolerances    `json:"tolerances"`
	// PreserveOnFailure echoes the configuration option. PreservedFailure is
	// set when an action failed under it; Preserved lists the labels of the
	// machines left untouched (see preserved.json). DrainRemaining does not
	// count them.
	PreserveOnFailure bool     `json:"preserve_on_failure,omitempty"`
	PreservedFailure  bool     `json:"preserved_failure,omitempty"`
	Preserved         []string `json:"preserved,omitempty"`
	// StateCanary is set when state-loss canaries ran (state_canary).
	StateCanary bool `json:"state_canary,omitempty"`
}

// badStates cannot be driven further by the workload; drain still tries.
var badStates = map[string]bool{"recovery_required": true, "resume_refused": true, "reboot_fenced": true, "reboot_retired": true, "cold_disposed": true, "cold_target_recovered": true, "cold_contained_recovered": true}

type fleetMachine struct {
	id, label string
	state     string
	busy      bool
	// kept is set on the machine of the first failure under
	// preserve_on_failure: it is never claimed or drained again.
	kept   bool
	lastOK *Event
	// canary is this machine's state-loss canary record (canary.go).
	canary machineCanary
}

type fleet struct {
	mu        sync.Mutex
	machines  map[string]*fleetMachine
	snapshots map[string]string // snapshot ID -> machine ID
	// snapCanary holds, per tracked snapshot, the canary record its machine
	// had when it was taken (only with state_canary).
	snapCanary           map[string]*machineCanary
	pending              int
	unconfirmed          int // unresolved machine admissions, still charged until operator review
	snapshotAttempts     int // includes reserved stops until they fail or proceed to capture
	unconfirmedSnapshots int // count against drain, never against max_machines
	ordinal              int
}

func (f *fleet) reserveCreate(max int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.machines)+f.pending+f.unconfirmed >= max {
		return false
	}
	f.pending++
	return true
}

func (f *fleet) addCreated(id string) *fleetMachine {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending--
	f.ordinal++
	m := &fleetMachine{id: id, label: fmt.Sprintf("m%05d", f.ordinal), state: "pending", busy: true}
	f.machines[id] = m
	return m
}

func (f *fleet) cancelCreate() {
	f.mu.Lock()
	f.pending--
	f.mu.Unlock()
}

// claim marks one random idle machine in any of states busy.
func (f *fleet) claim(rnd func(int) int, states ...string) *fleetMachine {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.claimLocked(rnd, states...)
}

// Reserve under the same lock as the source claim, before stopping a guest.
// Only a failed prerequisite stop returns the slot. Once capture starts,
// even a lost response may have consumed an immutable snapshot identity.
func (f *fleet) claimSnapshot(rnd func(int) int, budget SnapshotBudget) *fleetMachine {
	f.mu.Lock()
	defer f.mu.Unlock()
	if budget != 0 && f.snapshotAttempts >= int(budget) {
		return nil
	}
	m := f.claimLocked(rnd, "stopped", "running")
	if m != nil {
		f.snapshotAttempts++
	}
	return m
}

func (f *fleet) cancelSnapshotStop() {
	f.mu.Lock()
	f.snapshotAttempts--
	f.mu.Unlock()
}

func (f *fleet) claimLocked(rnd func(int) int, states ...string) *fleetMachine {
	var candidates []*fleetMachine
	for _, m := range f.machines {
		if m.busy || m.kept {
			continue
		}
		for _, s := range states {
			if m.state == s {
				candidates = append(candidates, m)
				break
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	// Map iteration order is random but not uniform; pick explicitly.
	m := candidates[rnd(len(candidates))]
	m.busy = true
	return m
}

func (f *fleet) release(m *fleetMachine, state string, remove bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if remove {
		delete(f.machines, m.id)
		return
	}
	if state != "" {
		m.state = state
	}
	m.busy = false
}

// observe applies a state a wait returned before the action is recorded, so
// a recovery record written at a failure carries the state that failed.
func (f *fleet) observe(m *fleetMachine, state string) {
	if state == "" {
		return
	}
	f.mu.Lock()
	m.state = state
	f.mu.Unlock()
}

func (f *fleet) isKept(m *fleetMachine) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return m.kept
}

func (f *fleet) all() []*fleetMachine {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*fleetMachine, 0, len(f.machines))
	for _, m := range f.machines {
		out = append(out, m)
	}
	return out
}

// Runner executes one soak run.
type Runner struct {
	Cfg     Config
	API     API
	Rec     *Recorder
	Scraper *Scraper
	// Rand returns a non-negative int below n; replaceable in tests.
	Rand func(n int) int

	info        RunInfo
	steadyClock time.Time
	fleet       fleet
	phase       atomic.Value

	cacheMu   sync.Mutex
	cacheAt   time.Time
	cacheData map[string]MachineState

	actions, failures atomic.Int64
	// streamSeq picks stream kinds round robin; streamRows holds each
	// kind's reserved rows against stream.row_budget.
	streamSeq  atomic.Int64
	streamMu   sync.Mutex
	streamRows map[streamdriver.Kind]int64

	// signal is Run's caller context (cancelled by SIGINT/SIGTERM).
	signal context.Context
	// stopSteady ends the steady phase early; preserve calls it.
	stopSteady   context.CancelFunc
	keepMu       sync.Mutex
	preserved    *Preserved
	preserveErr  error
	recordingErr error // first lost observation, protected by keepMu
}

// NewRunID returns a random request-name-safe run identifier.
func NewRunID() string {
	var b [6]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (r *Runner) currentPhase() string {
	p, _ := r.phase.Load().(string)
	return p
}

func (r *Runner) writeInfo() error {
	b, err := json.MarshalIndent(r.info, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(r.Cfg.OutputDirectory, RunFile+".tmp")
	if err = os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(r.Cfg.OutputDirectory, RunFile))
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// A missing row can hide a failure even if subsequent writes and Sync
// succeed. Stop scheduling work, but let in-flight actions and the ordinary
// drain (including preserve-on-failure) finish before returning the error.
func (r *Runner) recorded(err error) {
	if err == nil {
		return
	}
	r.keepMu.Lock()
	defer r.keepMu.Unlock()
	if r.recordingErr == nil {
		r.recordingErr = fmt.Errorf("incomplete soak evidence: %w", err)
		if r.stopSteady != nil {
			r.stopSteady()
		}
	}
}

func (r *Runner) scrapeAll(ctx context.Context) {
	phase := r.currentPhase()
	var wg sync.WaitGroup
	for _, t := range r.Cfg.Targets {
		wg.Add(1)
		go func(t Target) {
			defer wg.Done()
			s := r.Scraper.Scrape(ctx, t, phase)
			if !s.OK && ctx.Err() != nil {
				// The harness stopped this scrape (sampler shutdown); it is
				// not a target failure.
				return
			}
			r.recorded(r.Rec.Sample(s))
		}(t)
	}
	wg.Wait()
}

// Run executes baseline, steady, drain and final phases and writes the
// report. It returns the report; a failed report is not an error.
func (r *Runner) Run(ctx context.Context, runID string) (Report, error) {
	if r.Rand == nil {
		r.Rand = func(n int) int { return mathrand.IntN(n) }
	}
	r.signal = ctx
	r.fleet = fleet{machines: map[string]*fleetMachine{}, snapshots: map[string]string{}}
	r.info = RunInfo{RecordVersion: 1, RunID: runID, Started: time.Now().UTC(), Duration: r.Cfg.Duration, Workers: r.Cfg.Workers, SessionWorkers: r.Cfg.SessionWorkers, MaxMachines: r.Cfg.MaxMachines, Mix: r.Cfg.Mix, Stream: r.Cfg.Stream, Tolerances: r.Cfg.Tolerances, PreserveOnFailure: r.Cfg.PreserveOnFailure, StateCanary: r.Cfg.StateCanary != nil}
	r.info.SnapshotBudget = r.Cfg.SnapshotBudget
	r.info.PressureSizeCheck = r.Cfg.Mix.StoragePressure > 0 && slices.Equal(r.Cfg.StoragePressureArgv, defaultPressureCommand())
	for _, t := range r.Cfg.Targets {
		r.info.Targets = append(r.info.Targets, t.Name)
	}
	if err := r.writeInfo(); err != nil {
		return Report{}, errors.Join(err, r.Rec.Close())
	}

	r.phase.Store(PhaseBaseline)
	r.scrapeAll(ctx)
	if r.recordingErr != nil || !sleepCtx(ctx, r.Cfg.SampleInterval.Duration) {
		return Report{}, errors.Join(ctx.Err(), r.recordingErr, r.Rec.Close())
	}
	r.scrapeAll(ctx)
	if r.recordingErr != nil {
		return Report{}, errors.Join(r.recordingErr, r.Rec.Close())
	}

	// Cancelling ctx (SIGINT/SIGTERM) ends the steady phase early but must not
	// skip the drain: harness-created machines and snapshots are still deleted
	// and the final sample is still taken, bounded by drain_timeout and settle.
	// The caller decides how a second signal aborts the process. With
	// preserve_on_failure the drain skips the machine of the first failure,
	// whether the steady phase ended by duration, failure or signal.
	cleanup := context.WithoutCancel(ctx)
	// Publish each boundary before the sampler can observe its new phase.
	r.steadyClock = time.Now()
	r.info.SteadyStart = r.steadyClock.UTC()
	r.phase.Store(PhaseSteady)
	samplerCtx, stopSampler := context.WithCancel(cleanup)
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		for sleepCtx(samplerCtx, r.Cfg.SampleInterval.Duration) {
			r.scrapeAll(samplerCtx)
		}
	}()

	r.recorded(r.writeInfo())
	steady, stopSteady := context.WithTimeout(ctx, r.Cfg.Duration.Duration)
	r.keepMu.Lock()
	r.stopSteady = stopSteady
	if r.recordingErr != nil {
		stopSteady()
	}
	r.keepMu.Unlock()
	var wg sync.WaitGroup
	for w := 1; w <= r.Cfg.Workers; w++ {
		wg.Add(1)
		go func(w int) { defer wg.Done(); r.worker(ctx, steady, w) }(w)
	}
	for s := 1; s <= r.Cfg.SessionWorkers; s++ {
		wg.Add(1)
		go func(s int) { defer wg.Done(); r.sessionWorker(ctx, steady, -s) }(s)
	}
	wg.Wait()
	r.info.SnapshotAttempts = r.fleet.snapshotAttempts
	stopSteady()
	r.info.Interrupted = ctx.Err() != nil

	r.info.DrainStart = time.Now().UTC()
	r.phase.Store(PhaseDrain)
	r.recorded(r.writeInfo())
	r.info.DrainRemaining = r.drain(cleanup)
	if err := r.finishPreserved(); err != nil {
		stopSampler()
		<-samplerDone
		return Report{}, errors.Join(fmt.Errorf("cannot write %s: %w", PreservedFile, err), r.recordingErr, r.Rec.Close())
	}
	if kept := r.keptLabels(); kept != nil {
		r.info.PreservedFailure, r.info.Preserved = true, kept
	}

	sleepCtx(cleanup, r.Cfg.Settle.Duration)
	r.phase.Store(PhaseFinal)
	stopSampler()
	<-samplerDone
	r.scrapeAll(cleanup)
	// Never publish a finished run.json before all records are complete.
	// BuildReport and Combine both refuse an unfinished run on later replay.
	manifest, closeErr := r.Rec.closeWithManifest()
	if err := errors.Join(r.recordingErr, closeErr); err != nil {
		return Report{}, err
	}
	r.info.Records = manifest
	r.info.Finished = time.Now().UTC()
	if err := r.writeInfo(); err != nil {
		return Report{}, err
	}
	report, err := BuildReport(r.Cfg.OutputDirectory)
	if err != nil {
		return report, err
	}
	return report, WriteReport(r.Cfg.OutputDirectory, report)
}

func (r *Runner) record(worker int, action string, m *fleetMachine, op string, start time.Time, err error) {
	r.recordStep(worker, action, "", m, op, start, err)
}

// recordStep records an event; step names the lifecycle step a canary event
// follows.
func (r *Runner) recordStep(worker int, action, step string, m *fleetMachine, op string, start time.Time, err error) {
	r.recordWindow(worker, action, step, m, op, start, time.Time{}, time.Now(), err)
}

func (r *Runner) recordWindow(worker int, action, step string, m *fleetMachine, op string, start, observed, end time.Time, err error) {
	ev := Event{Time: end.UTC(), Phase: r.currentPhase(), Worker: worker, Action: action, Step: step, Seconds: end.Sub(start).Seconds(), Operation: op, Outcome: "success"}
	if err == nil && !observed.IsZero() && !r.steadyClock.IsZero() {
		ev.ClientWindow = &ClientWindow{Start: observed.Sub(r.steadyClock).Nanoseconds(), End: end.Sub(r.steadyClock).Nanoseconds()}
	}
	if m != nil {
		ev.Machine = m.label
	}
	if err != nil {
		ev.Outcome, ev.Error = "failure", errorCategory(err)
		r.failures.Add(1)
	}
	r.actions.Add(1)
	r.recorded(r.Rec.Event(ev))
	if m != nil && err == nil {
		r.fleet.mu.Lock()
		e := ev
		m.lastOK = &e
		r.fleet.mu.Unlock()
	}
	// An action the operator's signal cancelled is not a failure to keep a
	// machine for; the drain treats its machine as it always has.
	signalled := errors.Is(err, context.Canceled) && r.signal != nil && r.signal.Err() != nil
	if err != nil && r.Cfg.PreserveOnFailure && !signalled {
		r.preserve(ev, m)
	}
}

// machines returns a short-lived shared listing so concurrent waits do not
// each poll the API. A cached listing is used only when it was requested
// after since, so a wait never observes state from before its own action.
func (r *Runner) machines(ctx context.Context, since time.Time) (map[string]MachineState, error) {
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	if r.cacheData != nil && r.cacheAt.After(since) && time.Since(r.cacheAt) < r.Cfg.PollInterval.Duration/2 {
		return r.cacheData, nil
	}
	requested := time.Now()
	data, err := r.API.Machines(ctx)
	if err != nil {
		return nil, err
	}
	r.cacheData, r.cacheAt = data, requested
	return data, nil
}

// wait polls until the machine reaches one of states. "absent" matches a
// machine no longer listed. Only listings requested after since count.
func (r *Runner) wait(ctx context.Context, id string, since time.Time, states ...string) (string, error) {
	for {
		list, err := r.machines(ctx, since)
		if err == nil {
			m, ok := list[id]
			for _, s := range states {
				if (!ok && s == "absent") || (ok && m.Observed == s) {
					if !ok {
						return "absent", nil
					}
					return m.Observed, nil
				}
			}
			if ok && badStates[m.Observed] {
				return m.Observed, errBadState
			}
		}
		if !sleepCtx(ctx, r.Cfg.PollInterval.Duration) {
			if s, bad := r.lastLook(ctx, id); bad {
				return s, errBadState
			}
			return "", ctx.Err()
		}
	}
}

// lastLook runs under preserve_on_failure when a wait is cut short (a signal
// or the action timeout): one fresh listing that the cut cannot cancel, so a
// machine that already reached a bad state counts as a failure and is kept,
// rather than as a cancellation and drained.
func (r *Runner) lastLook(ctx context.Context, id string) (string, bool) {
	if !r.Cfg.PreserveOnFailure {
		return "", false
	}
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	list, err := r.API.Machines(c)
	if err != nil {
		return "", false
	}
	m, ok := list[id]
	return m.Observed, ok && badStates[m.Observed]
}

func (r *Runner) act(ctx context.Context, worker int, action string, m *fleetMachine, target ...string) (string, error) {
	return r.actAs(ctx, worker, action, action, m, target...)
}

// actAs runs apiAction and records it under label.
func (r *Runner) actAs(ctx context.Context, worker int, label, apiAction string, m *fleetMachine, target ...string) (string, error) {
	start := time.Now()
	op, err := r.API.Act(ctx, apiAction, m.id)
	state := ""
	if err == nil {
		if apiAction == "stop" {
			// A stop loses RAM whatever follows; no RAM canary survives it.
			r.setCanary(m, func(c *machineCanary) { c.ram, c.ramFile = "", marker{} })
		}
		state, err = r.wait(ctx, m.id, start, target...)
	}
	r.fleet.observe(m, state)
	r.record(worker, label, m, op, start, err)
	return state, err
}

func (r *Runner) pick() string {
	mix := r.Cfg.Mix
	if r.Cfg.SnapshotBudget != 0 {
		r.fleet.mu.Lock()
		if r.fleet.snapshotAttempts >= int(r.Cfg.SnapshotBudget) {
			mix.Snapshot, mix.SnapshotRestore = 0, 0
		}
		r.fleet.mu.Unlock()
	}
	weights := []struct {
		name string
		w    int
	}{{"create", mix.Create}, {"stop_start", mix.StopStart}, {"delete", mix.Delete}, {"snapshot", mix.Snapshot}, {"checkpoint_cycle", mix.CheckpointCycle}, {"storage_pressure", mix.StoragePressure}, {"snapshot_restore", mix.SnapshotRestore}, {"stream", mix.Stream}, {"publication_restore", mix.PublicationRestore}}
	total := 0
	for _, w := range weights {
		total += w.w
	}
	n := r.Rand(total)
	for _, w := range weights {
		if n < w.w {
			return w.name
		}
		n -= w.w
	}
	return "create"
}

func (r *Runner) worker(runCtx, steady context.Context, w int) {
	for steady.Err() == nil {
		action := r.pick()
		ctx, cancel := context.WithTimeout(runCtx, r.Cfg.ActionTimeout.Duration)
		did := r.runAction(ctx, w, action)
		if !did && action != "create" {
			did = r.runAction(ctx, w, "create")
		}
		cancel()
		if !sleepCtx(steady, r.Cfg.ThinkTime.Duration) {
			return
		}
	}
}

// admit retains the reservation for a machine whose admission may have
// committed before the response was lost. Snapshots need no machine slot.
// Without a confirmed ID the drain cannot safely identify either resource.
func (r *Runner) admit(ctx context.Context, machine bool, submit func() (string, string, error)) (string, string, error) {
	if err := ctx.Err(); err != nil {
		if machine {
			r.fleet.cancelCreate()
		}
		return "", "", err
	}
	id, op, err := submit()
	if err == nil {
		return id, op, nil
	}
	var refusal *userclient.APIError
	if errors.Is(err, errBeforeMutation) ||
		(errors.As(err, &refusal) && refusal.Status >= 400 && refusal.Status < 500 && refusal.Status != 408) {
		if machine {
			r.fleet.cancelCreate()
		}
		return "", op, err
	}
	r.unconfirmedAdmission(machine)
	// The HTTP client can replace a cancellation with a transport error.
	// Keep the signal visible to preserve_on_failure for known resources.
	return "", op, errors.Join(err, ctx.Err())
}

func (r *Runner) unconfirmedAdmission(machine bool) {
	r.fleet.mu.Lock()
	if machine {
		r.fleet.pending--
		r.fleet.unconfirmed++
	} else {
		r.fleet.unconfirmedSnapshots++
	}
	r.fleet.mu.Unlock()
	r.keepMu.Lock()
	if r.stopSteady != nil {
		r.stopSteady()
	}
	r.keepMu.Unlock()
}

// runAction returns false when no machine met the action's precondition.
func (r *Runner) runAction(ctx context.Context, w int, action string) bool {
	switch action {
	case "create":
		if !r.fleet.reserveCreate(r.Cfg.MaxMachines) {
			return false
		}
		start := time.Now()
		id, op, err := r.admit(ctx, true, func() (string, string, error) { return r.API.Create(ctx) })
		if err != nil {
			r.record(w, "create", nil, op, start, err)
			return true
		}
		m := r.fleet.addCreated(id)
		state, err := r.wait(ctx, id, start, "running")
		r.fleet.observe(m, state)
		r.record(w, "create", m, op, start, err)
		if err == nil {
			r.afterCreate(ctx, w, m)
		}
		r.fleet.release(m, firstNonEmpty(state, "unknown"), false)
	case "stop_start":
		m := r.fleet.claim(r.Rand, "running")
		if m == nil {
			return false
		}
		state, err := r.act(ctx, w, "stop", m, "stopped")
		if err == nil {
			if state, err = r.act(ctx, w, "start", m, "running"); err == nil {
				r.afterStopStart(ctx, w, m)
			}
		}
		r.fleet.release(m, firstNonEmpty(state, "unknown"), false)
	case "delete":
		m := r.fleet.claim(r.Rand, "running", "stopped")
		if m == nil {
			return false
		}
		state, err := r.act(ctx, w, "delete", m, "deleted", "absent")
		r.fleet.release(m, firstNonEmpty(state, "unknown"), err == nil)
	case "snapshot":
		m := r.fleet.claimSnapshot(r.Rand, r.Cfg.SnapshotBudget)
		if m == nil {
			return false
		}
		state := m.state
		var err error
		if state == "running" {
			if state, err = r.act(ctx, w, "stop", m, "stopped"); err != nil {
				r.fleet.cancelSnapshotStop()
				r.fleet.release(m, firstNonEmpty(state, "unknown"), false)
				return true
			}
		}
		r.snapshotCycle(ctx, w, m)
		r.fleet.release(m, "stopped", false)
	case "checkpoint_cycle":
		m := r.fleet.claim(r.Rand, "running")
		if m == nil {
			return false
		}
		state, err := r.act(ctx, w, "suspend", m, "suspended")
		if err == nil {
			if state, err = r.act(ctx, w, "resume", m, "running"); err == nil {
				r.afterCheckpointCycle(ctx, w, m)
			}
		}
		r.fleet.release(m, firstNonEmpty(state, "unknown"), false)
	case "storage_pressure":
		m := r.fleet.claim(r.Rand, "running")
		if m == nil {
			return false
		}
		r.exec(ctx, w, "storage_pressure", m, r.Cfg.StoragePressureArgv)
		r.fleet.release(m, "", false)
	case "stream":
		m := r.fleet.claim(r.Rand, "running")
		if m == nil {
			return false
		}
		kind, ok := r.streamKind()
		if !ok {
			// Every kind's row budget is spent.
			r.fleet.release(m, "", false)
			return false
		}
		r.stream(ctx, w, m, kind)
		r.fleet.release(m, "", false)
	case "publication_restore":
		return r.publicationRestore(ctx, w)
	case "snapshot_restore":
		return r.snapshotRestore(ctx, w)
	}
	return true
}

// snapshotRestore stops a machine if needed, snapshots it, restores the
// snapshot into a new machine (which counts against max_machines), verifies
// there the disk markers the snapshot captured and deletes the snapshot. The source stays
// stopped; the restored machine joins the fleet.
func (r *Runner) snapshotRestore(ctx context.Context, w int) bool {
	if !r.fleet.reserveCreate(r.Cfg.MaxMachines) {
		return false
	}
	m := r.fleet.claimSnapshot(r.Rand, r.Cfg.SnapshotBudget)
	if m == nil {
		r.fleet.cancelCreate()
		return false
	}
	if m.state == "running" {
		if state, err := r.act(ctx, w, "stop", m, "stopped"); err != nil {
			r.fleet.cancelSnapshotStop()
			r.fleet.cancelCreate()
			r.fleet.release(m, firstNonEmpty(state, "unknown"), false)
			return true
		}
	}
	id, err := r.createSnapshot(ctx, w, m)
	if err == nil && !r.fleet.isKept(m) {
		start := time.Now()
		var nid, op string
		if nid, op, err = r.admit(ctx, true, func() (string, string, error) { return r.API.RestoreSnapshot(ctx, id) }); err != nil {
			r.record(w, "snapshot_restore", m, op, start, err)
		} else {
			n := r.fleet.addCreated(nid)
			state, err := r.wait(ctx, nid, start, "running")
			r.fleet.observe(n, state)
			r.record(w, "snapshot_restore", n, op, start, err)
			if err == nil {
				r.afterRestore(ctx, w, id, n)
			}
			r.fleet.release(n, firstNonEmpty(state, "unknown"), false)
		}
	} else {
		r.fleet.cancelCreate()
	}
	if id != "" {
		r.deleteSnapshot(ctx, w, m, id)
	}
	r.fleet.release(m, "stopped", false)
	return true
}

func (r *Runner) exec(ctx context.Context, w int, action string, m *fleetMachine, argv []string) {
	start := time.Now()
	code, err := r.API.Exec(ctx, m.id, argv, r.Cfg.ExecTimeout.Duration)
	end := time.Now()
	if err == nil && code != 0 {
		err = errExecFailed
	}
	var observed time.Time
	if action == "storage_pressure" {
		observed = start
	}
	r.recordWindow(w, action, "", m, "", start, observed, end, err)
}

func (r *Runner) waitSnapshot(ctx context.Context, id string, states ...string) error {
	for {
		s, err := r.API.SnapshotState(ctx, id)
		if err == nil {
			for _, want := range states {
				if s == want {
					return nil
				}
			}
		}
		if !sleepCtx(ctx, r.Cfg.PollInterval.Duration) {
			return ctx.Err()
		}
	}
}

func (r *Runner) snapshotCycle(ctx context.Context, w int, m *fleetMachine) {
	if id, _ := r.createSnapshot(ctx, w, m); id != "" {
		r.deleteSnapshot(ctx, w, m, id)
	}
}

// createSnapshot snapshots a stopped machine and waits for ready. The ID is
// returned (and tracked for the drain) whenever the API admitted one.
func (r *Runner) createSnapshot(ctx context.Context, w int, m *fleetMachine) (string, error) {
	start := time.Now()
	var waitStart time.Time
	captured := r.captureSnapshot(m)
	id, op, err := r.admit(ctx, false, func() (string, string, error) { return r.API.CreateSnapshot(ctx, m.id) })
	if err == nil {
		r.fleet.mu.Lock()
		r.fleet.snapshots[id] = m.id
		if captured != nil {
			if r.fleet.snapCanary == nil {
				r.fleet.snapCanary = map[string]*machineCanary{}
			}
			r.fleet.snapCanary[id] = captured
		}
		r.fleet.mu.Unlock()
		waitStart = time.Now()
		err = r.waitSnapshot(ctx, id, "ready")
	}
	r.recordWindow(w, "snapshot_create", "", m, op, start, waitStart, time.Now(), err)
	return id, err
}

// deleteSnapshot deletes a harness snapshot unless its machine is kept.
func (r *Runner) deleteSnapshot(ctx context.Context, w int, m *fleetMachine, id string) {
	// Leave tracked snapshots to the drain once the action has ended.
	if r.fleet.isKept(m) || ctx.Err() != nil {
		return
	}
	start := time.Now()
	op, err := r.API.DeleteSnapshot(ctx, id)
	if err == nil {
		err = r.waitSnapshot(ctx, id, "deleted")
	}
	r.record(w, "snapshot_delete", m, op, start, err)
	if err == nil {
		r.fleet.mu.Lock()
		delete(r.fleet.snapshots, id)
		delete(r.fleet.snapCanary, id)
		r.fleet.mu.Unlock()
	}
}

func (r *Runner) sessionWorker(runCtx, steady context.Context, w int) {
	for steady.Err() == nil {
		m := r.fleet.claim(r.Rand, "running")
		if m != nil {
			ctx, cancel := context.WithTimeout(runCtx, r.Cfg.ExecTimeout.Duration+time.Minute)
			r.exec(ctx, w, "session", m, r.Cfg.SessionArgv)
			cancel()
			r.fleet.release(m, "", false)
		}
		if !sleepCtx(steady, r.Cfg.ThinkTime.Duration) {
			return
		}
	}
}

// drain deletes every harness-created machine and snapshot except those kept
// under preserve_on_failure. It returns how many of the others remain when
// the drain timeout expires.
func (r *Runner) drain(ctx context.Context) int {
	ctx, cancel := context.WithTimeout(ctx, r.Cfg.DrainTimeout.Duration)
	defer cancel()
	type tracked struct {
		id    string
		owner *fleetMachine // nil once the owner was deleted
	}
	r.fleet.mu.Lock()
	snapshots := make([]tracked, 0, len(r.fleet.snapshots))
	for id, owner := range r.fleet.snapshots {
		snapshots = append(snapshots, tracked{id, r.fleet.machines[owner]})
	}
	// No ID is available for these admissions. Do not guess which
	// resource belongs to this run or claim a clean drain.
	remaining := r.fleet.unconfirmed + r.fleet.unconfirmedSnapshots
	r.fleet.mu.Unlock()
	sort.Slice(snapshots, func(i, j int) bool { return snapshots[i].id < snapshots[j].id })
	for _, s := range snapshots {
		// A kept machine's snapshots stay, including those of a machine kept
		// by an earlier drain snapshot failure.
		if s.owner != nil && r.fleet.isKept(s.owner) {
			continue
		}
		start := time.Now()
		op, err := r.API.DeleteSnapshot(ctx, s.id)
		if err == nil {
			err = r.waitSnapshot(ctx, s.id, "deleted")
		}
		// Under preserve_on_failure the failure is the owner's, which is then
		// kept; without it the event stays machine-less as before.
		var owner *fleetMachine
		if r.Cfg.PreserveOnFailure {
			owner = s.owner
		}
		r.record(0, "drain_snapshot_delete", owner, op, start, err)
		if err == nil {
			// Deleted: no longer one of the owner's snapshots should the
			// owner be kept later in the drain (preserved.json lists them).
			r.fleet.mu.Lock()
			delete(r.fleet.snapshots, s.id)
			delete(r.fleet.snapCanary, s.id)
			r.fleet.mu.Unlock()
		}
		if err != nil && (s.owner == nil || !r.fleet.isKept(s.owner)) {
			remaining++
		}
	}
	var wg sync.WaitGroup
	var left atomic.Int64
	sem := make(chan struct{}, max(1, r.Cfg.Workers))
	for _, m := range r.fleet.all() {
		if r.fleet.isKept(m) {
			continue
		}
		wg.Add(1)
		go func(m *fleetMachine) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if m.state == "suspended" {
				// A failed drain resume can be the first failure; the
				// machine is then kept, not deleted.
				if _, err := r.actAs(ctx, 0, "drain_resume", "resume", m, "running"); err != nil && r.fleet.isKept(m) {
					return
				}
			}
			if _, err := r.actAs(ctx, 0, "drain_delete", "delete", m, "deleted", "absent"); err != nil && !r.fleet.isKept(m) {
				left.Add(1)
			}
		}(m)
	}
	wg.Wait()
	return remaining + int(left.Load())
}
