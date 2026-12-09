package hostruntime

import (
	"context"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

// guestJobLimit bounds the helper's per-machine job start journal.
const guestJobLimit = 256

// guestJobCallTimeout bounds one helper-to-guest job control exchange.
const guestJobCallTimeout = 10 * time.Second

// guestJobBackend exchanges one frame with the guest and returns any decoded
// response, including guest error responses, for the caller to classify.
type guestJobBackend interface {
	Call(context.Context, guestprotocol.Request) (guestprotocol.Response, error)
}

type guestJobCall struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// guestJobIntent is the helper's one-shot start record for a job. It is
// written exclusively before the start frame is sent; once it exists, a start
// request is only ever answered by observing the guest, so no grant, node
// retry or helper restart can start the same job twice.
type guestJobIntent struct {
	Version          int       `json:"version"`
	JobID            string    `json:"job_id"`
	CommandSHA256    string    `json:"command_sha256"`
	StartOperationID string    `json:"start_operation_id"`
	AgentEpoch       string    `json:"agent_epoch"`
	StartedAt        time.Time `json:"started_at"`
	RetainUntil      time.Time `json:"retain_until"`
}

var guestJobFile = regexp.MustCompile(`^([0-9a-f]{32})\.json$`)
var guestEpochPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// guestJobFamily is the helper's per-machine job start journal.
const guestJobFamily = "guest-exec-jobs"

// guestJobInventoryAt reads every intent and removes those past RetainUntil,
// below the journal directory descriptor (SEC-90 slice 4): the journal is
// created and checked below the pinned workspace (createTrustedJournalAt:
// root-owned, not group- or other-writable, mode 0700, the workspace entry
// made durable), and its listing, reads, removals and barrier act below
// that descriptor. A removed intent can never be restarted: its command
// expired long before.
func guestJobInventoryAt(journal *os.File, now time.Time) (map[string]guestJobIntent, error) {
	names, e := listJournalAt(journal, guestJobLimit*2+1)
	if e != nil {
		return nil, e
	}
	if len(names) > guestJobLimit*2 {
		return nil, ErrRecoveryRequired
	}
	out := map[string]guestJobIntent{}
	removed := false
	for _, name := range names {
		match := guestJobFile.FindStringSubmatch(name)
		if match == nil {
			return nil, ErrRecoveryRequired
		}
		var in guestJobIntent
		if e = execReadAt(journal, name, &in); e != nil {
			return nil, e
		}
		if in.Version != 1 || in.JobID != match[1] || !digestPattern.MatchString(in.CommandSHA256) || !operationPattern.MatchString(in.StartOperationID) || !guestEpochPattern.MatchString(in.AgentEpoch) || in.StartedAt.IsZero() || !in.RetainUntil.After(in.StartedAt) {
			return nil, ErrRecoveryRequired
		}
		if !now.Before(in.RetainUntil) {
			if e = unlinkJournalAt(journal, name); e != nil {
				return nil, e
			}
			removed = true
			continue
		}
		out[in.JobID] = in
	}
	if removed {
		if e = syncJournalDir(journal); e != nil {
			return nil, e
		}
	}
	return out, nil
}

func guestJobStart(c guestexecjob.Command, epoch string) *guestprotocol.ExecJobRequest {
	uid, gid := uint32(guestexec.GuestUID), uint32(guestexec.GuestGID)
	return &guestprotocol.ExecJobRequest{JobID: c.JobID, AgentEpoch: epoch, Argv: append([]string{}, c.Argv...), UID: &uid, GID: &gid, Env: append([]string{}, c.Env...), Cwd: c.Cwd, MaxRuntimeMS: c.MaxRuntimeMS, TailBytes: c.TailBytes}
}

// ExecJob performs one bounded job control action (start, observe, cancel)
// for a job on this manager's live runtime. It never holds the lifecycle
// mutex across guest I/O; lifecycle cancellation (cancelGuestExec) cancels an
// in-flight call. A guest that does not negotiate protocol v2 and exec-job-v1
// is refused with a typed observation; nothing is sent to it.
func (m *PersistentManager) ExecJob(ctx context.Context, action string, c guestexecjob.Command, g executiongrant.Grant, public string) (guestexecjob.Observation, error) {
	var empty guestexecjob.Observation
	scope := executiongrant.ExecJobScope(action)
	hash, e := c.SHA256()
	if e != nil || scope == "" {
		return empty, ErrInvalid
	}
	verify := func() error {
		return executiongrant.VerifyExecJobFor(public, g, scope, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.JobID, time.Now().UTC())
	}
	if e = verify(); e != nil {
		return empty, e
	}
	m.mu.Lock()
	if m.closed || m.ctx.Err() != nil {
		m.mu.Unlock()
		return empty, ErrRecoveryRequired
	}
	backend, ok := m.session.(guestJobBackend)
	if !ok || m.active.State != "running" || m.active.OperationID != c.StartOperationID || m.active.CommandSHA256 != c.StartCommandSHA256 || m.lock == nil {
		m.mu.Unlock()
		return empty, ErrProfileConflict
	}
	// The journal is created and opened once, beneath the pinned workspace;
	// the inventory and the start intent act below that descriptor (SEC-90
	// slice 4).
	journal, e := createTrustedJournalAt(m.p.Workspace, guestJobFamily)
	if e != nil {
		m.mu.Unlock()
		return empty, e
	}
	defer journal.Close()
	if execRetirementOpenedHook != nil {
		execRetirementOpenedHook(journal)
	}
	now := time.Now().UTC()
	intents, e := guestJobInventoryAt(journal, now)
	if e != nil {
		m.mu.Unlock()
		return empty, e
	}
	in, started := intents[c.JobID]
	if _, starting := m.jobStarts[c.JobID]; starting {
		// A start of this job is in flight: its intent may be about to be
		// written or its frame to be sent. Answering job_not_found now would
		// let the control plane finalize a cancel while the job starts, so
		// every concurrent call for the job is retried by the caller instead.
		m.mu.Unlock()
		return empty, ErrBusy
	}
	if started && (in.CommandSHA256 != hash || in.StartOperationID != c.StartOperationID) {
		m.mu.Unlock()
		return empty, ErrProfileConflict
	}
	if !started {
		if action != guestexecjob.ActionStart {
			// This helper never sent the job: nothing can be observed or canceled.
			m.mu.Unlock()
			return guestexecjob.Refusal(c, guestexecjob.StateUnknown, guestexecjob.ErrorJobNotFound, now)
		}
		if e = c.ValidateAt(now); e != nil {
			m.mu.Unlock()
			return empty, e
		}
		if len(intents) >= guestJobLimit {
			m.mu.Unlock()
			return empty, ErrBusy
		}
	}
	if _, e = m.inspectLocked(ctx); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	if e = verify(); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	end := now.Add(guestJobCallTimeout)
	if g.Payload.ExpiresAt.Before(end) {
		end = g.Payload.ExpiresAt
	}
	run, cancel := context.WithDeadline(ctx, end)
	stop := context.AfterFunc(m.ctx, cancel)
	call := &guestJobCall{cancel: cancel, done: make(chan struct{})}
	if m.jobCalls == nil {
		m.jobCalls = map[*guestJobCall]struct{}{}
	}
	for old := range m.jobCalls {
		select {
		case <-old.done:
			delete(m.jobCalls, old)
		default:
		}
	}
	m.jobCalls[call] = struct{}{}
	if !started {
		// Held until the start exchange has finished, including the frame.
		if m.jobStarts == nil {
			m.jobStarts = map[string]struct{}{}
		}
		m.jobStarts[c.JobID] = struct{}{}
	}
	m.mu.Unlock()
	defer func() {
		stop()
		cancel()
		// done is closed before the mutex is taken: cancelGuestJobCalls waits
		// for it while holding the mutex.
		close(call.done)
		if !started {
			m.mu.Lock()
			delete(m.jobStarts, c.JobID)
			m.mu.Unlock()
		}
	}()

	refuse := func(state, code string) (guestexecjob.Observation, error) {
		return guestexecjob.Refusal(c, state, code, time.Now())
	}
	ready, e := backend.Call(run, guestprotocol.Request{Version: guestprotocol.Version, ID: c.JobID, Op: "ready"})
	if e != nil {
		return empty, e
	}
	if ready.Version != guestprotocol.Version || ready.ID != c.JobID || ready.Error != "" {
		return empty, ErrRecoveryRequired
	}
	if !slices.Contains(ready.Capabilities, guestexecjob.ProtocolCapability) || !slices.Contains(ready.Capabilities, guestexecjob.Capability) {
		if !started {
			// Explicit negotiation failed: refuse; never fall back to the
			// bounded 30-second exec.
			return refuse(guestexecjob.StateRejected, guestexecjob.ErrorUnsupportedByGuest)
		}
		return refuse(guestexecjob.StateLost, guestexecjob.ErrorGuestAgentRestarted)
	}
	epoch := ready.PTYAgentEpoch
	if !guestEpochPattern.MatchString(epoch) {
		return empty, ErrRecoveryRequired
	}
	if started && epoch != in.AgentEpoch {
		return refuse(guestexecjob.StateLost, guestexecjob.ErrorGuestAgentRestarted)
	}
	request := guestprotocol.Request{Version: guestprotocol.ExecJobProtocolVersion, ID: c.JobID, ExecJob: &guestprotocol.ExecJobRequest{JobID: c.JobID, AgentEpoch: epoch}}
	switch {
	case !started:
		request.Op = "exec_job_start"
		request.ExecJob = guestJobStart(c, epoch)
		in = guestJobIntent{Version: 1, JobID: c.JobID, CommandSHA256: hash, StartOperationID: c.StartOperationID, AgentEpoch: epoch, StartedAt: time.Now().UTC(), RetainUntil: c.PrivateUntil().UTC()}
		m.mu.Lock()
		e = writeExclusiveAt(journal, c.JobID+".json", in)
		m.mu.Unlock()
		if e != nil {
			// A concurrent start won; the next attempt observes it.
			return empty, e
		}
	case action == guestexecjob.ActionCancel:
		request.Op = "exec_job_cancel"
	default:
		request.Op = "exec_job_status"
	}
	response, e := backend.Call(run, request)
	if e != nil {
		return empty, e
	}
	if response.Error != "" {
		switch {
		case response.Error == "exec_job_not_found":
			return refuse(guestexecjob.StateUnknown, guestexecjob.ErrorJobNotFound)
		case response.Error == "stale_incarnation":
			return refuse(guestexecjob.StateLost, guestexecjob.ErrorGuestAgentRestarted)
		case !started && response.Error == "exec_job_busy":
			return refuse(guestexecjob.StateRejected, guestexecjob.ErrorGuestBusy)
		case !started && response.Error == "invalid_exec_job":
			return refuse(guestexecjob.StateRejected, guestexecjob.ErrorInvalidCommand)
		case response.Version == guestprotocol.Version && (response.Error == "invalid_request" || response.Error == "invalid_frame" || response.Error == "unsupported_operation"):
			// A v1-only agent answered the v2 frame (it refuses before any
			// handler runs, so nothing was started).
			if !started {
				return refuse(guestexecjob.StateRejected, guestexecjob.ErrorUnsupportedByGuest)
			}
			return refuse(guestexecjob.StateLost, guestexecjob.ErrorGuestAgentRestarted)
		}
		return empty, ErrRecoveryRequired
	}
	s := response.ExecJob
	if response.Version != guestprotocol.ExecJobProtocolVersion || response.ID != c.JobID || s == nil || s.JobID != c.JobID || s.AgentEpoch != epoch || s.RequestSHA256 != guestprotocol.ExecJobRequestSHA256(*guestJobStart(c, epoch)) {
		return empty, ErrRecoveryRequired
	}
	o := guestexecjob.Observation{Version: guestexecjob.Version, JobID: c.JobID, CommandSHA256: hash, State: s.State, ExitCode: s.ExitCode, Stdout: s.Stdout, Stderr: s.Stderr, StdoutBytes: s.StdoutBytes, StderrBytes: s.StderrBytes, Truncated: s.Truncated, CancelRequested: s.CancelRequested, AgentEpoch: epoch, ElapsedMS: s.ElapsedMS, ObservedAt: time.Now().UTC()}
	if o.ValidateFor(c) != nil {
		return empty, ErrRecoveryRequired
	}
	return o, nil
}

func (f *PersistentFleet) ExecJob(ctx context.Context, action string, c guestexecjob.Command, g executiongrant.Grant, public string) (guestexecjob.Observation, error) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return guestexecjob.Observation{}, ErrRecoveryRequired
	}
	m, entry, e := f.lookup(c.StartOperationID)
	f.mu.Unlock()
	if e != nil {
		return guestexecjob.Observation{}, e
	}
	if entry.CommandSHA256 != c.StartCommandSHA256 {
		return guestexecjob.Observation{}, ErrProfileConflict
	}
	return m.ExecJob(ctx, action, c, g, public)
}

// cancelGuestJobCalls is called with the lifecycle mutex held. Calls close
// done without that mutex, so waiting here cannot deadlock.
func (m *PersistentManager) cancelGuestJobCalls() error {
	for call := range m.jobCalls {
		call.cancel()
	}
	deadline := time.After(2 * time.Second)
	for call := range m.jobCalls {
		select {
		case <-call.done:
			delete(m.jobCalls, call)
		case <-deadline:
			return ErrRecoveryRequired
		}
	}
	return nil
}
