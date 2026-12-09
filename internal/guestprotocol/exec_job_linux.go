//go:build linux

package guestprotocol

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/guestexecjob"
)

// jobConfig carries the guest job bounds. Production uses defaultJobConfig;
// tests shorten runtime minimums, grace and retention.
type jobConfig struct {
	minRuntime, maxRuntime time.Duration
	grace, retention       time.Duration
	maxActive, maxRecords  int
}

func defaultJobConfig() jobConfig {
	return jobConfig{minRuntime: guestexecjob.MinRuntime, maxRuntime: guestexecjob.MaxRuntimeCeiling, grace: guestexecjob.CancelGrace, retention: guestexecjob.GuestRetention, maxActive: guestexecjob.GuestMaxActive, maxRecords: guestexecjob.GuestMaxRecords}
}

// jobManager owns every long-running job of one listener lifetime. Jobs are
// tied to the listener's work context, never to the connection that started
// them: closing a connection, a host relay reconnect or a host helper restart
// does not affect a job. Agent shutdown (work cancellation) kills every job.
type jobManager struct {
	ctx   context.Context
	epoch string
	cfg   jobConfig
	mu    sync.Mutex
	jobs  map[string]*guestJob
	wg    sync.WaitGroup
}

type guestJob struct {
	id, hash        string
	started, ended  time.Time
	state           string
	exitCode        *int
	stdout, stderr  *tailBuffer
	cancelRequested bool
	cancel          chan struct{}
}

func newJobManager(ctx context.Context, epoch string, cfg jobConfig) *jobManager {
	return &jobManager{ctx: ctx, epoch: epoch, cfg: cfg, jobs: map[string]*guestJob{}}
}

// tailBuffer keeps the most recent capacity bytes and a total byte count.
// Output keeps draining after the tail is full, so a chatty job never blocks
// on its pipe.
type tailBuffer struct {
	mu    sync.Mutex
	buf   []byte
	cap   int
	total int64
}

func newTailBuffer(capacity int) *tailBuffer { return &tailBuffer{cap: capacity} }
func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += int64(len(p))
	if len(p) >= b.cap {
		b.buf = append(b.buf[:0], p[len(p)-b.cap:]...)
		return len(p), nil
	}
	if over := len(b.buf) + len(p) - b.cap; over > 0 {
		b.buf = append(b.buf[:0], b.buf[over:]...)
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}
func (b *tailBuffer) snapshot() ([]byte, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf...), b.total
}

var jobIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// handle intercepts version-2 job frames and advertises job support in the
// version-1 ready response. Every other frame passes to next unchanged.
func (m *jobManager) handle(ctx context.Context, req Request, next func(context.Context, Request) Response) Response {
	if req.Version != ExecJobProtocolVersion {
		if req.ExecJob != nil {
			return Response{Version: Version, Error: "invalid_request"}
		}
		out := next(ctx, req)
		if req.Op == "ready" && out.Error == "" {
			out.Capabilities = append(out.Capabilities, guestexecjob.ProtocolCapability, guestexecjob.Capability)
		}
		return out
	}
	out := Response{Version: ExecJobProtocolVersion, ID: req.ID}
	if !jobIDPattern.MatchString(req.ID) || req.ExecJob == nil || req.ExecJob.JobID != req.ID || req.Exec != nil || req.Clock != nil || req.File != nil || req.PTY != nil || req.Discover != nil || req.Shutdown != nil || req.Network != nil || req.NetworkObserve != nil || req.Android != nil || req.AndroidAction != nil {
		out.ID = ""
		out.Error = "invalid_request"
		return out
	}
	q := *req.ExecJob
	if q.AgentEpoch != m.epoch {
		out.Error = "stale_incarnation"
		return out
	}
	if ctx.Err() != nil || m.ctx.Err() != nil {
		out.Error = "request_canceled"
		return out
	}
	var status *ExecJobStatus
	switch req.Op {
	case "exec_job_start":
		status, out.Error = m.start(q)
	case "exec_job_status", "exec_job_cancel":
		if len(q.Argv) != 0 || q.UID != nil || q.GID != nil || len(q.Env) != 0 || q.Cwd != "" || q.MaxRuntimeMS != 0 || q.TailBytes != 0 {
			out.Error = "invalid_exec_job"
			return out
		}
		status, out.Error = m.lookup(q.JobID, req.Op == "exec_job_cancel")
	default:
		out.Error = "unsupported_operation"
	}
	out.ExecJob = status
	return out
}

func (m *jobManager) validateStart(q ExecJobRequest) (string, error) {
	if q.UID == nil || q.GID == nil || len(q.Argv) == 0 || len(q.Argv) > 128 || !filepath.IsAbs(q.Argv[0]) || !filepath.IsAbs(q.Cwd) || len(q.Env) > 128 || q.TailBytes < 1 || q.TailBytes > guestexecjob.MaxTailBytes {
		return "", errors.New("invalid exec job")
	}
	if q.MaxRuntimeMS < m.cfg.minRuntime.Milliseconds() || q.MaxRuntimeMS > m.cfg.maxRuntime.Milliseconds() {
		return "", errors.New("invalid exec job runtime")
	}
	for _, a := range q.Argv {
		if strings.ContainsRune(a, 0) {
			return "", errors.New("nul argv")
		}
	}
	seen := map[string]bool{}
	for _, e := range q.Env {
		k, _, ok := strings.Cut(e, "=")
		if !ok || k == "" || strings.ContainsRune(e, 0) || seen[k] {
			return "", errors.New("invalid env")
		}
		seen[k] = true
	}
	if strings.ContainsRune(q.Cwd, 0) {
		return "", errors.New("nul cwd")
	}
	return ExecJobRequestSHA256(q), nil
}

// sweepLocked forgets finished jobs older than retention, then, if the table
// is still full, the oldest finished job. Running jobs are never evicted.
func (m *jobManager) sweepLocked(now time.Time) {
	var oldest *guestJob
	for id, j := range m.jobs {
		if j.state == guestexecjob.StateRunning {
			continue
		}
		if now.Sub(j.ended) >= m.cfg.retention {
			delete(m.jobs, id)
			continue
		}
		if oldest == nil || j.ended.Before(oldest.ended) {
			oldest = j
		}
	}
	if len(m.jobs) >= m.cfg.maxRecords && oldest != nil {
		delete(m.jobs, oldest.id)
	}
}

func (m *jobManager) start(q ExecJobRequest) (*ExecJobStatus, string) {
	hash, e := m.validateStart(q)
	if e != nil {
		return nil, "invalid_exec_job"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if j, ok := m.jobs[q.JobID]; ok {
		if j.hash != hash {
			return nil, "exec_job_conflict"
		}
		s := m.statusLocked(j)
		s.Replayed = true
		return s, ""
	}
	now := time.Now()
	m.sweepLocked(now)
	active := 0
	for _, j := range m.jobs {
		if j.state == guestexecjob.StateRunning {
			active++
		}
	}
	if active >= m.cfg.maxActive || len(m.jobs) >= m.cfg.maxRecords {
		return nil, "exec_job_busy"
	}
	if m.ctx.Err() != nil {
		return nil, "request_canceled"
	}
	j := &guestJob{id: q.JobID, hash: hash, started: now, state: guestexecjob.StateRunning, stdout: newTailBuffer(q.TailBytes), stderr: newTailBuffer(q.TailBytes), cancel: make(chan struct{})}
	cmd := exec.Command(q.Argv[0], q.Argv[1:]...)
	cmd.Env = append([]string{}, q.Env...)
	cmd.Dir = q.Cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: *q.UID, Gid: *q.GID, Groups: []uint32{}}}
	cmd.Stdout = j.stdout
	cmd.Stderr = j.stderr
	// After the leader exits, inherited pipes held by escaped descendants are
	// closed after this delay so the job always reaches a final state.
	cmd.WaitDelay = 500 * time.Millisecond
	if e = cmd.Start(); e != nil {
		j.state = guestexecjob.StateStartFailed
		j.ended = time.Now()
		m.jobs[j.id] = j
		return m.statusLocked(j), ""
	}
	m.jobs[j.id] = j
	m.wg.Add(1)
	go m.run(j, cmd, time.Duration(q.MaxRuntimeMS)*time.Millisecond)
	return m.statusLocked(j), ""
}

// run enforces the hard runtime, cancellation (SIGTERM, then SIGKILL after the
// grace) and agent shutdown (SIGKILL), always on the whole process group.
func (m *jobManager) run(j *guestJob, cmd *exec.Cmd, limit time.Duration) {
	defer m.wg.Done()
	pgid := cmd.Process.Pid
	kill := func(sig syscall.Signal) { _ = syscall.Kill(-pgid, sig) }
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	final := guestexecjob.StateExited
	select {
	case <-waited:
	case <-deadline.C:
		final = guestexecjob.StateTimedOut
		kill(syscall.SIGKILL)
		<-waited
	case <-m.ctx.Done():
		final = guestexecjob.StateCanceled
		kill(syscall.SIGKILL)
		<-waited
	case <-j.cancel:
		final = guestexecjob.StateCanceled
		kill(syscall.SIGTERM)
		grace := time.NewTimer(m.cfg.grace)
		select {
		case <-waited:
		case <-grace.C:
			kill(syscall.SIGKILL)
			<-waited
		case <-deadline.C:
			kill(syscall.SIGKILL)
			<-waited
		}
		grace.Stop()
	}
	// Kill ordinary descendants left in the group after the leader exits. A
	// tenant may deliberately escape the group; this is not a guest sandbox.
	kill(syscall.SIGKILL)
	code := cmd.ProcessState.ExitCode()
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() && final == guestexecjob.StateExited {
		// Killed by a signal nobody on the host requested (for example the
		// guest OOM killer): report the shell convention 128+signal.
		code = 128 + int(ws.Signal())
	}
	m.mu.Lock()
	j.state = final
	j.ended = time.Now()
	j.exitCode = &code
	m.mu.Unlock()
}

func (m *jobManager) lookup(id string, cancel bool) (*ExecJobStatus, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return nil, "exec_job_not_found"
	}
	if cancel && j.state == guestexecjob.StateRunning && !j.cancelRequested {
		j.cancelRequested = true
		close(j.cancel)
	}
	return m.statusLocked(j), ""
}

func (m *jobManager) statusLocked(j *guestJob) *ExecJobStatus {
	stdout, outBytes := j.stdout.snapshot()
	stderr, errBytes := j.stderr.snapshot()
	end := time.Now()
	if j.state != guestexecjob.StateRunning {
		end = j.ended
	}
	s := &ExecJobStatus{JobID: j.id, AgentEpoch: m.epoch, RequestSHA256: j.hash, State: j.state, Stdout: stdout, Stderr: stderr, StdoutBytes: outBytes, StderrBytes: errBytes, CancelRequested: j.cancelRequested, ElapsedMS: end.Sub(j.started).Milliseconds()}
	s.Truncated = outBytes > int64(len(stdout)) || errBytes > int64(len(stderr))
	if j.exitCode != nil {
		code := *j.exitCode
		s.ExitCode = &code
	}
	return s
}

// close waits for every job to be killed and reaped after the work context
// is canceled. The caller cancels that context first.
func (m *jobManager) close(ctx context.Context) error {
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return errors.New("guest exec jobs did not stop within shutdown deadline")
	}
}
