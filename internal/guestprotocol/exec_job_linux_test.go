//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexecjob"
)

type jobWire struct {
	t      *testing.T
	addr   string
	cancel context.CancelFunc
	done   chan error
	epoch  string
}

// startJobWire serves the full production handler stack (PTY epoch, job
// manager) over TCP with test-shortened job bounds.
func startJobWire(t *testing.T, cfg jobConfig) *jobWire {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("credential-switch test requires root lab")
	}
	saved := jobSettings
	jobSettings = cfg
	t.Cleanup(func() { jobSettings = saved })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := &jobWire{t: t, addr: listener.Addr().String(), cancel: cancel, done: make(chan error, 1), epoch: shutdownFixture().AgentEpoch}
	go func() {
		w.done <- serveWithPTY(ctx, listener, func(context.Context, time.Time) error { return nil }, func(context.Context) (ownedPTY, error) { return &shutdownTestPTY{}, nil })
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-w.done:
		case <-time.After(5 * time.Second):
			t.Error("job wire server did not stop")
		}
	})
	return w
}

// rpc opens a fresh connection per request: nothing about a job depends on
// the connection that started it.
func (w *jobWire) rpc(q Request) Response {
	w.t.Helper()
	conn, err := net.DialTimeout("tcp", w.addr, time.Second)
	if err != nil {
		w.t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err = WriteFrame(conn, q); err != nil {
		w.t.Fatal(err)
	}
	var out Response
	if err = ReadFrame(conn, &out); err != nil {
		w.t.Fatal(err)
	}
	return out
}

func testJobSettings() jobConfig {
	c := defaultJobConfig()
	c.minRuntime = 50 * time.Millisecond
	c.grace = 200 * time.Millisecond
	return c
}

func (w *jobWire) startRequest(id string, maxRuntimeMS int64, tail int, argv ...string) Request {
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	return Request{Version: ExecJobProtocolVersion, ID: id, Op: "exec_job_start", ExecJob: &ExecJobRequest{JobID: id, AgentEpoch: w.epoch, Argv: argv, UID: &uid, GID: &gid, Env: []string{"PATH=/usr/bin:/bin"}, Cwd: "/", MaxRuntimeMS: maxRuntimeMS, TailBytes: tail}}
}
func (w *jobWire) control(op, id string) Response {
	return w.rpc(Request{Version: ExecJobProtocolVersion, ID: id, Op: op, ExecJob: &ExecJobRequest{JobID: id, AgentEpoch: w.epoch}})
}
func (w *jobWire) waitFinal(id string, within time.Duration) *ExecJobStatus {
	w.t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		r := w.control("exec_job_status", id)
		if r.Error != "" || r.ExecJob == nil {
			w.t.Fatalf("status failed: %+v", r)
		}
		if r.ExecJob.State != guestexecjob.StateRunning {
			return r.ExecJob
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.t.Fatal("job did not finish")
	return nil
}
func jobID(c byte) string { return strings.Repeat(string(c), 32) }

func waitPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(path); err == nil {
			if pid, _ := strconv.Atoi(strings.TrimSpace(string(data))); pid > 0 {
				return pid
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("job child never started")
	return 0
}
func assertGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("job process %d survived", pid)
}

func TestExecJobNegotiationIsExplicitAndV1StaysByteCompatible(t *testing.T) {
	w := startJobWire(t, testJobSettings())
	ready := w.rpc(Request{Version: 1, ID: "ready", Op: "ready"})
	if ready.Version != 1 || ready.Error != "" || !slices.Contains(ready.Capabilities, guestexecjob.ProtocolCapability) || !slices.Contains(ready.Capabilities, guestexecjob.Capability) || !slices.Contains(ready.Capabilities, "exec-v1") {
		t.Fatalf("ready does not negotiate job support: %+v", ready)
	}
	// A bounded v1 exec is answered in v1 with exactly the pre-job encoding.
	exec := testExec("/bin/echo", "hi")
	r := w.rpc(Request{Version: 1, ID: "v1", Op: "exec", Exec: exec})
	raw, _ := json.Marshal(r)
	if r.Version != 1 || r.Error != "" || r.ExecJob != nil || bytes.Contains(raw, []byte("exec_job")) || string(raw) != `{"version":1,"id":"v1","exec":{"stdout":"aGkK","exit_code":0,"timed_out":false,"canceled":false,"truncated":false}}` {
		t.Fatalf("v1 exec encoding changed: %s", raw)
	}
	// The bounded exec keeps its 30 s cap: a job is the only longer path.
	exec.TimeoutMS = 45000
	if r = w.rpc(Request{Version: 1, ID: "v1-long", Op: "exec", Exec: exec}); r.Error != "invalid_exec" {
		t.Fatalf("bounded exec accepted 45 s: %+v", r)
	}
	// A v1 frame never carries a job payload, and a v2 frame never carries v1 ops.
	if r = w.rpc(Request{Version: 1, ID: jobID('a'), Op: "exec_job_start", ExecJob: &ExecJobRequest{JobID: jobID('a')}}); r.Error != "invalid_request" || r.Version != 1 {
		t.Fatalf("v1 job frame accepted: %+v", r)
	}
	if r = w.rpc(Request{Version: 2, ID: jobID('a'), Op: "exec", Exec: testExec("/bin/true"), ExecJob: &ExecJobRequest{JobID: jobID('a'), AgentEpoch: w.epoch}}); r.Error != "invalid_request" {
		t.Fatalf("v2 frame carried v1 exec: %+v", r)
	}
	if r = w.rpc(Request{Version: 2, ID: jobID('a'), Op: "ready", ExecJob: &ExecJobRequest{JobID: jobID('a'), AgentEpoch: w.epoch}}); r.Error != "unsupported_operation" || r.Version != 2 {
		t.Fatalf("v2 ready accepted: %+v", r)
	}
	if r = w.rpc(Request{Version: 3, ID: "x", Op: "ready"}); r.Error != "invalid_request" {
		t.Fatalf("unknown version accepted: %+v", r)
	}
	// Stale epoch and unknown jobs are typed refusals.
	stale := w.startRequest(jobID('b'), 1000, 16, "/bin/true")
	stale.ExecJob.AgentEpoch = strings.Repeat("0", 32)
	if r = w.rpc(stale); r.Error != "stale_incarnation" || r.ExecJob != nil {
		t.Fatalf("stale epoch accepted: %+v", r)
	}
	if r = w.control("exec_job_status", jobID('c')); r.Error != "exec_job_not_found" {
		t.Fatalf("unknown job: %+v", r)
	}
}

// An old guest (protocol v1 only, the current rootfs agent) never advertises
// the job capabilities and refuses a v2 frame instead of running anything.
func TestOldGuestRefusesJobFrames(t *testing.T) {
	uid, gid := uint32(0), uint32(0)
	ready := HandleContext(context.Background(), Request{Version: 1, ID: "ready", Op: "ready"})
	if slices.Contains(ready.Capabilities, guestexecjob.Capability) || slices.Contains(ready.Capabilities, guestexecjob.ProtocolCapability) {
		t.Fatal("legacy handler advertised job support")
	}
	q := Request{Version: 2, ID: jobID('d'), Op: "exec_job_start", ExecJob: &ExecJobRequest{JobID: jobID('d'), AgentEpoch: strings.Repeat("e", 32), Argv: []string{"/bin/touch", "/tmp/never"}, UID: &uid, GID: &gid, Cwd: "/", MaxRuntimeMS: 1000, TailBytes: 1}}
	r := HandleContext(context.Background(), q)
	if r.Error != "invalid_request" || r.Version != 1 || r.ExecJob != nil {
		t.Fatalf("legacy handler did not refuse v2: %+v", r)
	}
	// The old agent binary decodes frames into its v1 Request, which has no
	// exec_job field; strict decoding refuses the frame before any handler.
	var frame bytes.Buffer
	if err := WriteFrame(&frame, q); err != nil {
		t.Fatal(err)
	}
	var legacy struct {
		Version int             `json:"version"`
		ID      string          `json:"id"`
		Op      string          `json:"op"`
		Exec    json.RawMessage `json:"exec,omitempty"`
	}
	if ReadFrame(&frame, &legacy) == nil {
		t.Fatal("legacy strict decode accepted a job frame")
	}
}

func TestExecJobOutlivesBoundedExecLimitAndConnections(t *testing.T) {
	w := startJobWire(t, testJobSettings())
	id := jobID('1')
	// 45 s exceeds the bounded exec's 30 s cap; the job finishes early.
	start := w.startRequest(id, 45000, 64, "/bin/sh", "-c", "sleep 0.4; echo done; echo err >&2; exit 3")
	r := w.rpc(start)
	if r.Version != 2 || r.ID != id || r.Error != "" || r.ExecJob == nil || r.ExecJob.State != guestexecjob.StateRunning || r.ExecJob.AgentEpoch != w.epoch || r.ExecJob.Replayed {
		t.Fatalf("start: %+v", r)
	}
	// Exact replay returns the same job, never a second process.
	again := w.rpc(start)
	if again.Error != "" || !again.ExecJob.Replayed || again.ExecJob.RequestSHA256 != r.ExecJob.RequestSHA256 {
		t.Fatalf("replay: %+v", again)
	}
	changed := w.startRequest(id, 45000, 64, "/bin/true")
	if c := w.rpc(changed); c.Error != "exec_job_conflict" {
		t.Fatalf("changed payload accepted: %+v", c)
	}
	final := w.waitFinal(id, 5*time.Second)
	if final.State != guestexecjob.StateExited || final.ExitCode == nil || *final.ExitCode != 3 || string(final.Stdout) != "done\n" || string(final.Stderr) != "err\n" || final.Truncated || final.ElapsedMS < 400 {
		t.Fatalf("final: %+v", final)
	}
	// A finished job stays observable until retention, even from new connections.
	if r = w.control("exec_job_status", id); r.ExecJob == nil || r.ExecJob.State != guestexecjob.StateExited {
		t.Fatalf("finished job forgotten: %+v", r)
	}
	// Cancel after exit is a no-op that reports the final state.
	if r = w.control("exec_job_cancel", id); r.Error != "" || r.ExecJob.State != guestexecjob.StateExited || r.ExecJob.CancelRequested {
		t.Fatalf("cancel after exit: %+v", r)
	}
}

func TestExecJobRetainsBoundedTailWithTruncationFlag(t *testing.T) {
	w := startJobWire(t, testJobSettings())
	id := jobID('2')
	script := "i=0; while [ $i -lt 1000 ]; do printf '%04d:abcdefgh\\n' $i; i=$((i+1)); done; printf tail"
	if r := w.rpc(w.startRequest(id, 10000, 32, "/bin/sh", "-c", script)); r.Error != "" {
		t.Fatalf("start: %+v", r)
	}
	final := w.waitFinal(id, 5*time.Second)
	if final.State != guestexecjob.StateExited || !final.Truncated || len(final.Stdout) != 32 || final.StdoutBytes != 1000*14+4 || !strings.HasSuffix(string(final.Stdout), "0999:abcdefgh\ntail") || final.StderrBytes != 0 {
		t.Fatalf("tail: %q bytes=%d truncated=%v", final.Stdout, final.StdoutBytes, final.Truncated)
	}
}

func TestExecJobCancelTerminatesProcessGroup(t *testing.T) {
	w := startJobWire(t, testJobSettings())
	dir := t.TempDir()
	// The first job handles SIGTERM (graceful stop, recorded in a marker); the
	// second ignores it and needs the SIGKILL after the grace.
	for i, script := range []string{"trap 'echo term > \"$2\"; exit 0' TERM; echo $$ > \"$1\"; while :; do /bin/sleep 0.05; done", "trap '' TERM; echo $$ > \"$1\"; /bin/sleep 30 & wait"} {
		id := jobID(byte('3' + i))
		pidfile := filepath.Join(dir, "pid"+strconv.Itoa(i))
		marker := filepath.Join(dir, "term"+strconv.Itoa(i))
		if r := w.rpc(w.startRequest(id, 60000, 64, "/bin/sh", "-c", script, "sh", pidfile, marker)); r.Error != "" {
			t.Fatalf("start: %+v", r)
		}
		pid := waitPID(t, pidfile)
		r := w.control("exec_job_cancel", id)
		if r.Error != "" || !r.ExecJob.CancelRequested {
			t.Fatalf("cancel: %+v", r)
		}
		final := w.waitFinal(id, 5*time.Second)
		if final.State != guestexecjob.StateCanceled || !final.CancelRequested || final.ExitCode == nil {
			t.Fatalf("canceled job: %+v", final)
		}
		if _, err := os.Stat(marker); (i == 0) != (err == nil) {
			t.Fatalf("SIGTERM grace step: job %d marker err=%v", i, err)
		}
		if i == 0 && (*final.ExitCode != 0 || final.ElapsedMS > 2000) {
			t.Fatalf("graceful cancel did not use SIGTERM first: %+v", final)
		}
		assertGone(t, pid)
	}
}

func TestExecJobHardMaximumRuntimeKills(t *testing.T) {
	w := startJobWire(t, testJobSettings())
	id := jobID('5')
	pidfile := filepath.Join(t.TempDir(), "pid")
	if r := w.rpc(w.startRequest(id, 300, 16, "/bin/sh", "-c", "trap '' TERM; echo $$ > \"$1\"; exec /bin/sleep 30", "sh", pidfile)); r.Error != "" {
		t.Fatalf("start: %+v", r)
	}
	pid := waitPID(t, pidfile)
	final := w.waitFinal(id, 5*time.Second)
	if final.State != guestexecjob.StateTimedOut || final.ElapsedMS < 300 || final.ElapsedMS > 3000 || final.CancelRequested {
		t.Fatalf("timed out job: %+v", final)
	}
	assertGone(t, pid)
	// Runtime bounds are enforced at the guest independently of the host.
	if r := w.rpc(w.startRequest(jobID('6'), guestexecjob.MaxRuntimeCeiling.Milliseconds()+1, 16, "/bin/true")); r.Error != "invalid_exec_job" {
		t.Fatalf("runtime above ceiling accepted: %+v", r)
	}
	if r := w.rpc(w.startRequest(jobID('6'), 10, 16, "/bin/true")); r.Error != "invalid_exec_job" {
		t.Fatalf("runtime below minimum accepted: %+v", r)
	}
	if r := w.rpc(w.startRequest(jobID('6'), 1000, guestexecjob.MaxTailBytes+1, "/bin/true")); r.Error != "invalid_exec_job" {
		t.Fatalf("tail above maximum accepted: %+v", r)
	}
}

func TestExecJobConcurrencyCapEvictionAndStartFailure(t *testing.T) {
	cfg := testJobSettings()
	cfg.maxActive, cfg.maxRecords = 1, 2
	w := startJobWire(t, cfg)
	if r := w.rpc(w.startRequest(jobID('7'), 60000, 16, "/bin/sleep", "30")); r.Error != "" {
		t.Fatalf("start: %+v", r)
	}
	if r := w.rpc(w.startRequest(jobID('8'), 60000, 16, "/bin/true")); r.Error != "exec_job_busy" || r.ExecJob != nil {
		t.Fatalf("second active job accepted: %+v", r)
	}
	w.control("exec_job_cancel", jobID('7'))
	w.waitFinal(jobID('7'), 5*time.Second)
	// A missing binary is a recorded start failure, not a transport error.
	r := w.rpc(w.startRequest(jobID('8'), 60000, 16, "/nonexistent/binary"))
	if r.Error != "" || r.ExecJob.State != guestexecjob.StateStartFailed || r.ExecJob.ExitCode != nil {
		t.Fatalf("start failure: %+v", r)
	}
	// The table is full of finished jobs: the oldest finished one is evicted.
	if r = w.rpc(w.startRequest(jobID('9'), 60000, 16, "/bin/true")); r.Error != "" {
		t.Fatalf("eviction: %+v", r)
	}
	if r = w.control("exec_job_status", jobID('7')); r.Error != "exec_job_not_found" {
		t.Fatalf("oldest finished job not evicted: %+v", r)
	}
}

func TestExecJobAgentShutdownKillsJobs(t *testing.T) {
	w := startJobWire(t, testJobSettings())
	pidfile := filepath.Join(t.TempDir(), "pid")
	if r := w.rpc(w.startRequest(jobID('f'), 60000, 16, "/bin/sh", "-c", "trap '' TERM; echo $$ > \"$1\"; exec /bin/sleep 30", "sh", pidfile)); r.Error != "" {
		t.Fatalf("start: %+v", r)
	}
	pid := waitPID(t, pidfile)
	w.cancel()
	select {
	case err := <-w.done:
		if err != nil {
			t.Fatal(err)
		}
		w.done <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
	}
	assertGone(t, pid)
}

func TestJobLayerRefusesV1JobPayloadBeforeLegacyHandler(t *testing.T) {
	m := newJobManager(context.Background(), strings.Repeat("e", 32), testJobSettings())
	reached := false
	next := func(context.Context, Request) Response { reached = true; return Response{Version: 1} }
	r := m.handle(context.Background(), Request{Version: 1, ID: "x", Op: "ready", ExecJob: &ExecJobRequest{JobID: jobID('1')}}, next)
	if r.Error != "invalid_request" || reached {
		t.Fatalf("v1 frame with a job payload passed the job layer: %+v reached=%v", r, reached)
	}
	r = m.handle(context.Background(), Request{Version: 1, ID: "x", Op: "ready"}, next)
	if !reached || !slices.Contains(r.Capabilities, guestexecjob.Capability) || !slices.Contains(r.Capabilities, guestexecjob.ProtocolCapability) {
		t.Fatalf("ready not extended: %+v", r)
	}
}

func TestTailBufferKeepsMostRecentBytes(t *testing.T) {
	b := newTailBuffer(5)
	for _, p := range []string{"ab", "cd", "efghij", "k", ""} {
		b.Write([]byte(p))
	}
	got, total := b.snapshot()
	if string(got) != "ghijk" || total != 11 {
		t.Fatalf("%q %d", got, total)
	}
}
