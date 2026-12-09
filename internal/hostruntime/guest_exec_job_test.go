//go:build linux

package hostruntime

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

// fakeJobGuest is a vsock-speaking fake guest agent. A legacy guest answers
// with the real v1-only handler (the current rootfs agent's behavior).
type fakeJobGuest struct {
	mu     sync.Mutex
	legacy bool
	epoch  string
	starts int
	frames []guestprotocol.Request
	jobs   map[string]*guestprotocol.ExecJobStatus
	block  chan struct{}
	// readyBlock holds every version-1 ready exchange (before any intent).
	readyBlock chan struct{}
	tamper     func(*guestprotocol.Response)
}

func (g *fakeJobGuest) handle(q guestprotocol.Request) guestprotocol.Response {
	g.mu.Lock()
	g.frames = append(g.frames, q)
	block, readyBlock := g.block, g.readyBlock
	g.mu.Unlock()
	if block != nil && q.Version == guestprotocol.ExecJobProtocolVersion {
		<-block
	}
	if readyBlock != nil && q.Version == guestprotocol.Version && q.Op == "ready" {
		<-readyBlock
	}
	if g.legacy {
		return guestprotocol.HandleContext(context.Background(), q)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if q.Version == guestprotocol.Version && q.Op == "ready" {
		return guestprotocol.Response{Version: 1, ID: q.ID, PTYAgentEpoch: g.epoch, Capabilities: []string{"ready", "exec-v1", "clock-sync-v1", guestexecjob.ProtocolCapability, guestexecjob.Capability}}
	}
	out := guestprotocol.Response{Version: guestprotocol.ExecJobProtocolVersion, ID: q.ID}
	if q.Version != guestprotocol.ExecJobProtocolVersion || q.ExecJob == nil {
		return guestprotocol.Response{Version: 1, Error: "invalid_request"}
	}
	if q.ExecJob.AgentEpoch != g.epoch {
		out.Error = "stale_incarnation"
		return out
	}
	s, ok := g.jobs[q.ID]
	switch q.Op {
	case "exec_job_start":
		if !ok {
			g.starts++
			s = &guestprotocol.ExecJobStatus{JobID: q.ID, AgentEpoch: g.epoch, RequestSHA256: guestprotocol.ExecJobRequestSHA256(*q.ExecJob), State: guestexecjob.StateRunning, Stdout: []byte("partial"), StdoutBytes: 7, ElapsedMS: 1}
			g.jobs[q.ID] = s
		}
	case "exec_job_status", "exec_job_cancel":
		if !ok {
			out.Error = "exec_job_not_found"
			return out
		}
		if q.Op == "exec_job_cancel" && s.State == guestexecjob.StateRunning {
			s.CancelRequested = true
			s.State = guestexecjob.StateCanceled
			code := -1
			s.ExitCode = &code
		}
	}
	copy := *s
	out.ExecJob = &copy
	if g.tamper != nil {
		g.tamper(&out)
	}
	return out
}

func (g *fakeJobGuest) serve(t *testing.T, path string) {
	listener, e := net.Listen("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				if line, e := reader.ReadString('\n'); e != nil || line != "CONNECT 1024\n" {
					return
				}
				conn.Write([]byte("OK 1024\n"))
				var q guestprotocol.Request
				if guestprotocol.ReadFrame(reader, &q) != nil {
					guestprotocol.WriteFrame(conn, guestprotocol.Response{Version: 1, Error: "invalid_frame"})
					return
				}
				guestprotocol.WriteFrame(conn, g.handle(q))
			}()
		}
	}()
}

type jobSession struct {
	fakePersistent
	persistentSession
}

func (s *jobSession) Inspect(ctx context.Context) (Evidence, error) {
	return s.fakePersistent.Inspect(ctx)
}
func (s *jobSession) Stop() error { return s.fakePersistent.Stop() }

func jobFixture(t *testing.T, guest *fakeJobGuest) (*PersistentManager, guestexecjob.Command, *executiongrant.Signer) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned protected namespace required")
	}
	m := persistentFixture(t)
	workspace, e := os.MkdirTemp("/run", "agents-cloud-exec-job-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(workspace) })
	m.p.Workspace = workspace
	lock, e := persistentLock(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	m.lock = lock
	t.Cleanup(func() { lock.Close() })
	if guest.jobs == nil {
		guest.jobs = map[string]*guestprotocol.ExecJobStatus{}
	}
	if guest.epoch == "" {
		guest.epoch = strings.Repeat("e", 32)
	}
	socket := filepath.Join(t.TempDir(), "vsock")
	guest.serve(t, socket)
	m.session = &jobSession{persistentSession: persistentSession{vsock: socket}}
	m.active = PersistentStatus{OperationID: testID, CommandSHA256: strings.Repeat("a", 64), State: "running"}
	now := time.Now().UTC()
	c := guestexecjob.Command{Kind: guestexecjob.Kind, Version: 1, JobID: strings.Repeat("b", 32), ProjectID: strings.Repeat("c", 32), MachineID: strings.Repeat("d", 32), AssignmentID: strings.Repeat("e", 32), StartOperationID: testID, StartCommandSHA256: m.active.CommandSHA256, NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/usr/bin/apt-get", "install", "-y", "pkg"}, Env: []string{"DEBIAN_FRONTEND=noninteractive"}, Cwd: "/", MaxRuntimeMS: 600000, TailBytes: 4096, IssuedAt: now, ExpiresAt: now.Add(guestexecjob.CommandLifetime)}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	return m, c, signer
}

func jobGrant(t *testing.T, s *executiongrant.Signer, action string, c guestexecjob.Command) executiongrant.Grant {
	t.Helper()
	hash, _ := c.SHA256()
	g, e := s.SignExecJob(executiongrant.ExecJobScope(action), hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.JobID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	return g
}

func (g *fakeJobGuest) ops() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := []string{}
	for _, f := range g.frames {
		out = append(out, f.Op)
	}
	return out
}

func TestGuestJobOldGuestIsRefusedWithoutAnyJobFrameOrFallback(t *testing.T) {
	guest := &fakeJobGuest{legacy: true}
	m, c, s := jobFixture(t, guest)
	o, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, jobGrant(t, s, guestexecjob.ActionStart, c), s.PublicKey())
	if e != nil || o.State != guestexecjob.StateRejected || o.ErrorCode != guestexecjob.ErrorUnsupportedByGuest || o.ValidateFor(c) != nil {
		t.Fatalf("old guest: %+v %v", o, e)
	}
	for _, f := range guest.frames {
		if f.Version != 1 || f.Op != "ready" {
			t.Fatalf("helper sent %+v to a v1-only guest", f)
		}
	}
	// Nothing was started, so nothing was journaled as started.
	entries, _ := os.ReadDir(filepath.Join(m.p.Workspace, "guest-exec-jobs"))
	if len(entries) != 0 {
		t.Fatal("refused start left an intent")
	}
}

func TestGuestJobStartIsOneShotAcrossRetriesAndHelperRestart(t *testing.T) {
	guest := &fakeJobGuest{}
	m, c, s := jobFixture(t, guest)
	start := jobGrant(t, s, guestexecjob.ActionStart, c)
	o, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, start, s.PublicKey())
	if e != nil || o.State != guestexecjob.StateRunning || string(o.Stdout) != "partial" || o.AgentEpoch != guest.epoch {
		t.Fatalf("start: %+v %v", o, e)
	}
	// A retried start (lost reply, node restart) observes; it never resends.
	o, e = m.ExecJob(context.Background(), guestexecjob.ActionStart, c, start, s.PublicKey())
	if e != nil || o.State != guestexecjob.StateRunning || guest.starts != 1 {
		t.Fatalf("retry: %+v %v starts=%d", o, e, guest.starts)
	}
	// A restarted helper (new manager, same workspace journal) also observes.
	restarted := &PersistentManager{ctx: context.Background(), p: m.p, lock: m.lock, session: m.session, active: m.active}
	o, e = restarted.ExecJob(context.Background(), guestexecjob.ActionObserve, c, jobGrant(t, s, guestexecjob.ActionObserve, c), s.PublicKey())
	if e != nil || o.State != guestexecjob.StateRunning || guest.starts != 1 {
		t.Fatalf("observe after helper restart: %+v %v", o, e)
	}
	ops := strings.Join(guest.ops(), ",")
	if ops != "ready,exec_job_start,ready,exec_job_status,ready,exec_job_status" {
		t.Fatalf("frames: %s", ops)
	}
	o, e = restarted.ExecJob(context.Background(), guestexecjob.ActionCancel, c, jobGrant(t, s, guestexecjob.ActionCancel, c), s.PublicKey())
	if e != nil || o.State != guestexecjob.StateCanceled || !o.CancelRequested || o.ExitCode == nil {
		t.Fatalf("cancel: %+v %v", o, e)
	}
}

func TestGuestJobAgentRestartAndForgottenJobsAreTyped(t *testing.T) {
	guest := &fakeJobGuest{}
	m, c, s := jobFixture(t, guest)
	if _, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, jobGrant(t, s, guestexecjob.ActionStart, c), s.PublicKey()); e != nil {
		t.Fatal(e)
	}
	observe := jobGrant(t, s, guestexecjob.ActionObserve, c)
	guest.mu.Lock()
	delete(guest.jobs, c.JobID)
	guest.mu.Unlock()
	o, e := m.ExecJob(context.Background(), guestexecjob.ActionObserve, c, observe, s.PublicKey())
	if e != nil || o.State != guestexecjob.StateUnknown || o.ErrorCode != guestexecjob.ErrorJobNotFound {
		t.Fatalf("forgotten: %+v %v", o, e)
	}
	guest.mu.Lock()
	guest.epoch = strings.Repeat("9", 32)
	guest.mu.Unlock()
	o, e = m.ExecJob(context.Background(), guestexecjob.ActionObserve, c, observe, s.PublicKey())
	if e != nil || o.State != guestexecjob.StateLost || o.ErrorCode != guestexecjob.ErrorGuestAgentRestarted {
		t.Fatalf("restarted agent: %+v %v", o, e)
	}
	// The guest was replaced by a v1-only agent after the start.
	guest.mu.Lock()
	guest.legacy = true
	guest.mu.Unlock()
	o, e = m.ExecJob(context.Background(), guestexecjob.ActionObserve, c, observe, s.PublicKey())
	if e != nil || o.State != guestexecjob.StateLost || o.ErrorCode != guestexecjob.ErrorGuestAgentRestarted {
		t.Fatalf("downgraded agent: %+v %v", o, e)
	}
}

func TestGuestJobAuthorityAndBinding(t *testing.T) {
	guest := &fakeJobGuest{}
	m, c, s := jobFixture(t, guest)
	observe := jobGrant(t, s, guestexecjob.ActionObserve, c)
	// An observe grant never starts; observing an unsent job sends nothing.
	if _, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, observe, s.PublicKey()); e == nil {
		t.Fatal("observe grant started a job")
	}
	o, e := m.ExecJob(context.Background(), guestexecjob.ActionObserve, c, observe, s.PublicKey())
	if e != nil || o.State != guestexecjob.StateUnknown || o.ErrorCode != guestexecjob.ErrorJobNotFound || len(guest.ops()) != 0 {
		t.Fatalf("unsent observe: %+v %v %v", o, e, guest.ops())
	}
	other, _ := executiongrant.GenerateKey()
	foreign, _ := executiongrant.NewSigner(other)
	if _, e = m.ExecJob(context.Background(), guestexecjob.ActionStart, c, jobGrant(t, foreign, guestexecjob.ActionStart, c), s.PublicKey()); e == nil {
		t.Fatal("foreign signer accepted")
	}
	stale := c
	stale.StartOperationID = strings.Repeat("0", 32)
	if _, e = m.ExecJob(context.Background(), guestexecjob.ActionStart, stale, jobGrant(t, s, guestexecjob.ActionStart, stale), s.PublicKey()); !errors.Is(e, ErrProfileConflict) {
		t.Fatalf("stale incarnation: %v", e)
	}
	expired := c
	expired.IssuedAt = time.Now().UTC().Add(-10 * time.Minute)
	expired.ExpiresAt = expired.IssuedAt.Add(guestexecjob.CommandLifetime)
	if _, e = m.ExecJob(context.Background(), guestexecjob.ActionStart, expired, jobGrant(t, s, guestexecjob.ActionStart, expired), s.PublicKey()); e == nil {
		t.Fatal("expired command started")
	}
	// A status for a different payload is never accepted as this job's.
	guest.tamper = func(r *guestprotocol.Response) { r.ExecJob.RequestSHA256 = strings.Repeat("0", 64) }
	if _, e = m.ExecJob(context.Background(), guestexecjob.ActionStart, c, jobGrant(t, s, guestexecjob.ActionStart, c), s.PublicKey()); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("tampered status: %v", e)
	}
	guest.tamper = func(r *guestprotocol.Response) { r.ExecJob.Stdout = []byte(strings.Repeat("x", c.TailBytes+1)) }
	if _, e = m.ExecJob(context.Background(), guestexecjob.ActionObserve, c, observe, s.PublicKey()); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("oversized tail: %v", e)
	}
}

func TestGuestJobLifecycleCancelsInFlightCall(t *testing.T) {
	guest := &fakeJobGuest{block: make(chan struct{})}
	defer close(guest.block)
	m, c, s := jobFixture(t, guest)
	done := make(chan error, 1)
	go func() {
		_, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, jobGrant(t, s, guestexecjob.ActionStart, c), s.PublicKey())
		done <- e
	}()
	deadline := time.Now().Add(3 * time.Second)
	for len(guest.ops()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	m.mu.Lock()
	e := m.cancelGuestExec()
	m.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-done:
		if e == nil {
			t.Fatal("canceled call reported success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("lifecycle cancellation did not stop the job call")
	}
}

// A cancel or observe that arrives while the start of the same job is still in
// flight (no intent journaled yet) must not answer job_not_found: the control
// plane would finalize the cancel as "never started" while the start goes on
// to launch the job. The concurrent call is refused as busy and retried.
func TestGuestJobCallsDuringInFlightStartAreBusy(t *testing.T) {
	guest := &fakeJobGuest{readyBlock: make(chan struct{})}
	m, c, s := jobFixture(t, guest)
	done := make(chan error, 1)
	go func() {
		_, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, jobGrant(t, s, guestexecjob.ActionStart, c), s.PublicKey())
		done <- e
	}()
	deadline := time.Now().Add(3 * time.Second)
	for len(guest.ops()) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(guest.ops()) != 1 {
		t.Fatal("start never reached the guest")
	}
	for _, action := range []string{guestexecjob.ActionCancel, guestexecjob.ActionObserve} {
		o, e := m.ExecJob(context.Background(), action, c, jobGrant(t, s, action, c), s.PublicKey())
		if !errors.Is(e, ErrBusy) {
			t.Fatalf("%s during an in-flight start: %+v %v", action, o, e)
		}
	}
	close(guest.readyBlock)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	// Once the start has finished, the cancel reaches the guest.
	o, e := m.ExecJob(context.Background(), guestexecjob.ActionCancel, c, jobGrant(t, s, guestexecjob.ActionCancel, c), s.PublicKey())
	if e != nil || o.State != guestexecjob.StateCanceled || guest.starts != 1 {
		t.Fatalf("cancel after start: %+v %v starts=%d", o, e, guest.starts)
	}
	if len(m.jobStarts) != 0 {
		t.Fatal("in-flight start marker leaked")
	}
}
