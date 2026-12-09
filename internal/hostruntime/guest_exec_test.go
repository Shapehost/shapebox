//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

type execBackendFake struct {
	fakePersistent
	calls int
	run   func(context.Context) (guestprotocol.Response, error)
}

func (f *execBackendFake) Exec(ctx context.Context, r guestprotocol.Request) (guestprotocol.Response, error) {
	f.calls++
	if f.run != nil {
		return f.run(ctx)
	}
	return guestprotocol.Response{Version: 1, ID: r.ID, Exec: &guestprotocol.ExecResult{ExitCode: 0, Stdout: []byte("once")}}, nil
}
func execFixture(t *testing.T) (*PersistentManager, *execBackendFake, guestexec.Command, *executiongrant.Signer) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned protected namespace required")
	}
	m := persistentFixture(t)
	workspace, e := os.MkdirTemp("/run", "agents-cloud-exec-test-")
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
	backend := &execBackendFake{}
	m.session = backend
	m.active = PersistentStatus{OperationID: testID, CommandSHA256: strings.Repeat("a", 64), State: "running"}
	now := time.Now().UTC()
	c := guestexec.Command{Version: 1, ExecID: strings.Repeat("b", 32), ProjectID: strings.Repeat("c", 32), MachineID: strings.Repeat("d", 32), AssignmentID: strings.Repeat("e", 32), StartOperationID: testID, StartCommandSHA256: m.active.CommandSHA256, NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/echo", "once"}, Env: []string{}, Cwd: "/", TimeoutMS: 30000, MaxOutputBytes: 4096, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	return m, backend, c, signer
}
func execGrant(t *testing.T, c guestexec.Command, s *executiongrant.Signer) executiongrant.Grant {
	t.Helper()
	hash, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	g, e := s.SignExec(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	return g
}
func TestGuestExecDurableReplayAndCommandBinding(t *testing.T) {
	m, b, c, s := execFixture(t)
	g := execGrant(t, c, s)
	r, e := m.Exec(context.Background(), c, g, s.PublicKey())
	if e != nil || r.Status != "completed" || string(r.Stdout) != "once" || b.calls != 1 {
		t.Fatal(r, e, b.calls)
	}
	// Reconstruct manager memory without adopting a runtime; durable replay does
	// not require the original guest to remain running.
	m.session = nil
	m.active = PersistentStatus{}
	m.execActive = nil
	replay, e := m.Exec(context.Background(), c, g, s.PublicKey())
	if e != nil || string(replay.Stdout) != "once" || b.calls != 1 {
		t.Fatal(replay, e)
	}
	changed := c
	changed.Argv = []string{"/bin/echo", "twice"}
	if _, e = m.Exec(context.Background(), changed, execGrant(t, changed, s), s.PublicKey()); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("changed execution accepted", e)
	}
	g.Signature = "bad"
	if _, e = m.Exec(context.Background(), c, g, s.PublicKey()); e == nil {
		t.Fatal("replay bypassed signed authority")
	}
}
func TestGuestExecOrphanIntentAndLostTransportNeverResend(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "orphan", true: "transport"}[lost], func(t *testing.T) {
			m, b, c, s := execFixture(t)
			hash, _ := c.SHA256()
			if lost {
				b.run = func(context.Context) (guestprotocol.Response, error) {
					return guestprotocol.Response{}, errors.New("lost reply")
				}
			} else {
				dir, e := execDirectory(m.p.Workspace)
				if e != nil {
					t.Fatal(e)
				}
				if e = writeExclusive(dir, c.ExecID+".intent.json", guestExecIntent{1, c.ExecID, hash, c.StartOperationID, time.Now().UTC(), c.ExpiresAt.Add(guestexec.ResultLifetime), 0}); e != nil {
					t.Fatal(e)
				}
			}
			for i := 0; i < 2; i++ {
				r, e := m.Exec(context.Background(), c, execGrant(t, c, s), s.PublicKey())
				if e != nil || r.Status != "unknown" || len(r.Stdout) != 0 {
					t.Fatal(r, e)
				}
			}
			want := 0
			if lost {
				want = 1
			}
			if b.calls != want {
				t.Fatal("unknown result resent", b.calls)
			}
		})
	}
}
func TestGuestExecExpiredOutputBecomesPermanentTombstone(t *testing.T) {
	m, b, c, s := execFixture(t)
	c.IssuedAt = time.Now().UTC().Add(-21 * time.Minute)
	c.ExpiresAt = c.IssuedAt.Add(5 * time.Minute)
	hash, _ := c.SHA256()
	dir, e := execDirectory(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	in := guestExecIntent{1, c.ExecID, hash, c.StartOperationID, c.IssuedAt, c.ExpiresAt.Add(guestexec.ResultLifetime), 0}
	writeExclusive(dir, c.ExecID+".intent.json", in)
	zero := 0
	writeExclusive(dir, c.ExecID+".result.json", guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", ExitCode: &zero, Stdout: []byte("secret-output"), StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second)})
	for i := 0; i < 2; i++ {
		r, e := m.Exec(context.Background(), c, execGrant(t, c, s), s.PublicKey())
		if e != nil || r.ErrorCode != "result_expired" || len(r.Stdout) != 0 {
			t.Fatal(r, e)
		}
	}
	if _, e = os.Stat(filepath.Join(dir, c.ExecID+".result.json")); !os.IsNotExist(e) {
		t.Fatal("expired payload remains", e)
	}
	if b.calls != 0 {
		t.Fatal("expired execution rerun")
	}
}
func TestGuestExecStopCancelsWithoutLifecycleMutexDeadlock(t *testing.T) {
	m, b, c, s := execFixture(t)
	entered := make(chan struct{})
	b.run = func(ctx context.Context) (guestprotocol.Response, error) {
		close(entered)
		<-ctx.Done()
		return guestprotocol.Response{}, ctx.Err()
	}
	result := make(chan error, 1)
	grant := execGrant(t, c, s)
	go func() { _, e := m.Exec(context.Background(), c, grant, s.PublicKey()); result <- e }()
	select {
	case <-entered:
	case e := <-result:
		t.Fatalf("exec exited before transport: %v", e)
	case <-time.After(3 * time.Second):
		t.Fatal("exec did not enter transport")
	}
	if _, e := m.Exec(context.Background(), c, grant, s.PublicKey()); !errors.Is(e, ErrBusy) {
		t.Fatal("concurrent execution not fenced", e)
	}
	start := time.Now()
	m.mu.Lock()
	e := m.cancelGuestExec()
	m.mu.Unlock()
	if e != nil || time.Since(start) > time.Second {
		t.Fatal("lifecycle blocked on exec", e)
	}
	select {
	case e = <-result:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("exec did not finish after cancellation")
	}
	if m.execActive != nil {
		t.Fatal("exec fence remained")
	}
	r, e := m.Exec(context.Background(), c, execGrant(t, c, s), s.PublicKey())
	if e != nil || r.Status != "unknown" || b.calls != 1 {
		t.Fatal(r, e, b.calls)
	}
}
func TestGuestExecUnsafeStateNeverSends(t *testing.T) {
	m, b, c, s := execFixture(t)
	dir, e := execDirectory(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	foreign := filepath.Join(m.p.Workspace, "foreign")
	os.WriteFile(foreign, []byte("private"), 0600)
	os.Symlink(foreign, filepath.Join(dir, c.ExecID+".intent.json"))
	if _, e = m.Exec(context.Background(), c, execGrant(t, c, s), s.PublicKey()); e == nil || b.calls != 0 {
		t.Fatal("unsafe state executed", e)
	}
	raw, _ := os.ReadFile(foreign)
	if string(raw) != "private" {
		t.Fatal("foreign state changed")
	}
}
func TestGuestExecExpiredNewCommandAndOversizedReplyFailClosed(t *testing.T) {
	m, b, c, s := execFixture(t)
	expired := c
	expired.IssuedAt = time.Now().UTC().Add(-6 * time.Minute)
	expired.ExpiresAt = expired.IssuedAt.Add(5 * time.Minute)
	if _, e := m.Exec(context.Background(), expired, execGrant(t, expired, s), s.PublicKey()); e == nil || b.calls != 0 {
		t.Fatal("expired new command sent", e)
	}
	b.run = func(context.Context) (guestprotocol.Response, error) {
		return guestprotocol.Response{Version: 1, ID: c.ExecID, Exec: &guestprotocol.ExecResult{Stdout: make([]byte, c.MaxOutputBytes+1)}}, nil
	}
	r, e := m.Exec(context.Background(), c, execGrant(t, c, s), s.PublicKey())
	if e != nil || r.Status != "unknown" || len(r.Stdout) != 0 {
		t.Fatal("oversized guest output retained", r, e)
	}
}
