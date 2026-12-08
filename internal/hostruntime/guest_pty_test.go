//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/guestpty"
	"strings"
	"testing"
	"time"
)

type ptyBackendFake struct {
	fakePersistent
	epoch            string
	calls, mutations int
	lost, wait       bool
	entered          chan struct{}
}

func (b *ptyBackendFake) Exec(ctx context.Context, r guestprotocol.Request) (guestprotocol.Response, error) {
	b.calls++
	out := guestprotocol.Response{Version: 1, ID: r.ID}
	switch r.Op {
	case "ready":
		out.Capabilities = []string{guestpty.Capability}
		out.PTYAgentEpoch = b.epoch
	case "pty_discover":
		h, _ := r.Discover.SHA256()
		out.Discover = &guestpty.DiscoveryResult{Version: 1, RequestSHA256: h, AgentEpoch: b.epoch, Capability: guestpty.Capability}
	case "pty":
		b.mutations++
		if b.wait {
			close(b.entered)
			<-ctx.Done()
			return out, ctx.Err()
		}
		if b.lost {
			return out, errors.New("lost")
		}
		h, _ := r.PTY.SHA256()
		out.PTY = &guestpty.Result{Version: 1, SessionID: r.PTY.Identity.SessionID, AgentEpoch: b.epoch, RequestSHA256: h, Status: "running", Rows: 24, Cols: 80}
	}
	return out, nil
}
func ptyFixture(t *testing.T) (*PersistentManager, *ptyBackendFake, guestpty.Request, *executiongrant.Signer) {
	m, _, c, s := execFixture(t)
	b := &ptyBackendFake{epoch: strings.Repeat("9", 32)}
	m.session = b
	q := guestpty.Request{Version: 1, Op: "open", Identity: guestpty.Identity{SessionID: c.ExecID, OpenID: strings.Repeat("8", 32), ProjectID: c.ProjectID, MachineID: c.MachineID, AssignmentID: c.AssignmentID, StartOperationID: c.StartOperationID, StartCommandSHA256: c.StartCommandSHA256, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGenerationSHA256, MachineGeneration: c.MachineGeneration, AssignmentEpoch: c.AssignmentEpoch, AgentEpoch: b.epoch}, Open: &guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 60000}}
	return m, b, q, s
}
func ptyGrant(t *testing.T, q guestpty.Request, s *executiongrant.Signer) executiongrant.Grant {
	t.Helper()
	h, e := q.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	i := q.Identity
	g, e := s.SignPTY(h, i.NodeID, i.NodeGenerationSHA256, i.StartOperationID, i.SessionID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	return g
}
func TestOwnedPTYEpochAndNoRetry(t *testing.T) {
	m, b, q, s := ptyFixture(t)
	r, e := m.PTY(context.Background(), q, ptyGrant(t, q, s), s.PublicKey())
	if e != nil || r.Status != "running" || b.mutations != 1 {
		t.Fatal(r, e)
	}
	stale := q
	stale.Identity.AgentEpoch = strings.Repeat("0", 32)
	if _, e = m.PTY(context.Background(), stale, ptyGrant(t, stale, s), s.PublicKey()); !errors.Is(e, ErrProfileConflict) || b.mutations != 1 {
		t.Fatal(e)
	}
	b.lost = true
	if _, e = m.PTY(context.Background(), q, ptyGrant(t, q, s), s.PublicKey()); e == nil || b.mutations != 2 {
		t.Fatal("retried mutation", e, b.mutations)
	}
	bad := ptyGrant(t, q, s)
	bad.Signature = "bad"
	before := b.calls
	if _, e = m.PTY(context.Background(), q, bad, s.PublicKey()); e == nil || b.calls != before {
		t.Fatal(e)
	}
	changed := q
	changed.Identity.StartCommandSHA256 = strings.Repeat("0", 64)
	if _, e = m.PTY(context.Background(), changed, ptyGrant(t, changed, s), s.PublicKey()); !errors.Is(e, ErrProfileConflict) {
		t.Fatal(e)
	}
}
func TestOwnedPTYCancellationSharesFence(t *testing.T) {
	m, b, q, s := ptyFixture(t)
	b.wait = true
	b.entered = make(chan struct{})
	g := ptyGrant(t, q, s)
	done := make(chan error, 1)
	go func() { _, e := m.PTY(context.Background(), q, g, s.PublicKey()); done <- e }()
	select {
	case <-b.entered:
	case <-time.After(time.Second):
		t.Fatal("not started")
	}
	m.mu.Lock()
	if !m.guestExecPending() {
		t.Fatal("missing fence")
	}
	e := m.cancelGuestExec()
	m.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	if e = <-done; e == nil {
		t.Fatal("cancellation accepted")
	}
	if b.stops != 0 {
		t.Fatal("request cancellation killed guest")
	}
}
func TestOwnedPTYDiscoveryBinding(t *testing.T) {
	m, b, q, s := ptyFixture(t)
	i := q.Identity
	c := guestpty.Discovery{Version: 1, ProjectID: i.ProjectID, MachineID: i.MachineID, AssignmentID: i.AssignmentID, StartOperationID: i.StartOperationID, StartCommandSHA256: i.StartCommandSHA256, NodeID: i.NodeID, NodeGenerationSHA256: i.NodeGenerationSHA256, MachineGeneration: i.MachineGeneration, AssignmentEpoch: i.AssignmentEpoch}
	h, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	g, e := s.SignPTYDiscovery(h, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	r, e := m.DiscoverPTY(context.Background(), c, g, s.PublicKey())
	if e != nil || r.AgentEpoch != b.epoch || r.ValidateFor(c) != nil {
		t.Fatal(r, e)
	}
	before := b.calls
	if _, e = m.DiscoverPTY(context.Background(), c, ptyGrant(t, q, s), s.PublicKey()); e == nil || b.calls != before {
		t.Fatal("scope confused", e)
	}
}
