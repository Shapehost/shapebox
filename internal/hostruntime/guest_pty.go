package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/guestpty"
	"time"
)

// ptyRoundTrip borrows the live owner's socket, never a caller-selected path.
// The shared activity fence covers only this bounded exchange; guest session
// lifetime belongs to the guest manager. No terminal bytes or leases are stored.
func (m *PersistentManager) ptyRoundTrip(ctx context.Context, start, commandHash string, grant executiongrant.Grant, verify func() error, run func(context.Context, guestExecBackend) (guestprotocol.Response, error)) (guestprotocol.Response, error) {
	var empty guestprotocol.Response
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	if e := verify(); e != nil {
		return empty, e
	}
	m.mu.Lock()
	if m.closed || m.ctx.Err() != nil {
		m.mu.Unlock()
		return empty, ErrRecoveryRequired
	}
	if m.guestExecPending() {
		m.mu.Unlock()
		return empty, ErrBusy
	}
	backend, ok := m.session.(guestExecBackend)
	if !ok || m.lock == nil || m.active.State != "running" || m.active.OperationID != start || m.active.CommandSHA256 != commandHash {
		m.mu.Unlock()
		return empty, ErrProfileConflict
	}
	if _, e := m.inspectLocked(ctx); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	if e := verify(); e != nil {
		m.mu.Unlock()
		return empty, e
	}
	end := time.Now().Add(5 * time.Second)
	if grant.Payload.ExpiresAt.Before(end) {
		end = grant.Payload.ExpiresAt
	}
	request, cancel := context.WithDeadline(ctx, end)
	stop := context.AfterFunc(m.ctx, cancel)
	activity := &guestExecActivity{start, cancel, make(chan struct{})}
	m.execActive = activity
	m.mu.Unlock()
	defer func() { stop(); cancel(); close(activity.done) }()
	return run(request, backend)
}
func (m *PersistentManager) DiscoverPTY(ctx context.Context, c guestpty.Discovery, g executiongrant.Grant, public string) (guestpty.DiscoveryResult, error) {
	var empty guestpty.DiscoveryResult
	hash, e := c.SHA256()
	if e != nil {
		return empty, e
	}
	verify := func() error {
		return executiongrant.VerifyPTYDiscoveryFor(public, g, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, time.Now().UTC())
	}
	response, e := m.ptyRoundTrip(ctx, c.StartOperationID, c.StartCommandSHA256, g, verify, func(run context.Context, b guestExecBackend) (guestprotocol.Response, error) {
		return b.Exec(run, guestprotocol.Request{Version: 1, ID: c.StartOperationID, Op: "pty_discover", Discover: &c})
	})
	if e != nil {
		return empty, e
	}
	if response.Version != 1 || response.ID != c.StartOperationID || response.Error != "" || response.Discover == nil || response.PTY != nil || response.Exec != nil || response.File != nil || response.Clock != nil || response.Discover.ValidateFor(c) != nil {
		return empty, ErrRecoveryRequired
	}
	return *response.Discover, nil
}
func (m *PersistentManager) PTY(ctx context.Context, c guestpty.Request, g executiongrant.Grant, public string) (guestpty.Result, error) {
	c.Data = append([]byte(nil), c.Data...)
	if c.Open != nil {
		copy := *c.Open
		c.Open = &copy
	}
	var empty guestpty.Result
	hash, e := c.SHA256()
	if e != nil {
		return empty, e
	}
	identity := c.Identity
	verify := func() error {
		return executiongrant.VerifyPTYFor(public, g, hash, identity.NodeID, identity.NodeGenerationSHA256, identity.StartOperationID, identity.SessionID, time.Now().UTC())
	}
	response, e := m.ptyRoundTrip(ctx, identity.StartOperationID, identity.StartCommandSHA256, g, verify, func(run context.Context, b guestExecBackend) (guestprotocol.Response, error) {
		ready, e := b.Exec(run, guestprotocol.Request{Version: 1, ID: identity.SessionID, Op: "ready"})
		if e != nil {
			return guestprotocol.Response{}, e
		}
		capable := false
		for _, capability := range ready.Capabilities {
			if capability == guestpty.Capability {
				capable = true
			}
		}
		if ready.Version != 1 || ready.ID != identity.SessionID || ready.Error != "" || !capable || ready.PTYAgentEpoch != identity.AgentEpoch || ready.PTY != nil || ready.Discover != nil || ready.File != nil || ready.Exec != nil || ready.Clock != nil {
			return guestprotocol.Response{}, ErrProfileConflict
		}
		if e := run.Err(); e != nil {
			return guestprotocol.Response{}, e
		}
		if e := verify(); e != nil {
			return guestprotocol.Response{}, e
		}
		return b.Exec(run, guestprotocol.Request{Version: 1, ID: identity.SessionID, Op: "pty", PTY: &c})
	})
	if e != nil {
		return empty, e
	}
	if response.Version != 1 || response.ID != identity.SessionID || response.Error != "" || response.PTY == nil || response.Discover != nil || response.File != nil || response.Exec != nil || response.Clock != nil || response.PTY.ValidateFor(c) != nil {
		return empty, ErrRecoveryRequired
	}
	return *response.PTY, nil
}
func (f *PersistentFleet) ptyOwner(start, hash string) (*PersistentManager, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, ErrRecoveryRequired
	}
	m, entry, e := f.lookup(start)
	if e != nil {
		return nil, e
	}
	if entry.CommandSHA256 != hash {
		return nil, ErrProfileConflict
	}
	return m, nil
}
func (f *PersistentFleet) DiscoverPTY(ctx context.Context, c guestpty.Discovery, g executiongrant.Grant, public string) (guestpty.DiscoveryResult, error) {
	m, e := f.ptyOwner(c.StartOperationID, c.StartCommandSHA256)
	if e != nil {
		return guestpty.DiscoveryResult{}, e
	}
	return m.DiscoverPTY(ctx, c, g, public)
}
func (f *PersistentFleet) PTY(ctx context.Context, c guestpty.Request, g executiongrant.Grant, public string) (guestpty.Result, error) {
	m, e := f.ptyOwner(c.Identity.StartOperationID, c.Identity.StartCommandSHA256)
	if e != nil {
		return guestpty.Result{}, e
	}
	return m.PTY(ctx, c, g, public)
}
