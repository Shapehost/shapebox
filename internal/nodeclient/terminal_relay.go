package nodeclient

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/terminalrelay"
	"github.com/coder/websocket"
)

const terminalRelayRequestTimeout = terminalrelay.NodeCallBound

type RuntimePTY func(context.Context, string, guestpty.Request, executiongrant.Grant) (guestpty.Result, error)
type RuntimePTYDiscovery func(context.Context, string, guestpty.Discovery, executiongrant.Grant) (guestpty.DiscoveryResult, error)

func (c *Client) SetRuntimePTY(f RuntimePTY) { c.mu.Lock(); defer c.mu.Unlock(); c.runtimePTY = f }
func (c *Client) SetRuntimePTYDiscovery(f RuntimePTYDiscovery) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runtimePTYDiscovery = f
}

type terminalRelayHelper struct {
	discovery func(context.Context, guestpty.Discovery, terminalrelay.Request) (guestpty.DiscoveryResult, error)
	pty       func(context.Context, guestpty.Request, terminalrelay.Request) (guestpty.Result, error)
}

func terminalRelayNode(req terminalrelay.Request) string {
	if req.Discovery != nil {
		return req.Discovery.NodeID
	}
	if req.PTY != nil {
		return req.PTY.Identity.NodeID
	}
	return ""
}

// terminalRelaySession owns only in-memory correlations. Disconnect cancels all
// helper calls and discards responses; it never journals or resends a mutation.
func terminalRelaySession(parent context.Context, conn *websocket.Conn, node string, helper terminalRelayHelper, current func() bool) error {
	return terminalRelaySessionDrain(parent, conn, node, helper, current, nil)
}

// terminalRelaySessionDrain also closes the session through drain once its
// successor connected and no request is in flight. drain receives the session
// context: its watcher must end with the session, or a session that ended on
// a gateway disconnect would wait in drained() for a successor that is only
// dialed after a certificate change, and the relay would not reconnect.
func terminalRelaySessionDrain(parent context.Context, conn *websocket.Conn, node string, helper terminalRelayHelper, current func() bool, drain func(ctx context.Context, idle func() bool, stop func()) func()) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var wg sync.WaitGroup
	defer func() { cancel(); conn.CloseNow(); wg.Wait() }()
	slots := make(chan struct{}, 2)
	if drain != nil {
		drained := drain(ctx, func() bool { return len(slots) == 0 }, cancel)
		defer func() { cancel(); drained() }()
	}
	var sequence uint64
	for {
		req, e := terminalrelay.ReadRequest(ctx, conn)
		if e != nil {
			return errors.New("terminal relay disconnected")
		}
		if current != nil && !current() {
			return errors.New("terminal relay identity changed")
		}
		if terminalRelayNode(req) != node {
			return errors.New("terminal relay node mismatch")
		}
		if sequence == ^uint64(0) || req.Sequence != sequence+1 {
			return errors.New("terminal relay sequence mismatch")
		}
		sequence = req.Sequence

		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return errors.New("terminal relay canceled")
		}
		wg.Add(1)
		go func(req terminalrelay.Request) {
			defer wg.Done()
			defer func() { <-slots }()
			callCtx, stop := context.WithTimeout(ctx, terminalRelayRequestTimeout)
			defer stop()
			out := terminalrelay.Response{Version: 1, ID: req.ID}
			if req.Discovery != nil {
				result, e := helper.discovery(callCtx, *req.Discovery, req)
				if e != nil || result.ValidateFor(*req.Discovery) != nil {
					out.ErrorCode = "unavailable"
				} else {
					out.Discovery = &result
				}
			} else {
				result, e := helper.pty(callCtx, *req.PTY, req)
				if e != nil || result.ValidateFor(*req.PTY) != nil {
					out.ErrorCode = "unknown"
				} else {
					out.PTY = &result
				}
			}
			if callCtx.Err() != nil {
				out.Discovery = nil
				out.PTY = nil
				out.ErrorCode = "unknown"
			}
			writeCtx, done := context.WithTimeout(ctx, terminalrelay.NodeWriteBound)
			defer done()
			if terminalrelay.WriteResponse(writeCtx, conn, out) != nil {
				cancel()
			}
		}(req)
	}
}

func (c *Client) terminalRelayOnce(parent context.Context, link relayLink) error {
	c.mu.Lock()
	if !c.cfg.TerminalRelay || c.cfg.HelperSocket == "" {
		c.mu.Unlock()
		return errors.New("terminal relay disabled")
	}
	node := c.state.NodeID
	c.publishNodeIDLocked()
	cert := append([]byte(nil), c.state.CertificatePEM...)
	socket := c.cfg.HelperSocket
	origin := c.cfg.ServerURL
	pty, discovery := c.runtimePTY, c.runtimePTYDiscovery
	client, transport, e := c.httpClient(true)
	c.mu.Unlock()
	if e != nil {
		return errors.New("terminal relay identity unavailable")
	}
	countRelayTraffic(transport, RelayTerminal)
	defer transport.CloseIdleConnections()
	block, _ := pem.Decode(cert)
	if block == nil {
		return errors.New("terminal relay identity unavailable")
	}
	leaf, e := x509.ParseCertificate(block.Bytes)
	if e != nil || !time.Now().Before(leaf.NotAfter) || time.Now().Before(leaf.NotBefore) {
		return errors.New("terminal relay identity unavailable")
	}
	// Server-side live identity validation handles revocation. Local rotation
	// dials a successor first and then drains this connection (relay_handoff.go);
	// certificate expiry remains a hard upper bound.
	ctx, cancel := context.WithDeadline(parent, leaf.NotAfter)
	defer cancel()
	conn, _, e := websocket.Dial(ctx, origin+"/v1/nodes/terminal-relay", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{"agents-cloud-node-terminal-v1"}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return errors.New("terminal relay connection unavailable")
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != "agents-cloud-node-terminal-v1" {
		return errors.New("terminal relay protocol unavailable")
	}
	defer relayConnected(RelayTerminal)()
	link.up(cert)
	monitor := c.watchRelayIdentity(ctx, link, node, cert, cancel)
	defer func() { cancel(); monitor() }()
	if pty == nil || discovery == nil {
		return errors.New("terminal helper unavailable")
	}
	helper := terminalRelayHelper{
		discovery: func(ctx context.Context, d guestpty.Discovery, r terminalrelay.Request) (guestpty.DiscoveryResult, error) {
			return discovery(ctx, socket, d, r.Grant)
		},
		pty: func(ctx context.Context, q guestpty.Request, r terminalrelay.Request) (guestpty.Result, error) {
			return pty(ctx, socket, q, r.Grant)
		},
	}
	// A rotated certificate for the same node keeps serving until drained.
	return terminalRelaySessionDrain(ctx, conn, node, helper, c.terminalRelayCurrent(node), func(session context.Context, idle func() bool, stop func()) func() {
		return c.watchRelayDrain(session, link, idle, stop)
	})
}

// terminalRelayCurrent is the per-request identity check. It takes no lock at
// all. The deployed relay once waited here for c.mu while a heartbeat held it
// across qualification renewal (40.6 s on lab02); a request held past the
// gateway's 8 s call bound is closed as an uncertain mutation with no reply.
// c.mu is now held only for local state (see the lock hierarchy on Client),
// but the check stays lock-free so no future long hold can stall a request.
// The identity it reads is published under c.mu at every NodeID write, so it
// sees the same changes the locked read did; watchRelayIdentity still cancels
// the connection on a change.
func (c *Client) terminalRelayCurrent(node string) func() bool {
	return func() bool {
		id := c.nodeIdentity.Load()
		return id != nil && *id == node
	}
}

// RunTerminalRelay is opt-in and independent of enrollment/heartbeat and durable
// command workers. Failure notifications intentionally contain no peer payload.
func (c *Client) RunTerminalRelay(ctx context.Context, onRetry func()) {
	c.mu.Lock()
	enabled := c.cfg.TerminalRelay
	c.mu.Unlock()
	if !enabled {
		return
	}
	c.runRelay(ctx, c.terminalRelayOnce, onRetry)
}
