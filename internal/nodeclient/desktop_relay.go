package nodeclient

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"github.com/ccycv/agents-cloud/internal/desktoprelay"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"github.com/ccycv/agents-cloud/internal/streamlimit"
	"github.com/coder/websocket"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

type DesktopHelpers struct {
	Discover func(context.Context, string, guestdesktop.Discovery, executiongrant.Grant) (guestdesktop.DiscoveryResult, error)
	Open     func(context.Context, string, guestdesktop.Open, executiongrant.Grant) (net.Conn, error)
	Renew    func(context.Context, string, guestdesktop.Renew, executiongrant.Grant) error
}

func (c *Client) SetDesktopHelpers(h DesktopHelpers) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.desktopHelpers = h
}
func (c *Client) desktopRelayOnce(parent context.Context, link relayLink) error {
	c.mu.Lock()
	if !c.cfg.DesktopRelay || c.cfg.HelperSocket == "" {
		c.mu.Unlock()
		return errors.New("desktop relay disabled")
	}
	node := c.state.NodeID
	cert := append([]byte(nil), c.state.CertificatePEM...)
	socket, origin := c.cfg.HelperSocket, c.cfg.ServerURL
	helpers := c.desktopHelpers
	client, transport, e := c.httpClient(true)
	c.mu.Unlock()
	if e != nil {
		return desktoprelay.ErrUnavailable
	}
	countRelayTraffic(transport, RelayDesktop)
	defer transport.CloseIdleConnections()
	if helpers.Discover == nil || helpers.Open == nil || helpers.Renew == nil {
		return desktoprelay.ErrUnavailable
	}
	block, _ := pem.Decode(cert)
	if block == nil {
		return desktoprelay.ErrUnavailable
	}
	leaf, e := x509.ParseCertificate(block.Bytes)
	if e != nil || !time.Now().Before(leaf.NotAfter) || time.Now().Before(leaf.NotBefore) {
		return desktoprelay.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(parent, leaf.NotAfter)
	defer cancel()
	conn, upgrade, e := websocket.Dial(ctx, origin+"/v1/nodes/desktop-relay", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{desktoprelay.ControlProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return desktoprelay.ErrUnavailable
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != desktoprelay.ControlProtocol {
		return desktoprelay.ErrUnavailable
	}
	defer relayConnected(RelayDesktop)()
	stop := context.AfterFunc(ctx, func() { conn.CloseNow() })
	defer stop()
	link.up(cert)
	monitor := c.watchRelayIdentity(ctx, link, node, cert, cancel)
	defer func() { cancel(); monitor() }()
	return c.desktopRelaySession(ctx, link, conn, typedRefusals(upgrade), node, socket, origin, client, helpers)
}

// desktopRelaySession serves one control connection. Its active streams are
// bounded by relayStreams: 2 in total and the project share per project. A
// project-share refusal is typed only when refusals is set (the control
// plane announced noderelay.RefusalsHeader).
func (c *Client) desktopRelaySession(parent context.Context, link relayLink, conn *websocket.Conn, refusals bool, node, socket, origin string, client *http.Client, helpers DesktopHelpers) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.CloseNow() })
	defer stop()
	c.mu.Lock()
	streams := newRelayStreams(desktopRelayStreams, c.cfg.relayProjectPercent())
	c.mu.Unlock()
	var mu sync.Mutex
	active := map[string]context.CancelFunc{}
	// activeDone[id] is closed when stream id has left active and released
	// its slot (remove), so a close request can answer after the release.
	activeDone := map[string]chan struct{}{}
	remove := func(id string) {
		delete(active, id)
		streams.release(id)
		if done := activeDone[id]; done != nil {
			delete(activeDone, id)
			close(done)
		}
	}
	var wg sync.WaitGroup
	defer func() {
		cancel()
		mu.Lock()
		for _, close := range active {
			close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	slots := make(chan struct{}, 4)
	drained := c.watchRelayDrain(ctx, link, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(slots) == 0 && len(active) == 0
	}, cancel)
	defer func() { cancel(); drained() }()
	var sequence uint64
	for {
		var q desktoprelay.Request
		if desktoprelay.ReadJSON(ctx, conn, &q) != nil {
			return desktoprelay.ErrUnavailable
		}
		target, hash, e := q.Binding()
		if e != nil || q.Sequence != sequence+1 || (q.Close == "" && target != node) {
			return desktoprelay.ErrUnavailable
		}
		sequence = q.Sequence
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return desktoprelay.ErrUnavailable
		}
		wg.Add(1)
		go func(q desktoprelay.Request, hash string) {
			defer wg.Done()
			defer func() { <-slots }()
			response := desktoprelay.Response{ID: q.ID, RequestSHA256: hash}
			call, end := context.WithTimeout(ctx, desktoprelay.NodeCallBound)
			defer end()
			switch {
			case q.Discovery != nil:
				result, e := helpers.Discover(call, socket, *q.Discovery, q.Grant)
				if e == nil && result.ValidFor(*q.Discovery) {
					response.OK = true
					response.Discovery = &result
				}
			case q.Renew != nil:
				mu.Lock()
				exists := active[q.Renew.Identity.AttachmentID] != nil
				mu.Unlock()
				response.OK = exists && helpers.Renew(call, socket, *q.Renew, q.Grant) == nil
			case q.Close != "":
				mu.Lock()
				close, done := active[q.Close], activeDone[q.Close]
				mu.Unlock()
				if close != nil {
					close()
					awaitRelease(call, done)
				}
				response.OK = true
			case q.Open != nil:
				streamCtx, close := context.WithCancel(ctx)
				mu.Lock()
				var scope streamlimit.Scope
				acquired := active[q.Open.Identity.AttachmentID] == nil
				if acquired {
					scope, acquired = streams.admit(q.Open.Identity.AttachmentID, q.Open.Identity.ProjectID)
				}
				if acquired {
					active[q.Open.Identity.AttachmentID] = close
					activeDone[q.Open.Identity.AttachmentID] = make(chan struct{})
				}
				mu.Unlock()
				if !acquired {
					slog.Info("desktop_node", "stage", "open_capacity", "outcome", "failed", "scope", string(scope))
					response.Refusal = openRefusal(refusals, scope)
					close()
					break
				}

				timer := time.AfterFunc(8*time.Second, close)
				stage := "helper_open"
				slog.Info("desktop_node", "stage", stage, "outcome", "started")
				guest, e := helpers.Open(streamCtx, socket, *q.Open, q.Grant)
				var data *websocket.Conn
				if e == nil {
					slog.Info("desktop_node", "stage", "helper_open", "outcome", "ready")
					stage = "data_dial"
					data, _, e = websocket.Dial(streamCtx, origin+"/v1/nodes/desktop-data", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{desktoprelay.DataProtocol}, CompressionMode: websocket.CompressionDisabled})
				}
				if e == nil && data.Subprotocol() != desktoprelay.DataProtocol {
					stage = "data_protocol"
					e = desktoprelay.ErrUnavailable
				}
				if e == nil {
					stage = "data_hello"
					e = desktoprelay.WriteJSON(streamCtx, data, desktoprelay.DataHello{Nonce: q.Nonce, AttachmentID: q.Open.Identity.AttachmentID, RequestSHA256: hash})
				}
				if e == nil {
					stage = "data_ack"
					var ack struct {
						Ready bool `json:"ready"`
					}
					e = desktoprelay.ReadJSON(streamCtx, data, &ack)
					if !ack.Ready {
						e = desktoprelay.ErrUnavailable
					}
				}
				timer.Stop()
				if e != nil || streamCtx.Err() != nil {
					slog.Info("desktop_node", "stage", stage, "outcome", "failed")
					close()
					if guest != nil {
						guest.Close()
					}
					if data != nil {
						data.CloseNow()
					}
					mu.Lock()
					remove(q.Open.Identity.AttachmentID)
					mu.Unlock()

					break
				}
				response.OK = true
				slog.Info("desktop_node", "stage", "data_ready", "outcome", "ready")
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer close()
					defer guest.Close()
					defer data.CloseNow()
					defer func() {
						mu.Lock()
						remove(q.Open.Identity.AttachmentID)
						mu.Unlock()

					}()
					desktoprelay.Copy(streamCtx, guest, desktoprelay.Stream(streamCtx, data))
				}()
			}
			write, endWrite := context.WithTimeout(ctx, desktoprelay.NodeWriteBound)
			defer endWrite()
			if desktoprelay.WriteJSON(write, conn, response) != nil {
				cancel()
			}
		}(q, hash)
	}
}
func (c *Client) RunDesktopRelay(ctx context.Context, onRetry func()) {
	c.mu.Lock()
	enabled := c.cfg.DesktopRelay
	c.mu.Unlock()
	if !enabled {
		return
	}
	c.runRelay(ctx, c.desktopRelayOnce, onRetry)
}
