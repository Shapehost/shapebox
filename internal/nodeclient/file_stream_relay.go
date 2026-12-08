package nodeclient

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/coder/websocket"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

type FileStreamHelpers struct {
	WarmCleanup func(context.Context, string, string, guestfilestream.WarmCleanup, executiongrant.Grant) (guestfilestream.Status, error)
	Discover    func(context.Context, string, guestfilestream.Discovery, executiongrant.Grant) (guestfilestream.DiscoveryResult, error)
	Open        func(context.Context, string, string, guestfilestream.Command, guestfilestream.Descriptor, executiongrant.Grant) (net.Conn, error)
	Renew       func(context.Context, string, string, guestfilestream.Command, guestfilestream.Descriptor, executiongrant.Grant) error
	Control     func(context.Context, string, string, guestfilestream.Command, *guestfilestream.Descriptor, executiongrant.Grant) (guestfilestream.Status, error)
}

func (c *Client) SetFileStreamHelpers(h FileStreamHelpers) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fileStreamHelpers = h
}
func (c *Client) fileStreamRelayOnce(parent context.Context, link relayLink) error {
	c.mu.Lock()
	if !c.cfg.FileStreamRelay || c.cfg.HelperSocket == "" {
		c.mu.Unlock()
		return errors.New("desktop relay disabled")
	}
	node := c.state.NodeID
	cert := append([]byte(nil), c.state.CertificatePEM...)
	socket, origin := c.cfg.HelperSocket, c.cfg.ServerURL
	helpers := c.fileStreamHelpers
	client, transport, e := c.httpClient(true)
	c.mu.Unlock()
	if e != nil {
		return filestreamrelay.ErrUnavailable
	}
	countRelayTraffic(transport, RelayFileStream)
	defer transport.CloseIdleConnections()
	if helpers.Discover == nil || helpers.Open == nil || helpers.Renew == nil || helpers.Control == nil {
		return filestreamrelay.ErrUnavailable
	}
	block, _ := pem.Decode(cert)
	if block == nil {
		return filestreamrelay.ErrUnavailable
	}
	leaf, e := x509.ParseCertificate(block.Bytes)
	if e != nil || !time.Now().Before(leaf.NotAfter) || time.Now().Before(leaf.NotBefore) {
		return filestreamrelay.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(parent, leaf.NotAfter)
	defer cancel()
	conn, upgrade, e := websocket.Dial(ctx, origin+"/v1/nodes/file-stream-relay", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{filestreamrelay.ControlProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return filestreamrelay.ErrUnavailable
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != filestreamrelay.ControlProtocol {
		return filestreamrelay.ErrUnavailable
	}
	defer relayConnected(RelayFileStream)()
	stop := context.AfterFunc(ctx, func() { conn.CloseNow() })
	defer stop()
	link.up(cert)
	monitor := c.watchRelayIdentity(ctx, link, node, cert, cancel)
	defer func() { cancel(); monitor() }()
	return c.fileStreamRelaySession(ctx, link, conn, typedRefusals(upgrade), node, socket, origin, client, helpers)
}

// fileStreamRelaySession serves one control connection. Its active streams are
// bounded by relayStreams: 2 in total and the project share per project. A
// project-share refusal is typed only when refusals is set (the control
// plane announced noderelay.RefusalsHeader).
func (c *Client) fileStreamRelaySession(parent context.Context, link relayLink, conn *websocket.Conn, refusals bool, node, socket, origin string, client *http.Client, helpers FileStreamHelpers) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.CloseNow() })
	defer stop()
	c.mu.Lock()
	streams := newRelayStreams(fileStreamRelayStreams, c.cfg.relayProjectPercent())
	c.mu.Unlock()
	var mu sync.Mutex
	active := map[string]context.CancelFunc{}
	activeDone := map[string]chan struct{}{}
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
		var q filestreamrelay.Request
		if filestreamrelay.ReadJSON(ctx, conn, &q) != nil {
			return filestreamrelay.ErrUnavailable
		}
		target, hash, e := q.Binding()
		if e != nil || q.Sequence != sequence+1 || (q.Close == "" && target != node) {
			return filestreamrelay.ErrUnavailable
		}
		sequence = q.Sequence
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return filestreamrelay.ErrUnavailable
		}
		wg.Add(1)
		go func(q filestreamrelay.Request, hash string) {
			defer wg.Done()
			defer func() { <-slots }()
			response := filestreamrelay.Response{ID: q.ID, RequestSHA256: hash}
			call, end := context.WithTimeout(ctx, filestreamrelay.NodeCallBound)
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
				exists := active[q.Renew.Command.TransferID] != nil
				mu.Unlock()
				response.OK = exists && helpers.Renew(call, socket, q.Renew.Action, q.Renew.Command, *q.Renew.Descriptor, q.Grant) == nil
			case q.WarmCleanup != nil:
				// Historical cleanup must never cancel an active data stream.
				// The helper independently serializes against current guest work.
				if helpers.WarmCleanup != nil {
					result, e := helpers.WarmCleanup(call, socket, q.WarmCleanup.Action, q.WarmCleanup.Cleanup, q.Grant)
					if e == nil && result.ValidFor(q.WarmCleanup.Cleanup.Command) {
						response.OK = true
						response.Status = &result
					}
				}
			case q.Operation != nil:
				if q.Operation.Action == "release" {
					mu.Lock()
					stop := active[q.Operation.Command.TransferID]
					done := activeDone[q.Operation.Command.TransferID]
					mu.Unlock()
					if stop != nil {
						stop()
						select {
						case <-done:
						case <-call.Done():
							break
						}
					}
				}
				result, e := helpers.Control(call, socket, q.Operation.Action, q.Operation.Command, q.Operation.Descriptor, q.Grant)
				if e == nil && result.ValidFor(q.Operation.Command) {
					response.OK = true
					response.Status = &result
				}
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
				acquired := active[q.Open.Command.TransferID] == nil
				if acquired {
					scope, acquired = streams.admit(q.Open.Command.TransferID, q.Open.Command.ProjectID)
				}
				if acquired {
					active[q.Open.Command.TransferID] = close
					activeDone[q.Open.Command.TransferID] = make(chan struct{})
				}
				mu.Unlock()
				if !acquired {
					slog.Info("file_stream_node", "stage", "open_capacity", "outcome", "failed", "scope", string(scope))
					response.Refusal = openRefusal(refusals, scope)
					close()
					break
				}

				timer := time.AfterFunc(8*time.Second, close)
				stage := "helper_open"
				slog.Info("file_stream_node", "stage", stage, "outcome", "started")
				guest, e := helpers.Open(streamCtx, socket, q.Open.Action, q.Open.Command, *q.Open.Descriptor, q.Grant)
				var data *websocket.Conn
				if e == nil {
					slog.Info("file_stream_node", "stage", "helper_open", "outcome", "ready")
					stage = "data_dial"
					data, _, e = websocket.Dial(streamCtx, origin+"/v1/nodes/file-stream-data", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{filestreamrelay.DataProtocol}, CompressionMode: websocket.CompressionDisabled})
				}
				if e == nil && data.Subprotocol() != filestreamrelay.DataProtocol {
					stage = "data_protocol"
					e = filestreamrelay.ErrUnavailable
				}
				if e == nil {
					stage = "data_hello"
					e = filestreamrelay.WriteJSON(streamCtx, data, filestreamrelay.DataHello{Nonce: q.Nonce, AttachmentID: q.Open.Command.TransferID, RequestSHA256: hash})
				}
				if e == nil {
					stage = "data_ack"
					var ack struct {
						Ready bool `json:"ready"`
					}
					e = filestreamrelay.ReadJSON(streamCtx, data, &ack)
					if !ack.Ready {
						e = filestreamrelay.ErrUnavailable
					}
				}
				timer.Stop()
				if e != nil || streamCtx.Err() != nil {
					slog.Info("file_stream_node", "stage", stage, "outcome", "failed")
					close()
					if guest != nil {
						guest.Close()
					}
					if data != nil {
						data.CloseNow()
					}
					mu.Lock()
					delete(active, q.Open.Command.TransferID)
					streams.release(q.Open.Command.TransferID)
					closeDone := activeDone[q.Open.Command.TransferID]
					delete(activeDone, q.Open.Command.TransferID)
					if closeDone != nil {
						closeChannel(closeDone)
					}
					mu.Unlock()

					break
				}
				response.OK = true
				slog.Info("file_stream_node", "stage", "data_ready", "outcome", "ready")
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer close()
					defer guest.Close()
					defer data.CloseNow()
					defer func() {
						mu.Lock()
						delete(active, q.Open.Command.TransferID)
						streams.release(q.Open.Command.TransferID)
						closeDone := activeDone[q.Open.Command.TransferID]
						delete(activeDone, q.Open.Command.TransferID)
						if closeDone != nil {
							closeChannel(closeDone)
						}
						mu.Unlock()

					}()
					filestreamrelay.Copy(streamCtx, guest, filestreamrelay.Stream(streamCtx, data))
				}()
			}
			write, endWrite := context.WithTimeout(ctx, filestreamrelay.NodeWriteBound)
			defer endWrite()
			if filestreamrelay.WriteJSON(write, conn, response) != nil {
				cancel()
			}
		}(q, hash)
	}
}
func (c *Client) RunFileStreamRelay(ctx context.Context, onRetry func()) {
	c.mu.Lock()
	enabled := c.cfg.FileStreamRelay
	c.mu.Unlock()
	if !enabled {
		return
	}
	c.runRelay(ctx, c.fileStreamRelayOnce, onRetry)
}

func closeChannel(c chan struct{}) { close(c) }
