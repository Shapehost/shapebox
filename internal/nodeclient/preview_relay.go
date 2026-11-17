package nodeclient

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestpreview"
	"github.com/ccycv/agents-cloud/internal/previewrelay"
	"github.com/coder/websocket"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

type PreviewHelpers struct {
	Discover func(context.Context, string, guestpreview.Discovery, executiongrant.Grant) (guestpreview.DiscoveryResult, error)
	Open     func(context.Context, string, guestpreview.Open, executiongrant.Grant) (net.Conn, error)
	Renew    func(context.Context, string, guestpreview.Renew, executiongrant.Grant) error
}

func (c *Client) SetPreviewHelpers(h PreviewHelpers) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.previewHelpers = h
}
func (c *Client) previewRelayOnce(parent context.Context) error {
	c.mu.Lock()
	if !c.cfg.PreviewRelay || c.cfg.HelperSocket == "" {
		c.mu.Unlock()
		return errors.New("preview relay disabled")
	}
	node := c.state.NodeID
	cert := append([]byte(nil), c.state.CertificatePEM...)
	socket, origin := c.cfg.HelperSocket, c.cfg.ServerURL
	helpers := c.previewHelpers
	client, transport, e := c.httpClient(true)
	c.mu.Unlock()
	if e != nil {
		return previewrelay.ErrUnavailable
	}
	defer transport.CloseIdleConnections()
	if helpers.Discover == nil || helpers.Open == nil || helpers.Renew == nil {
		return previewrelay.ErrUnavailable
	}
	block, _ := pem.Decode(cert)
	if block == nil {
		return previewrelay.ErrUnavailable
	}
	leaf, e := x509.ParseCertificate(block.Bytes)
	if e != nil || !time.Now().Before(leaf.NotAfter) || time.Now().Before(leaf.NotBefore) {
		return previewrelay.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(parent, leaf.NotAfter)
	defer cancel()
	conn, _, e := websocket.Dial(ctx, origin+"/v1/nodes/preview-relay", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{previewrelay.ControlProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return previewrelay.ErrUnavailable
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != previewrelay.ControlProtocol {
		return previewrelay.ErrUnavailable
	}
	defer relayConnected(RelayPreview)()
	stop := context.AfterFunc(ctx, func() { conn.CloseNow() })
	defer stop()
	monitor := make(chan struct{})
	go func() {
		defer close(monitor)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.mu.Lock()
				same := node == c.state.NodeID && bytes.Equal(cert, c.state.CertificatePEM)
				c.mu.Unlock()
				if !same {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-monitor }()
	return previewRelaySession(ctx, conn, node, socket, origin, client, helpers)
}
func previewRelaySession(parent context.Context, conn *websocket.Conn, node, socket, origin string, client *http.Client, helpers PreviewHelpers) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.CloseNow() })
	defer stop()
	var mu sync.Mutex
	type activity struct {
		cancel   context.CancelFunc
		done     chan struct{}
		identity guestpreview.Identity
	}
	active := map[string]*activity{}
	var wg sync.WaitGroup
	defer func() {
		cancel()
		mu.Lock()
		for _, entry := range active {
			entry.cancel()
		}
		mu.Unlock()
		wg.Wait()
	}()
	slots := make(chan struct{}, 4)
	var sequence uint64
	for {
		var q previewrelay.Request
		if previewrelay.ReadJSON(ctx, conn, &q) != nil {
			return previewrelay.ErrUnavailable
		}
		target, hash, e := q.Binding()
		if e != nil || q.Sequence != sequence+1 || (q.Close == "" && target != node) {
			return previewrelay.ErrUnavailable
		}
		sequence = q.Sequence
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return previewrelay.ErrUnavailable
		}
		wg.Add(1)
		go func(q previewrelay.Request, hash string) {
			defer wg.Done()
			defer func() { <-slots }()
			response := previewrelay.Response{ID: q.ID, RequestSHA256: hash}
			call, end := context.WithTimeout(ctx, 8*time.Second)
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
				entry := active[q.Renew.Identity.AttachmentID]
				exists := entry != nil && entry.identity == q.Renew.Identity
				mu.Unlock()
				response.OK = exists && helpers.Renew(call, socket, *q.Renew, q.Grant) == nil
			case q.Close != "":
				mu.Lock()
				entry := active[q.Close]
				mu.Unlock()
				if entry != nil {
					entry.cancel()
					select {
					case <-entry.done:
						response.OK = true
					case <-call.Done():
					}
				} else {
					response.OK = true
				}
			case q.Open != nil:
				streamCtx, close := context.WithCancel(ctx)
				mu.Lock()
				acquired := active[q.Open.Identity.AttachmentID] == nil && len(active) < 4
				if acquired {
					active[q.Open.Identity.AttachmentID] = &activity{cancel: close, done: make(chan struct{}), identity: q.Open.Identity}
				}
				mu.Unlock()
				if !acquired {
					slog.Info("preview_node", "stage", "open_capacity", "outcome", "failed")
					close()
					break
				}

				timer := time.AfterFunc(8*time.Second, close)
				stage := "helper_open"
				slog.Info("preview_node", "stage", stage, "outcome", "started")
				guest, e := helpers.Open(streamCtx, socket, *q.Open, q.Grant)
				var data *websocket.Conn
				if e == nil {
					slog.Info("preview_node", "stage", "helper_open", "outcome", "ready")
					stage = "data_dial"
					data, _, e = websocket.Dial(streamCtx, origin+"/v1/nodes/preview-data", &websocket.DialOptions{HTTPClient: client, Subprotocols: []string{previewrelay.DataProtocol}, CompressionMode: websocket.CompressionDisabled})
				}
				if e == nil && data.Subprotocol() != previewrelay.DataProtocol {
					stage = "data_protocol"
					e = previewrelay.ErrUnavailable
				}
				if e == nil {
					stage = "data_hello"
					e = previewrelay.WriteJSON(streamCtx, data, previewrelay.DataHello{Nonce: q.Nonce, AttachmentID: q.Open.Identity.AttachmentID, RequestSHA256: hash})
				}
				if e == nil {
					stage = "data_ack"
					var ack previewrelay.DataAck
					e = previewrelay.ReadJSON(streamCtx, data, &ack)
					if !ack.ValidFor(previewrelay.DataHello{Nonce: q.Nonce, AttachmentID: q.Open.Identity.AttachmentID, RequestSHA256: hash}) {
						e = previewrelay.ErrUnavailable
					}
				}
				timer.Stop()
				if e != nil || streamCtx.Err() != nil {
					slog.Info("preview_node", "stage", stage, "outcome", "failed")
					close()
					if guest != nil {
						guest.Close()
					}
					if data != nil {
						data.CloseNow()
					}
					mu.Lock()
					entry := active[q.Open.Identity.AttachmentID]
					delete(active, q.Open.Identity.AttachmentID)
					if entry != nil {
						closeActivity(entry.done)
					}
					mu.Unlock()

					break
				}
				response.OK = true
				slog.Info("preview_node", "stage", "data_ready", "outcome", "ready")
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer close()
					defer guest.Close()
					defer data.CloseNow()
					defer func() {
						mu.Lock()
						entry := active[q.Open.Identity.AttachmentID]
						delete(active, q.Open.Identity.AttachmentID)
						if entry != nil {
							closeActivity(entry.done)
						}
						mu.Unlock()

					}()
					previewrelay.Copy(streamCtx, guest, previewrelay.Stream(streamCtx, data))
				}()
			}
			write, endWrite := context.WithTimeout(ctx, 4*time.Second)
			defer endWrite()
			if previewrelay.WriteJSON(write, conn, response) != nil {
				cancel()
			}
		}(q, hash)
	}
}
func (c *Client) RunPreviewRelay(ctx context.Context, onRetry func()) {
	c.mu.Lock()
	enabled := c.cfg.PreviewRelay
	c.mu.Unlock()
	if !enabled {
		return
	}
	for ctx.Err() == nil {
		if c.previewRelayOnce(ctx) != nil && ctx.Err() == nil && onRetry != nil {
			onRetry()
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func closeActivity(done chan struct{}) { close(done) }
