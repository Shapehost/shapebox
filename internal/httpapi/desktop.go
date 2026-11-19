package httpapi

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/desktoprelay"
	"github.com/ccycv/agents-cloud/internal/desktoprfb"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/noderelay"
	"github.com/ccycv/agents-cloud/internal/streamlimit"
	"github.com/coder/websocket"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

func EnableDesktopRelay(handler http.Handler, b *desktoprelay.Broker, ctx context.Context) error {
	h, ok := handler.(*Handler)
	if !ok || b == nil || ctx == nil || h.machines == nil || !h.secure {
		return errors.New("desktop relay requires TLS, stores and context")
	}
	h.desktopBroker = b
	h.desktopContext = ctx
	h.desktopSlots = streamlimit.New(desktopStreamCapacity, h.shares)
	h.desktopDataSlots = make(chan struct{}, relayDataCapacity)
	h.desktopControlSlots = make(chan struct{}, relayControlCapacity)
	h.startNodeRevocations(ctx)
	return nil
}
func desktopPath(path string) ([]string, bool) {
	p := strings.Split(strings.TrimPrefix(path, "/v1/projects/"), "/")
	return p, strings.HasPrefix(path, "/v1/projects/") && len(p) >= 4 && len(p) <= 6 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "desktops"
}
func (h *Handler) desktopRequest(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	parts, ok := desktopPath(r.URL.Path)
	if !ok {
		return false
	}
	if h.desktopBroker == nil {
		failure(w, 404, "not_found")
		return true
	}
	if (r.Method != http.MethodGet && r.Header.Get("Origin") != h.origin) || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != h.origin) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		failure(w, 403, "invalid_origin")
		return true
	}
	project, machine := parts[0], parts[2]
	if len(parts) == 4 && r.Method == http.MethodPost {
		var in struct {
			Key         string `json:"key"`
			Mode        string `json:"mode"`
			Orientation string `json:"orientation,omitempty"`
		}
		if !decode(w, r, &in) {
			return true
		}
		rec, replay, e := h.machines.CreateDesktop(r.Context(), p, project, machine, in.Key, in.Mode, in.Orientation)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 202, map[string]any{"desktop": rec, "replayed": replay})
		}
		return true
	}
	if len(parts) == 5 && r.Method == http.MethodGet {
		rec, e := h.machines.GetDesktop(r.Context(), p, project, machine, parts[4])
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, rec)
		}
		return true
	}
	if len(parts) == 5 && r.Method == http.MethodDelete {
		rec, e := h.machines.RevokeDesktop(r.Context(), p, project, machine, parts[4])
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, rec)
		}
		return true
	}
	if len(parts) == 6 && parts[5] == "tickets" && r.Method == http.MethodPost {
		var in struct{}
		if !decode(w, r, &in) {
			return true
		}
		rec, e := h.machines.GetDesktop(r.Context(), p, project, machine, parts[4])
		if e != nil {
			machineError(w, e)
			return true
		}
		if rec.Result == nil {
			d, g, e := h.machines.DesktopDiscovery(r.Context(), p, project, machine, rec.ID)
			if e != nil {
				machineError(w, e)
				return true
			}
			response, leaf, e := h.desktopBroker.Call(r.Context(), d.NodeID, desktoprelay.Request{Discovery: &d, Grant: g})
			if errors.Is(e, noderelay.ErrReconnecting) {
				noderelay.WriteReconnecting(w)
				return true
			}
			if e != nil || response.Discovery == nil {
				failure(w, 503, "desktop_unavailable")
				return true
			}
			if _, e = h.machines.CompleteDesktopDiscovery(r.Context(), leaf, *response.Discovery); e != nil {
				machineError(w, e)
				return true
			}
		}
		ticket, e := h.machines.IssueDesktopTicket(r.Context(), p, project, machine, rec.ID)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 201, map[string]any{"ticket": ticket.Token, "expires_at": ticket.ExpiresAt})
		}
		return true
	}
	failure(w, 405, "method_not_allowed")
	return true
}
func desktopSubprotocol(r *http.Request, want string) bool {
	var tokens []string
	for _, line := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, v := range strings.Split(line, ",") {
			tokens = append(tokens, strings.TrimSpace(v))
		}
	}
	return len(tokens) == 1 && tokens[0] == want
}
func (h *Handler) desktopSocket(w http.ResponseWriter, r *http.Request) bool {
	parts, browser := desktopPath(r.URL.Path)
	browser = browser && len(parts) == 6 && parts[5] == "attach"
	node := r.URL.Path == "/v1/nodes/desktop-relay"
	data := r.URL.Path == "/v1/nodes/desktop-data"
	if !browser && !node && !data {
		return false
	}
	if h.desktopBroker == nil {
		failure(w, 404, "not_found")
		return true
	}
	protocol := desktoprelay.BrowserProtocol
	if node {
		protocol = desktoprelay.ControlProtocol
	}
	if data {
		protocol = desktoprelay.DataProtocol
	}
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || !desktopSubprotocol(r, protocol) {
		failure(w, 400, "invalid_request")
		return true
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(h.desktopContext, cancel)
	defer stop()
	if node || data {
		if !h.secure || r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || h.refusedNode(r.TLS.PeerCertificates[0]) {
			failure(w, 401, "node_identity_required")
			return true
		}
		leaf := r.TLS.PeerCertificates[0]
		if !h.admitNode(w, leaf) {
			return true
		}
		// Bound active streams and unpaired handshakes before database identity
		// validation or WebSocket upgrade, globally and per node. This is
		// separate from browser slots.
		pool, code, slots := "desktop-control", "desktop_control_capacity", h.desktopControlSlots
		if data {
			pool, code, slots = "desktop-data", "desktop_data_capacity", h.desktopDataSlots
		}
		release, ok := h.acquireRelay(w, pool, code, slots, leaf)
		if !ok {
			return true
		}
		defer release()
		check, end := context.WithTimeout(ctx, 4*time.Second)
		nodeID, e := h.machines.ValidateTerminalNode(check, leaf)
		end()
		if e != nil {
			failure(w, 401, "node_identity_required")
			return true
		}
		if node {
			// This control plane accepts typed project-share refusals
			// (noderelay.RefusalsHeader); a node types none without it.
			w.Header().Set(noderelay.RefusalsHeader, noderelay.RefusalCapacity)
		}
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			return true
		}
		defer c.CloseNow()
		validate := func(ctx context.Context) error {
			id, e := h.machines.ValidateTerminalNode(ctx, leaf)
			if e == nil && id != nodeID {
				return errors.New("desktop node changed")
			}
			return e
		}
		if node {
			h.desktopBroker.ServeNode(ctx, nodeID, leaf, c, validate)
			return true
		}
		first, end := context.WithTimeout(ctx, 5*time.Second)
		var hello desktoprelay.DataHello
		e = desktoprelay.ReadJSON(first, c, &hello)
		end()
		if e != nil {
			return true
		}
		entry, e := h.desktopBroker.Consume(nodeID, hello)
		if e != nil {
			return true
		}
		ack, end := context.WithTimeout(ctx, 5*time.Second)
		e = desktoprelay.WriteJSON(ack, c, struct {
			Ready bool `json:"ready"`
		}{true})
		end()
		if e != nil {
			return true
		}
		stream := desktoprelay.Stream(entry.Context, c)
		defer stream.Close()
		select {
		case entry.Ready <- stream:
		case <-entry.Context.Done():
			return true
		}
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return true
			case <-entry.Context.Done():
				return true
			case <-ticker.C:
				check, end := context.WithTimeout(ctx, 4*time.Second)
				e := validate(check)
				end()
				if e != nil {
					return true
				}
			}
		}
	}
	if r.Header.Get("Origin") != h.origin || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		failure(w, 403, "invalid_origin")
		return true
	}
	cookies := r.CookiesNamed(h.cookie)
	if len(cookies) != 1 {
		failure(w, 401, "unauthorized")
		return true
	}
	check, end := context.WithTimeout(ctx, 5*time.Second)
	p, e := h.service.Authenticate(check, cookies[0].Value)
	if e == nil {
		if !h.admitPrincipal(w, r, cookies[0].Value, p.User.ID) {
			end()
			return true
		}
		_, e = h.machines.GetDesktop(check, p, parts[0], parts[2], parts[4])
	} else if errors.Is(e, auth.ErrUnauthorized) {
		h.forgetSession(cookies[0].Value)
	}
	end()
	if e != nil {
		failure(w, 403, "desktop_denied")
		return true
	}
	release, scope, ok := h.desktopSlots.Acquire(p.User.ID, parts[0])
	if !ok {
		poolRefused(w, "desktop_capacity", scope)
		return true
	}
	defer release()
	c, sc, e := acceptBrowserStream(w, r, protocol)
	if e != nil {
		return true
	}
	defer c.CloseNow()
	// Every exit after the upgrade sends one typed close (stream_close.go).
	// Shutdown sends its close before it cancels the stream's reads.
	reason := closeServerError
	defer func() { sc.close(shutdownOr(h.desktopContext, reason)) }()
	stop()
	stop = context.AfterFunc(h.desktopContext, func() { sc.close(closeServerShutdown); cancel() })
	defer stop()
	closeStop := context.AfterFunc(ctx, func() { sc.close(shutdownOr(h.desktopContext, closeServerError)) })
	defer closeStop()
	var hello struct {
		Ticket string `json:"ticket"`
	}
	late := sc.closeAfter(5*time.Second, closeInvalidMessage)
	e = desktoprelay.ReadJSON(ctx, c, &hello)
	late()
	if e != nil {
		reason = closeInvalidMessage
		slog.Info("desktop_gateway", "stage", "ticket_read", "outcome", "failed", "close_reason", reason.Reason)
		return true
	}
	check, end = context.WithTimeout(ctx, 5*time.Second)
	a, e := h.machines.ConsumeDesktopTicketFor(check, p, parts[0], parts[2], parts[4], hello.Ticket)
	hello.Ticket = ""
	end()
	if e != nil {
		reason = streamRefusal(e)
		slog.Info("desktop_gateway", "stage", "ticket_consume", "outcome", "failed", "close_reason", reason.Reason)
		return true
	}
	defer func() {
		cleanup, end := context.WithTimeout(context.Background(), 4*time.Second)
		defer end()
		h.machines.ReleaseDesktopAttachment(cleanup, p, parts[0], parts[2], parts[4], a.Identity.AttachmentID)
	}()
	reason = h.desktopAttached(ctx, c, sc, p, parts[0], parts[2], parts[4], a)
	return true
}

// desktopAttached returns the close reason for its own exit paths; reasons
// found by the maintenance goroutines are sent by them before they cancel.
func (h *Handler) desktopAttached(parent context.Context, browser *websocket.Conn, sc *streamCloser, p auth.Principal, project, machine, id string, a machines.DesktopAttachment) (reason streamClose) {
	stage := "prepare"
	outcome := "failed"
	reason = closeNodeUnavailable
	defer func() {
		slog.Info("desktop_gateway", "stage", stage, "outcome", outcome, "close_reason", sc.reasonOr(reason).Reason)
	}()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	q := guestdesktop.Open{Version: 1, Identity: a.Identity, ExpiresAt: a.ExpiresAt}
	hash, _ := q.SHA256()
	nonce, data, cleanup, e := h.desktopBroker.Prepare(ctx, a.Identity.NodeID, a.Identity.AttachmentID, hash)
	if e != nil {
		return
	}
	defer cleanup()
	check, end := context.WithTimeout(ctx, 5*time.Second)
	stage = "open_authorize"
	g, e := h.machines.AuthorizeDesktopRequest(check, p, project, machine, id, q.Request())
	end()
	if e != nil {
		return streamRefusal(e)
	}
	stage = "node_open"
	if _, _, e = h.desktopBroker.Call(ctx, a.Identity.NodeID, desktoprelay.Request{Open: &q, Grant: g, Nonce: nonce}); e != nil {
		return nodeOpenRefusal(e, desktoprelay.ErrCapacity)
	}
	check, end = context.WithTimeout(ctx, 4*time.Second)
	stage = "post_open_authorize"
	_, e = h.machines.CheckDesktopAttachment(check, p, project, machine, id, a.Identity.AttachmentID)
	end()
	if e != nil {
		return streamRefusal(e)
	}
	defer func() {
		closeCtx, end := context.WithTimeout(context.Background(), 3*time.Second)
		defer end()
		h.desktopBroker.Call(closeCtx, a.Identity.NodeID, desktoprelay.Request{Close: a.Identity.AttachmentID})
	}()
	stage = "data_wait"
	select {
	case server := <-data.Ready:
		slog.Info("desktop_gateway", "stage", "data_ready", "outcome", "ready")
		defer server.Close()
		// A maintenance refusal cuts the guest side at once, then sends its
		// reason; the relay teardown it triggers sends the same reason. The
		// browser side is not cancelled first: a cancelled read would drop
		// the socket without a close frame.
		fail := func(r streamClose) {
			sc.prefer(r)
			server.Close()
			sc.close(r)
			cancel()
		}
		browserStream := desktoprelay.Stream(ctx, browser)
		done := make(chan struct{})
		renewDone := make(chan struct{})
		go func() {
			defer close(done)
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if desktoprelay.Idle(browserStream, 60*time.Second) || desktoprelay.Idle(server, 60*time.Second) {
						fail(closeIdle)
						return
					}
					check, end := context.WithTimeout(ctx, 4*time.Second)
					_, e := h.machines.CheckDesktopAttachment(check, p, project, machine, id, a.Identity.AttachmentID)
					end()
					if e != nil {
						fail(streamRefusal(e))
						return
					}
				}
			}
		}()
		go func() {
			defer close(renewDone)
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					check, end := context.WithTimeout(ctx, 4*time.Second)
					renewed, e := h.machines.RenewDesktopAttachment(check, p, project, machine, id, a.Identity.AttachmentID)
					end()
					if e != nil {
						fail(streamRefusal(e))
						return
					}
					renew := guestdesktop.Renew{Version: 1, Identity: renewed.Identity, ExpiresAt: renewed.ExpiresAt}
					check, end = context.WithTimeout(ctx, 4*time.Second)
					grant, e := h.machines.AuthorizeDesktopRequest(check, p, project, machine, id, renew.Request())
					end()
					if e != nil {
						fail(streamRefusal(e))
						return
					}
					if _, _, e = h.desktopBroker.Call(ctx, a.Identity.NodeID, desktoprelay.Request{Renew: &renew, Grant: grant}); e != nil {
						fail(closeNodeUnavailable)
						return
					}
				}
			}
		}()

		stage = "rfb_relay"
		// The relay closes the browser side itself; closingConn sends the
		// relay_ended reason first unless another reason was already sent.
		client := closingConn{Conn: browserStream, closer: sc, fallback: closeRelayEnded}
		if err := desktoprfb.RelayPolicy(ctx, client, server, desktoprfb.Mode(a.Identity.Mode), a.Identity.Policy); err == nil {
			outcome = "completed"
		}
		reason = closeRelayEnded
		cancel()
		<-done
		<-renewDone
	case <-ctx.Done():
		reason = shutdownOr(h.desktopContext, closeServerError)
	case <-time.After(8 * time.Second):
	}
	return
}
