package httpapi

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

const terminalProtocol = "shapebox-terminal-v1"

func NewWithTerminalRelay(service *auth.Service, cfg config.Config, nodes *enrollment.Store, store *machines.Store, broker *terminalrelay.Broker, ctx context.Context) (http.Handler, error) {
	h, e := NewWithMachines(service, cfg, nodes, store)
	if e != nil {
		return nil, e
	}
	if broker == nil || ctx == nil || store == nil {
		return nil, errors.New("terminal relay requires stores and context")
	}
	v := h.(*Handler)
	// The node relay's call window is shared per project at the same
	// project share as the stream pools (BRW-81).
	if e = broker.SetProjectPercent(v.shares.ProjectPercent); e != nil {
		return nil, e
	}
	v.terminalBroker = broker
	v.terminalContext = ctx
	v.terminalSlots = streamlimit.New(terminalStreamCapacity, v.shares)
	v.startNodeRevocations(ctx)
	return v, nil
}
func terminalPath(path string) ([]string, bool) {
	p := strings.Split(strings.TrimPrefix(path, "/v1/projects/"), "/")
	return p, strings.HasPrefix(path, "/v1/projects/") && len(p) >= 4 && len(p) <= 6 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "terminals"
}

// Ordinary same-origin browser fetches omit Origin on GET. Only the
// authenticated metadata read may use browser fetch metadata together
// with possession of the session CSRF token. Socket admission is separate.
func (h *Handler) terminalRequestOrigin(r *http.Request, parts []string) bool {
	origins := r.Header.Values("Origin")
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) > 1 || len(sites) == 1 && sites[0] == "cross-site" {
		return false
	}
	if len(origins) != 0 {
		return len(origins) == 1 && origins[0] == h.origin && h.origin != ""
	}
	if !h.secure || r.TLS == nil || r.Host != h.host || r.Method != http.MethodGet ||
		len(parts) != 5 || parts[0] == "" || parts[2] == "" || parts[4] == "" ||
		len(r.Header.Values("Upgrade")) != 0 || len(sites) != 1 || sites[0] != "same-origin" {
		return false
	}
	mode, dest, csrf := r.Header.Values("Sec-Fetch-Mode"), r.Header.Values("Sec-Fetch-Dest"), r.Header.Values("X-CSRF-Token")
	cookies := r.CookiesNamed(h.cookie)
	return len(mode) == 1 && mode[0] == "cors" && len(dest) == 1 && dest[0] == "empty" &&
		len(csrf) == 1 && len(cookies) == 1 && cookies[0].Value != "" &&
		subtle.ConstantTimeCompare([]byte(csrf[0]), []byte(auth.CSRF(cookies[0].Value))) == 1
}

func (h *Handler) terminalRequest(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	parts, ok := terminalPath(r.URL.Path)
	if !ok {
		return false
	}
	if h.terminalBroker == nil {
		failure(w, 404, "not_found")
		return true
	}
	if !h.terminalRequestOrigin(r, parts) {
		failure(w, 403, "invalid_origin")
		return true
	}
	project, machine := parts[0], parts[2]
	if len(parts) == 4 && r.Method == http.MethodPost {
		var in struct {
			Key      string            `json:"key"`
			OpenSpec guestpty.OpenSpec `json:"open_spec"`
		}
		if !decode(w, r, &in) {
			return true
		}
		if in.OpenSpec.Validate() != nil || len(in.Key) == 0 || len(in.Key) > 256 || strings.ContainsRune(in.Key, 0) {
			failure(w, 400, "invalid_request")
			return true
		}
		wake, e := h.machines.Wake(r.Context(), p, project, machine)
		if e != nil {
			machineError(w, e)
			return true
		}
		if wake.Status != "running" {
			if wake.Status == "resuming" {
				writeJSON(w, 202, wake)
			} else {
				writeJSON(w, 409, map[string]any{"error": wake.Status, "status": wake.Status, "machine": wake.Machine})
			}
			return true
		}
		rec, replay, e := h.machines.CreateTerminal(r.Context(), p, project, machine, in.Key, in.OpenSpec)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 202, map[string]any{"terminal": rec, "replayed": replay})
		}
		return true
	}
	if len(parts) == 5 && r.Method == http.MethodGet {
		rec, e := h.machines.GetTerminal(r.Context(), p, project, machine, parts[4])
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, rec)
		}
		return true
	}
	if len(parts) == 6 && parts[5] == "tickets" && r.Method == http.MethodPost {
		var in struct {
			Mode string `json:"mode"`
		}
		if !decode(w, r, &in) {
			return true
		}
		if in.Mode != "control" {
			failure(w, 400, "invalid_request")
			return true
		}
		rec, e := h.machines.GetTerminal(r.Context(), p, project, machine, parts[4])
		if e != nil {
			machineError(w, e)
			return true
		}
		if rec.AgentEpoch == "" {
			d, g, e := h.machines.TerminalDiscovery(r.Context(), p, project, machine, rec.ID)
			if e != nil {
				machineError(w, e)
				return true
			}
			response, e := h.terminalBroker.Call(r.Context(), rec.NodeID, terminalrelay.Request{Version: 1, Discovery: &d, Grant: g})
			if noderelay.Transient(e) {
				noderelay.WriteTransient(w, e)
				return true
			}
			if e != nil || response.Discovery == nil || response.Discovery.ValidateFor(d) != nil {
				failure(w, 503, "terminal_unavailable")
				return true
			}
			if _, e = h.machines.BindTerminalEpoch(r.Context(), p, project, machine, rec.ID, response.Discovery.AgentEpoch); e != nil {
				machineError(w, e)
				return true
			}
		}
		ticket, e := h.machines.IssueTerminalTicket(r.Context(), p, project, machine, rec.ID, in.Mode)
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
func terminalRead(ctx context.Context, c *websocket.Conn, value any) error {
	typ, b, e := c.Read(ctx)
	if e != nil {
		return e
	}
	return terminalDecode(typ, b, value)
}

// terminalDecode is the strict browser frame decoder behind terminalRead,
// separate from the socket so that it can be fuzzed (SEC-14).
func terminalDecode(typ websocket.MessageType, b []byte, value any) error {
	if typ != websocket.MessageText {
		return errors.New("text required")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(value); e != nil {
		return e
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("one message required")
	}
	return nil
}
func terminalWrite(ctx context.Context, c *websocket.Conn, value any) error {
	b, e := json.Marshal(value)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return c.Write(ctx, websocket.MessageText, b)
}

type terminalFrame struct {
	Op       string `json:"op"`
	Cursor   uint64 `json:"cursor,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
	Sequence uint64 `json:"sequence,omitempty"`
	Data     []byte `json:"data,omitempty"`
	Rows     int    `json:"rows,omitempty"`
	Cols     int    `json:"cols,omitempty"`
}

func (f terminalFrame) request(rec machines.TerminalSession, lease string) (guestpty.Request, error) {
	q, e := rec.OpenRequest()
	if e != nil {
		return q, e
	}
	q.Op = f.Op
	q.Open = nil
	q.Cursor = f.Cursor
	q.MaxBytes = f.MaxBytes
	q.Sequence = f.Sequence
	q.Data = f.Data
	q.Rows = f.Rows
	q.Cols = f.Cols
	if f.Op == "open" {
		q.Open = &rec.OpenSpec
	}
	if f.Op == "input" || f.Op == "resize" {
		q.WriterLease = lease
	}
	return q, q.Validate()
}

// Long-lived routes run before the ordinary request timeout. All reads, writes,
// authority checks and exchanges still carry finite deadlines.
func (h *Handler) terminalSocket(w http.ResponseWriter, r *http.Request) bool {
	parts, browser := terminalPath(r.URL.Path)
	browser = browser && len(parts) == 6 && parts[5] == "attach"
	node := r.URL.Path == "/v1/nodes/terminal-relay"
	if !browser && !node {
		return false
	}
	if h.terminalBroker == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery {
		failure(w, 400, "invalid_request")
		return true
	}
	protocol := terminalProtocol
	if node {
		protocol = "shapebox-node-terminal-v1"
	}
	protocols := []string{}
	for _, line := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, token := range strings.Split(line, ",") {
			protocols = append(protocols, strings.TrimSpace(token))
		}
	}
	if len(protocols) != 1 || protocols[0] != protocol {
		failure(w, 400, "invalid_subprotocol")
		return true
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(h.terminalContext, cancel)
	defer stop()
	if node {
		if !h.secure || r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || h.refusedNode(r.TLS.PeerCertificates[0]) {
			failure(w, 401, "node_identity_required")
			return true
		}
		leaf := r.TLS.PeerCertificates[0]
		if !h.admitNode(w, leaf) {
			return true
		}
		checkCtx, done := context.WithTimeout(ctx, 5*time.Second)
		nodeID, e := h.machines.ValidateTerminalNode(checkCtx, leaf)
		done()
		if e != nil {
			failure(w, 401, "node_identity_required")
			return true
		}
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			return true
		}
		defer c.CloseNow()
		h.terminalBroker.ServeNode(ctx, nodeID, c, func(ctx context.Context) error {
			id, e := h.machines.ValidateTerminalNode(ctx, leaf)
			if e == nil && id != nodeID {
				return errors.New("identity changed")
			}
			return e
		})
		return true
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
	authCtx, done := context.WithTimeout(ctx, 5*time.Second)
	p, e := h.service.Authenticate(authCtx, cookies[0].Value)
	if e == nil {
		if !h.admitPrincipal(w, r, cookies[0].Value, p.User.ID) {
			done()
			return true
		}
		_, e = h.machines.GetTerminal(authCtx, p, parts[0], parts[2], parts[4])
	} else if errors.Is(e, auth.ErrUnauthorized) {
		h.forgetSession(cookies[0].Value)
	}
	done()
	if e != nil {
		failure(w, 403, "terminal_denied")
		return true
	}
	release, scope, ok := h.terminalSlots.Acquire(p.User.ID, parts[0])
	if !ok {
		poolRefused(w, "terminal_capacity", scope)
		return true
	}
	defer release()
	c, sc, e := acceptBrowserStream(w, r, protocol)
	if e != nil {
		return true
	}
	defer c.CloseNow()
	c.SetReadLimit(8192)
	// Every exit after the upgrade sends one typed close (stream_close.go).
	// Shutdown sends its close before it cancels the stream's reads.
	reason := closeServerError
	defer func() { sc.close(shutdownOr(h.terminalContext, reason)) }()
	stop()
	stop = context.AfterFunc(h.terminalContext, func() { sc.close(closeServerShutdown); cancel() })
	defer stop()
	closeStop := context.AfterFunc(ctx, func() { sc.close(shutdownOr(h.terminalContext, closeServerError)) })
	defer closeStop()
	var first struct {
		Ticket string `json:"ticket"`
	}
	late := sc.closeAfter(5*time.Second, closeInvalidMessage)
	e = terminalRead(ctx, c, &first)
	late()
	if e != nil {
		reason = closeInvalidMessage
		return true
	}
	callCtx, done := context.WithTimeout(ctx, 5*time.Second)
	attachment, e := h.machines.ConsumeTerminalTicketFor(callCtx, p, parts[0], parts[2], parts[4], first.Ticket)
	first.Ticket = ""
	done()
	if e != nil {
		reason = streamRefusal(e)
		return true
	}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		h.machines.ReleaseTerminalAttachment(cleanup, p, parts[0], parts[2], attachment.TerminalID, attachment.ID)
	}()
	if attachment.TerminalID != parts[4] {
		reason = closeUnauthorized
		return true
	}
	reason = h.terminalAttached(ctx, c, sc, p, parts[0], parts[2], parts[4], attachment.ID)
	return true
}

// terminalCallFailure maps a failed PTY relay call to its close reason. Only
// the project's own calls waiting on the node beyond their bound are refused
// busy (4429 capacity; BRW-81). A call that found no free call slot within
// its bound closes node_timeout, as for a node that did not answer, so a node
// busy with other projects' calls is never attributed to them. Every other
// failure is node_unavailable.
func terminalCallFailure(e error) streamClose {
	if errors.Is(e, terminalrelay.ErrBusy) {
		return closeCapacity
	}
	return nodeCallFailure(e)
}

// terminalAttached returns the close reason for its own exit paths; the
// maintenance goroutine sends its reason itself before it cancels.
func (h *Handler) terminalAttached(ctx context.Context, c *websocket.Conn, sc *streamCloser, p auth.Principal, project, machine, id, attachment string) streamClose {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Keep lease and revocation work independent from a blocked browser read.
	maintenanceDone := make(chan struct{})
	go func() {
		defer close(maintenanceDone)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		ticks := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				check, done := context.WithTimeout(ctx, 4*time.Second)
				_, e := h.machines.AuthorizeTerminal(check, p, project, machine, id, attachment, "close")
				ticks++
				if e == nil && ticks%3 == 0 {
					_, e = h.machines.RenewTerminalAttachment(check, p, project, machine, id, attachment)
				}
				done()
				if e != nil {
					sc.close(streamRefusal(e))
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-maintenanceDone }()
	dispatched := false
	// callReason is the close reason of the last failed call.
	callReason := closeServerError
	call := func(q guestpty.Request) (guestpty.Result, error) {
		dispatched = false
		callCtx, done := context.WithTimeout(ctx, 8*time.Second)
		defer done()
		g, e := h.machines.AuthorizeTerminalRequest(callCtx, p, project, machine, id, attachment, q)
		if e != nil {
			callReason = streamRefusal(e)
			return guestpty.Result{}, e
		}
		dispatched = true
		response, e := h.terminalBroker.Call(callCtx, q.Identity.NodeID, terminalrelay.Request{Version: 1, PTY: &q, Grant: g})
		if e != nil {
			callReason = terminalCallFailure(e)
			if errors.Is(e, terminalrelay.ErrUnavailable) || errors.Is(e, terminalrelay.ErrBusy) {
				dispatched = false
			}
			return guestpty.Result{}, e
		}
		if response.PTY == nil || response.PTY.ValidateFor(q) != nil {
			callReason = closeNodeUnavailable
			return guestpty.Result{}, errors.New("invalid response")
		}
		if _, e = h.machines.AuthorizeTerminal(callCtx, p, project, machine, id, attachment, q.Op); e != nil {
			callReason = streamRefusal(e)
			return guestpty.Result{}, e
		}
		if q.Op == "input" && len(q.Data) > 0 && response.PTY.Status == "running" {
			if e = h.machines.RecordTerminalInput(callCtx, p, project, machine, id, q.Identity.MachineGeneration, q.Sequence); e != nil && !errors.Is(e, machines.ErrConflict) {
				callReason = streamRefusal(e)
				return guestpty.Result{}, e
			}
		}
		return *response.PTY, nil
	}
	check, done := context.WithTimeout(ctx, 5*time.Second)
	rec, e := h.machines.GetTerminal(check, p, project, machine, id)
	done()
	if e != nil {
		return streamRefusal(e)
	}
	uncertain := func() {
		if !dispatched {
			return
		}
		check, done := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
		defer done()
		updated, err := h.machines.RecordTerminalPhase(check, p, project, machine, id, rec.Phase, "uncertain", rec.Revision, nil)
		if err == nil {
			rec = updated
		}
	}
	q, e := rec.OpenRequest()
	if e != nil {
		return closeSessionUnavailable
	}
	result, e := call(q)
	if e != nil {
		uncertain()
		return callReason
	}
	if result.Status == "unknown" {
		uncertain()
		return closeSessionUnavailable
	}
	// A validated original-open proof can establish an ended guest session.
	// Transport and UNKNOWN outcomes above never authorize replacement.
	if result.Status == "closed" || result.Status == "exited" {
		// Publish before clearing the attachment: maintenance would otherwise
		// observe closed metadata and cancel this socket before the write.
		// A failed write leaves the original session eligible for explicit replay.
		result.WriterLease = ""
		if terminalWrite(ctx, c, result) != nil {
			return closeServerError
		}
		check, done = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_, _ = h.machines.CloseTerminal(check, p, project, machine, id)
		done()
		return closeSessionEnded
	}
	if result.Status != "running" || result.WriterLease == "" || result.NextSequence < 1 {
		return closeSessionUnavailable
	}
	if rec.Phase != "open" {
		check, done = context.WithTimeout(ctx, 5*time.Second)
		rec, e = h.machines.RecordTerminalPhase(check, p, project, machine, id, rec.Phase, "open", rec.Revision, &result)
		done()
		if e != nil {
			return streamRefusal(e)
		}
	}
	lease := result.WriterLease
	result.WriterLease = ""
	check, done = context.WithTimeout(ctx, 4*time.Second)
	_, e = h.machines.AuthorizeTerminal(check, p, project, machine, id, attachment, "open")
	done()
	if e != nil {
		return streamRefusal(e)
	}
	if terminalWrite(ctx, c, result) != nil {
		return closeServerError
	}
	for {
		// No read deadline: an expired read context would drop the socket
		// without a close frame, so the idle bound sends idle_timeout instead.
		idle := sc.closeAfter(60*time.Second, closeIdle)
		var frame terminalFrame
		e = terminalRead(ctx, c, &frame)
		idle()
		if e != nil {
			return closeInvalidMessage
		}
		q, e = frame.request(rec, lease)
		if e != nil {
			return closeInvalidMessage
		}
		result, e = call(q)
		if e != nil {
			uncertain()
			return callReason
		}
		if result.Status == "unknown" {
			uncertain()
			result.WriterLease = ""
			terminalWrite(ctx, c, result)
			return closeSessionUnavailable
		}
		if frame.Op == "open" {
			if result.WriterLease == "" {
				return closeSessionUnavailable
			}
			lease = result.WriterLease
		}
		result.WriterLease = ""
		if terminalWrite(ctx, c, result) != nil {
			return closeServerError
		}
		// Retained output must drain before an observed natural end closes
		// metadata and releases its live-session quota.
		// A rejected close (for example after agent loss) is not end proof.
		ended := result.Status == "closed" || result.Status == "exited"
		if ended && (frame.Op == "close" || frame.Op == "read" && len(result.Data) == 0) {
			check, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			h.machines.CloseTerminal(check, p, project, machine, id)
			done()
			return closeSessionEnded
		}
	}
}
