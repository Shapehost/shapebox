package httpapi

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/filestreamrelay"
	fs "github.com/ccycv/agents-cloud/internal/guestfilestream"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/noderelay"
	"github.com/ccycv/agents-cloud/internal/streamlimit"
	"github.com/coder/websocket"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

func EnableFileStreamRelay(handler http.Handler, b *filestreamrelay.Broker, ctx context.Context) error {
	h, ok := handler.(*Handler)
	if !ok || h.machines == nil || !h.secure || b == nil || ctx == nil {
		return errors.New("file stream requires authenticated TLS runtime")
	}
	h.fileStreamBroker = b
	h.fileStreamContext = ctx
	h.fileStreamSlots = streamlimit.New(fileStreamCapacity, h.shares)
	h.fileStreamDataSlots = make(chan struct{}, relayDataCapacity)
	h.fileStreamControlSlots = make(chan struct{}, relayControlCapacity)
	h.startNodeRevocations(ctx)
	go h.fileStreamCleanup(ctx)
	return nil
}
func fileStreamPath(path string) ([]string, bool) {
	p := strings.Split(strings.TrimPrefix(path, "/v1/projects/"), "/")
	return p, strings.HasPrefix(path, "/v1/projects/") && len(p) >= 4 && len(p) <= 6 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "file-transfers"
}
func (h *Handler) fileStreamRequest(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	parts, ok := fileStreamPath(r.URL.Path)
	if !ok {
		return false
	}
	if h.fileStreamBroker == nil {
		failure(w, 404, "not_found")
		return true
	}
	project, machine := parts[0], parts[2]
	w.Header().Set("Cache-Control", "no-store")
	if len(parts) == 4 && r.Method == http.MethodPost {
		var in struct {
			Key string `json:"key"`
			machines.FileTransferInput
		}
		if !decode(w, r, &in) {
			return true
		}
		record, replay, e := h.machines.CreateFileTransfer(r.Context(), p, project, machine, in.Key, in.FileTransferInput)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 202, map[string]any{"transfer": record, "replayed": replay})
		}
		return true
	}
	if len(parts) < 5 || parts[4] == "" {
		failure(w, 405, "method_not_allowed")
		return true
	}
	id := parts[4]
	if len(parts) == 5 && r.Method == http.MethodGet {
		v, e := h.machines.GetFileTransfer(r.Context(), p, project, machine, id)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, v)
		}
		return true
	}
	if len(parts) != 6 || r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	var in struct{}
	if !decode(w, r, &in) {
		return true
	}
	if parts[5] == "tickets" {
		ticket, e := h.machines.IssueFileTransferTicket(r.Context(), p, project, machine, id)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 201, ticket)
		}
		return true
	}
	record, e := h.machines.GetFileTransfer(r.Context(), p, project, machine, id)
	if e != nil {
		machineError(w, e)
		return true
	}
	action := parts[5]
	if action != "prepare" && action != "commit" && action != "release" {
		failure(w, 404, "not_found")
		return true
	}
	if action == "release" {
		record, e = h.machines.ReleaseFileTransfer(r.Context(), p, project, machine, id)
		if e != nil {
			machineError(w, e)
			return true
		}
		if record.Command == nil || record.Phase == "released" || record.Phase == "committed" || record.Phase == "canceled" {
			writeJSON(w, 200, record)
			return true
		}
	}
	if action == "prepare" && record.Command == nil {
		d, g, e := h.machines.FileTransferDiscovery(r.Context(), p, project, machine, id)
		if e != nil {
			machineError(w, e)
			return true
		}
		reply, leaf, e := h.fileStreamBroker.Call(r.Context(), d.NodeID, filestreamrelay.Request{Discovery: &d, Grant: g})
		if noderelay.Transient(e) {
			noderelay.WriteTransient(w, e)
			return true
		}
		if e != nil || reply.Discovery == nil {
			failure(w, 503, "file_stream_unavailable")
			return true
		}
		record, e = h.machines.CompleteFileTransferDiscovery(r.Context(), leaf, *reply.Discovery)
		if e != nil {
			machineError(w, e)
			return true
		}
	}
	// Lookup recovers an acknowledged guest stage without retransmitting bytes.
	if action == "prepare" && (record.Phase == "allocated" || record.Phase == "prepared") {
		recovered, x := h.fileStreamControl(r.Context(), p, project, machine, id, "lookup")
		if noderelay.Transient(x) {
			noderelay.WriteTransient(w, x)
			return true
		}
		if x == nil && recovered.Descriptor != nil {
			record = recovered
			if record.Phase == "prepared" || record.Phase == "committed" {
				writeJSON(w, 200, record)
				return true
			}
		}
	}
	if action == "commit" && publishRefused(record) {
		// A repeated commit of a refused publish gets the same typed answer.
		writePublishRefused(w, record)
		return true
	}
	record, e = h.fileStreamControl(r.Context(), p, project, machine, id, action)
	if e == nil && action == "commit" && publishRefused(record) {
		writePublishRefused(w, record)
		return true
	}
	if noderelay.Transient(e) {
		// Prepare (lookup, then prepare) is safe to repeat for the same
		// transfer. Commit and release keep the conflict answer: their callers
		// inspect status before any retry.
		if action == "prepare" {
			noderelay.WriteTransient(w, e)
			return true
		}
		e = machines.ErrConflict
	}
	if e != nil {
		machineError(w, e)
	} else {
		writeJSON(w, 200, record)
	}
	return true
}

// publishRefused reports a PUT the guest released because its publish was
// definitively refused (BRW-83), for example because the name already exists
// in the workspace. Nothing was published and the guest staging is freed.
func publishRefused(record machines.FileTransfer) bool {
	return record.Phase == "released" && record.Receipt != nil && record.Receipt.Failure != ""
}

// writePublishRefused answers a refused commit with a typed conflict (reason
// "target_exists") and the released transfer.
func writePublishRefused(w http.ResponseWriter, record machines.FileTransfer) {
	writeJSON(w, 409, map[string]any{"error": "conflict", "reason": record.Receipt.Failure, "transfer": record})
}
func (h *Handler) fileStreamControl(ctx context.Context, p auth.Principal, project, machine, id, action string) (machines.FileTransfer, error) {
	r, g, e := h.machines.AuthorizeFileTransfer(ctx, p, project, machine, id, filestreamrelay.Scope(action), "")
	if e != nil {
		return r, e
	}
	var d *fs.Descriptor
	if action == "commit" {
		d = r.Descriptor
	}
	o := filestreamrelay.Operation{Action: action, Command: *r.Command, Descriptor: d}
	reply, leaf, e := h.fileStreamBroker.Call(ctx, r.Command.NodeID, fileStreamControlRequest(r, o, g))
	if noderelay.Transient(e) {
		return r, e
	}
	if e != nil || reply.Status == nil {
		return r, machines.ErrConflict
	}
	return h.machines.CompleteFileTransferStatus(ctx, leaf, filestreamrelay.Scope(action), *reply.Status)
}
func (h *Handler) fileStreamSocket(w http.ResponseWriter, r *http.Request) bool {
	parts, browser := fileStreamPath(r.URL.Path)
	browser = browser && len(parts) == 6 && parts[5] == "stream"
	node := r.URL.Path == "/v1/nodes/file-stream-relay"
	data := r.URL.Path == "/v1/nodes/file-stream-data"
	if !browser && !node && !data {
		return false
	}
	if h.fileStreamBroker == nil {
		failure(w, 404, "not_found")
		return true
	}
	protocol := filestreamrelay.BrowserProtocol
	if node {
		protocol = filestreamrelay.ControlProtocol
	}
	if data {
		protocol = filestreamrelay.DataProtocol
	}
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || !desktopSubprotocol(r, protocol) {
		failure(w, 400, "invalid_request")
		return true
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(h.fileStreamContext, cancel)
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
		// separate from browser slots. The codes predate the file-stream relay
		// and are kept for node agent compatibility.
		pool, code, slots := "file-stream-control", "desktop_control_capacity", h.fileStreamControlSlots
		if data {
			pool, code, slots = "file-stream-data", "desktop_data_capacity", h.fileStreamDataSlots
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
			h.fileStreamBroker.ServeNode(ctx, nodeID, leaf, c, validate)
			return true
		}
		first, end := context.WithTimeout(ctx, 5*time.Second)
		var hello filestreamrelay.DataHello
		e = filestreamrelay.ReadJSON(first, c, &hello)
		end()
		if e != nil {
			return true
		}
		entry, e := h.fileStreamBroker.Consume(nodeID, hello)
		if e != nil {
			return true
		}
		ack, end := context.WithTimeout(ctx, 5*time.Second)
		e = filestreamrelay.WriteJSON(ack, c, struct {
			Ready bool `json:"ready"`
		}{true})
		end()
		if e != nil {
			return true
		}
		stream := filestreamrelay.Stream(entry.Context, c)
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
		_, e = h.machines.GetFileTransfer(check, p, parts[0], parts[2], parts[4])
	} else if errors.Is(e, auth.ErrUnauthorized) {
		h.forgetSession(cookies[0].Value)
	}
	end()
	if e != nil {
		failure(w, 403, "file_transfer_denied")
		return true
	}
	release, scope, ok := h.fileStreamSlots.Acquire(p.User.ID, parts[0])
	if !ok {
		poolRefused(w, "file_stream_capacity", scope)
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
	defer func() { sc.close(shutdownOr(h.fileStreamContext, reason)) }()
	stop()
	stop = context.AfterFunc(h.fileStreamContext, func() { sc.close(closeServerShutdown); cancel() })
	defer stop()
	closeStop := context.AfterFunc(ctx, func() { sc.close(shutdownOr(h.fileStreamContext, closeServerError)) })
	defer closeStop()
	var hello struct {
		Ticket string `json:"ticket"`
	}
	late := sc.closeAfter(5*time.Second, closeInvalidMessage)
	e = filestreamrelay.ReadJSON(ctx, c, &hello)
	late()
	if e != nil {
		reason = closeInvalidMessage
		return true
	}
	check, end = context.WithTimeout(ctx, 5*time.Second)
	record, attachment, e := h.machines.ConsumeFileTransferTicket(check, p, parts[0], parts[2], parts[4], hello.Ticket)
	hello.Ticket = ""
	end()
	if e != nil {
		reason = streamRefusal(e)
		return true
	}
	defer func() {
		x, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		h.machines.EndFileTransferAttachment(x, record.ID, attachment)
	}()
	reason = h.fileStreamAttached(ctx, c, sc, p, record, attachment)
	return true
}
func transferPayload(ctx context.Context, destination, source net.Conn, d fs.Descriptor) error {
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		reader.CloseWithError(ctx.Err())
		writer.CloseWithError(ctx.Err())
		source.Close()
		destination.Close()
	})
	defer stop()
	go func() { e := fs.ReceivePayload(writer, source, d); writer.CloseWithError(e); done <- e }()
	e := fs.SendPayload(destination, reader, d)
	reader.CloseWithError(e)
	if e != nil {
		source.Close()
	}
	other := <-done
	if e != nil {
		return e
	}
	return other
}

// fileStreamAttached returns the close reason for its own exit paths; the
// renewal goroutine sends its reason itself before it cancels.
func (h *Handler) fileStreamAttached(parent context.Context, browser *websocket.Conn, sc *streamCloser, p auth.Principal, r machines.FileTransfer, attachment string) (reason streamClose) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	action := "read"
	if r.Input.Action == "put" {
		action = "write"
	}
	scope := filestreamrelay.Scope(action)
	project, machine := r.Discovery.ProjectID, r.Discovery.MachineID
	r, g, e := h.machines.AuthorizeFileTransfer(ctx, p, project, machine, r.ID, scope, attachment)
	if e != nil {
		return streamRefusal(e)
	}
	if r.Command == nil || r.Descriptor == nil {
		return closeSessionUnavailable
	}
	o := filestreamrelay.Operation{Action: action, Command: *r.Command, Descriptor: r.Descriptor}
	nonce, data, cleanup, e := h.fileStreamBroker.Prepare(ctx, r.Command.NodeID, r.ID, g.Payload.CommandSHA256)
	if e != nil {
		return closeNodeUnavailable
	}
	defer cleanup()
	_, leaf, e := h.fileStreamBroker.Call(ctx, r.Command.NodeID, filestreamrelay.Request{Open: &o, Grant: g, Nonce: nonce})
	if e != nil {
		return nodeOpenRefusal(e, filestreamrelay.ErrCapacity)
	}
	defer func() {
		x, end := context.WithTimeout(context.Background(), 3*time.Second)
		defer end()
		h.fileStreamBroker.Call(x, r.Command.NodeID, filestreamrelay.Request{Close: r.ID})
	}()
	var server net.Conn
	select {
	case server = <-data.Ready:
	case <-ctx.Done():
		return shutdownOr(h.fileStreamContext, closeServerError)
	case <-time.After(8 * time.Second):
		return closeNodeUnavailable
	}
	defer server.Close()
	// transferPayload closes the browser side itself on failure; closingConn
	// sends relay_ended first unless another reason was already sent.
	var client net.Conn = closingConn{Conn: filestreamrelay.Stream(ctx, browser), closer: sc, fallback: closeRelayEnded}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { server.Close(); client.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				check, end := context.WithTimeout(ctx, 4*time.Second)
				_, grant, err := h.machines.AuthorizeFileTransfer(check, p, project, machine, r.ID, scope, attachment)
				refusal := streamRefusal(err)
				if err == nil {
					_, _, err = h.fileStreamBroker.Call(check, r.Command.NodeID, filestreamrelay.Request{Renew: &o, Grant: grant})
					refusal = nodeCallFailure(err)
				}
				end()
				if err != nil {
					// Cut the guest side at once, then send the reason
					// (see desktopAttached).
					sc.prefer(refusal)
					server.Close()
					sc.close(refusal)
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-done }()
	// Registered last so it runs first: the returned reason is sent before
	// cancellation closes the browser side with relay_ended.
	defer func() { sc.close(reason) }()
	if action == "write" {
		e = transferPayload(ctx, server, client, *r.Descriptor)
	} else {
		e = transferPayload(ctx, client, server, *r.Descriptor)
	}
	if e != nil {
		return closeRelayEnded
	}
	var status fs.Status
	if fs.ReadMetadata(server, &status) != nil || !status.ValidFor(*r.Command) {
		return closeNodeUnavailable
	}
	if _, e = h.machines.CompleteFileTransferStatus(ctx, leaf, scope, status); e != nil {
		return streamRefusal(e)
	}
	if fs.WriteMetadata(client, status) != nil {
		return closeServerError
	}
	return closeSessionEnded
}

func (h *Handler) fileStreamCleanup(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run, end := context.WithTimeout(ctx, 28*time.Second)
			r, g, e := h.machines.FileTransferCleanup(run)
			if e == nil && r.Command != nil {
				o := filestreamrelay.Operation{Action: "release", Command: *r.Command}
				reply, leaf, e := h.fileStreamBroker.Call(run, r.Command.NodeID, fileStreamControlRequest(r, o, g))
				if e == nil && reply.Status != nil {
					h.machines.CompleteFileTransferStatus(run, leaf, filestreamrelay.Scope("release"), *reply.Status)
				}
			}
			end()
		}
	}
}

func fileStreamControlRequest(r machines.FileTransfer, o filestreamrelay.Operation, g executiongrant.Grant) filestreamrelay.Request {
	if r.WarmCleanup != nil {
		return filestreamrelay.Request{WarmCleanup: &filestreamrelay.WarmOperation{Action: o.Action, Cleanup: *r.WarmCleanup}, Grant: g}
	}
	return filestreamrelay.Request{Operation: &o, Grant: g}
}
