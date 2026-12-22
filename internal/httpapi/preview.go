package httpapi

import (
	"context"
	"crypto/x509"
	"errors"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"net/http"
	"strings"
	"time"
)

func EnablePreviewRelay(handler http.Handler, b *previewrelay.Broker, ctx context.Context, policy *previeworigin.Policy) error {
	return enablePreviewRelay(handler, b, ctx, policy, nil)
}

// EnableCustomerPreviewRelay binds one reviewed assignment before serving.
// A missing customer must never select the shared preview store.
func EnableCustomerPreviewRelay(handler http.Handler, b *previewrelay.Broker, ctx context.Context, policy *previeworigin.Policy, customer *machines.CustomerPreview) error {
	if customer == nil {
		return errors.New("customer preview assignment required")
	}
	return enablePreviewRelay(handler, b, ctx, policy, customer)
}

func enablePreviewRelay(handler http.Handler, b *previewrelay.Broker, ctx context.Context, policy *previeworigin.Policy, customer *machines.CustomerPreview) error {
	h, ok := handler.(*Handler)
	if !ok || h == nil || b == nil || ctx == nil || ctx.Err() != nil || policy == nil || h.machines == nil || !h.secure || policy.BaseOrigin() == "" || policy.DashboardOrigin() != h.origin {
		return errors.New("preview requires TLS stores and matching policy")
	}
	if h.previewBroker != nil || h.previewPolicy != nil || h.customerPreview != nil {
		return errors.New("preview relay already configured")
	}
	pinned := *policy
	if customer != nil && (!customer.UsesStore(h.machines) || !customer.MatchesPolicy(pinned)) {
		return errors.New("customer preview requires matching store and origin policy")
	}
	h.previewBroker = b
	h.previewContext = ctx
	h.previewPolicy = &pinned
	h.customerPreview = customer
	h.previewControlSlots = make(chan struct{}, relayControlCapacity)
	h.previewDataSlots = make(chan struct{}, previewrelay.DataCapacity)
	h.previewManagementSlots = streamlimit.New(previewManagementCapacity, h.shares)
	h.startNodeRevocations(ctx)
	return nil
}

// Keep startup bindings immutable. A stopped customer relay must not
// expose management or node routes, or fall back to the shared store.
func (h *Handler) previewEnabled() bool {
	return h.previewBroker != nil && (h.customerPreview == nil ||
		h.previewContext != nil && h.previewContext.Err() == nil)
}

func previewPath(path string) ([]string, bool) {
	p := strings.Split(strings.TrimPrefix(path, "/v1/projects/"), "/")
	return p, strings.HasPrefix(path, "/v1/projects/") && len(p) >= 4 && len(p) <= 6 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "previews"
}

type previewManagement interface {
	GetPreview(context.Context, auth.Principal, string, string, string) (machines.PreviewRoute, error)
	PreviewDiscovery(context.Context, auth.Principal, string, string, string) (guestpreview.Discovery, executiongrant.Grant, error)
	CompletePreviewDiscovery(context.Context, *x509.Certificate, guestpreview.DiscoveryResult) (machines.PreviewRoute, error)
	IssuePreviewTicket(context.Context, auth.Principal, string, string, string) (machines.PreviewTicket, error)
	RevokePreview(context.Context, auth.Principal, string, string, string) (machines.PreviewRoute, error)
}

func (h *Handler) previewDiscover(ctx context.Context, management previewManagement, p auth.Principal, project, machine string, rec machines.PreviewRoute) (machines.PreviewRoute, error) {
	if rec.Result != nil {
		return rec, nil
	}
	d, g, e := management.PreviewDiscovery(ctx, p, project, machine, rec.ID)
	if e != nil {
		return rec, e
	}
	response, leaf, e := h.previewBroker.Call(ctx, d.NodeID, previewrelay.Request{Discovery: &d, Grant: g})
	if noderelay.Transient(e) {
		return rec, e
	}
	if e != nil || response.Discovery == nil {
		return rec, errPreviewUnavailable
	}
	return management.CompletePreviewDiscovery(ctx, leaf, *response.Discovery)
}

var errPreviewUnavailable = errors.New("preview unavailable")

func (h *Handler) previewRequest(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	parts, ok := previewPath(r.URL.Path)
	if !ok {
		return false
	}
	if !h.previewEnabled() {
		failure(w, 404, "not_found")
		return true
	}
	// Management requests are short and the project path segment is authorized
	// only later, inside the store. Keying the project share by that unverified
	// segment would let any authenticated user drain a foreign project's share,
	// so this pool applies the global and per-user bounds only.
	release, scope, ok := h.previewManagementSlots.Acquire(p.User.ID, "user:"+p.User.ID)
	if !ok {
		poolRefused(w, "preview_capacity", scope)
		return true
	}
	defer release()
	var management previewManagement = h.machines
	if h.customerPreview != nil {
		if !h.customerPreview.UsesStore(h.machines) || h.previewPolicy == nil || !h.customerPreview.MatchesPolicy(*h.previewPolicy) {
			failure(w, 503, "preview_unavailable")
			return true
		}
		// Keep request credentials and cancellation, and bound database and
		// relay work by the customer publication even for a slow upload.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stop := context.AfterFunc(h.previewContext, cancel)
		defer stop()
		if end, ok := h.previewContext.Deadline(); ok {
			bounded, finish := context.WithDeadline(ctx, end)
			defer finish()
			ctx = bounded
		}
		r = r.WithContext(ctx)
		management = h.customerPreview
	}
	project, machine := parts[0], parts[2]
	if len(parts) == 4 && r.Method == http.MethodPost {
		var in struct {
			Key  string `json:"key"`
			Port uint16 `json:"port"`
		}
		if !decode(w, r, &in) {
			return true
		}
		if !h.previewEnabled() {
			failure(w, 404, "not_found")
			return true
		}
		var wake machines.WakeResult
		var rec machines.PreviewRoute
		var replay bool
		var e error
		if h.customerPreview != nil {
			started, err := h.customerPreview.Start(r.Context(), p, project, machine, in.Key, in.Port)
			wake, rec, replay, e = started.Wake, started.Route, started.Replay, err
		} else {
			host, err := h.previewPolicy.RouteHost(project, machine, in.Key)
			if err != nil || in.Port == 0 {
				failure(w, 400, "invalid_request")
				return true
			}
			wake, e = h.machines.Wake(r.Context(), p, project, machine)
			if e == nil && wake.Status == "running" {
				rec, replay, e = h.machines.CreatePreview(r.Context(), p, project, machine, in.Key, in.Port, host)
			}
		}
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
		rec, e = h.previewDiscover(r.Context(), management, p, project, machine, rec)
		if e != nil {
			if noderelay.Transient(e) {
				noderelay.WriteTransient(w, e)
			} else if errors.Is(e, errPreviewUnavailable) {
				failure(w, 503, "preview_unavailable")
			} else {
				machineError(w, e)
			}
		} else {
			origin, err := h.previewPolicy.OriginForHost(rec.ExpectedHost)
			if err != nil {
				failure(w, 503, "preview_unavailable")
				return true
			}
			writeJSON(w, 202, map[string]any{"preview": rec, "origin": origin, "replayed": replay})
		}
		return true
	}
	if len(parts) == 5 && r.Method == http.MethodGet {
		rec, e := management.GetPreview(r.Context(), p, project, machine, parts[4])
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, rec)
		}
		return true
	}
	if len(parts) == 6 && r.Method == http.MethodPost {
		var in struct{}
		if !decode(w, r, &in) {
			return true
		}
		if !h.previewEnabled() {
			failure(w, 404, "not_found")
			return true
		}
		switch parts[5] {
		case "revoke":
			rec, e := management.RevokePreview(r.Context(), p, project, machine, parts[4])
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, rec)
			}
			return true
		case "bootstrap-tickets":
			rec, e := management.GetPreview(r.Context(), p, project, machine, parts[4])
			if e == nil {
				rec, e = h.previewDiscover(r.Context(), management, p, project, machine, rec)
			}
			if e != nil {
				if noderelay.Transient(e) {
					noderelay.WriteTransient(w, e)
				} else if errors.Is(e, errPreviewUnavailable) {
					failure(w, 503, "preview_unavailable")
				} else {
					machineError(w, e)
				}
				return true
			}
			ticket, e := management.IssuePreviewTicket(r.Context(), p, project, machine, rec.ID)
			if e != nil {
				machineError(w, e)
			} else {
				origin, err := h.previewPolicy.OriginForHost(ticket.ExpectedHost)
				if err != nil {
					failure(w, 503, "preview_unavailable")
					return true
				}
				writeJSON(w, 201, map[string]any{"ticket": ticket.Token, "origin": origin, "bootstrap_url": origin + "/_agents/bootstrap", "expires_at": ticket.ExpiresAt})
			}
			return true
		}
	}
	failure(w, 405, "method_not_allowed")
	return true
}
func (h *Handler) previewSocket(w http.ResponseWriter, r *http.Request) bool {
	node := r.URL.Path == "/v1/nodes/preview-relay"
	data := r.URL.Path == "/v1/nodes/preview-data"
	if !node && !data {
		return false
	}
	if !h.previewEnabled() {
		failure(w, 404, "not_found")
		return true
	}
	protocol := previewrelay.ControlProtocol
	if data {
		protocol = previewrelay.DataProtocol
	}
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || !desktopSubprotocol(r, protocol) {
		failure(w, 400, "invalid_request")
		return true
	}
	if !h.secure || r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || h.refusedNode(r.TLS.PeerCertificates[0]) {
		failure(w, 401, "node_identity_required")
		return true
	}
	if !h.admitNode(w, r.TLS.PeerCertificates[0]) {
		return true
	}
	pool, slots := "preview-control", h.previewControlSlots
	if data {
		pool, slots = "preview-data", h.previewDataSlots
	}
	release, ok := h.acquireRelay(w, pool, "preview_capacity", slots, r.TLS.PeerCertificates[0])
	if !ok {
		return true
	}
	defer release()
	ctx, cancel := context.WithCancel(h.previewContext)
	defer cancel()
	stop := context.AfterFunc(r.Context(), cancel)
	defer stop()
	leaf := r.TLS.PeerCertificates[0]
	check, end := context.WithTimeout(ctx, 4*time.Second)
	nodeID, e := h.machines.ValidateTerminalNode(check, leaf)
	end()
	if e != nil {
		failure(w, 401, "node_identity_required")
		return true
	}
	c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return true
	}
	defer c.CloseNow()
	validate := func(ctx context.Context) error {
		id, e := h.machines.ValidateTerminalNode(ctx, leaf)
		if e == nil && id != nodeID {
			return errPreviewUnavailable
		}
		return e
	}
	if node {
		h.previewBroker.ServeNode(ctx, nodeID, leaf, c, validate)
		return true
	}
	first, end := context.WithTimeout(ctx, 5*time.Second)
	var hello previewrelay.DataHello
	e = previewrelay.ReadJSON(first, c, &hello)
	end()
	if e != nil {
		return true
	}
	entry, e := h.previewBroker.Consume(nodeID, hello)
	if e != nil {
		return true
	}
	ack, end := context.WithTimeout(ctx, 5*time.Second)
	e = previewrelay.WriteJSON(ack, c, previewrelay.DataAck{Ready: true, Nonce: hello.Nonce, AttachmentID: hello.AttachmentID, RequestSHA256: hello.RequestSHA256})
	end()
	if e != nil {
		return true
	}
	stream := previewrelay.Stream(entry.Context, c)
	defer stream.Close()
	if entry.Deliver(stream) != nil {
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
