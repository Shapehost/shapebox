package httpapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type upgradeSettlementCheck struct {
	budget  time.Duration
	confirm func(context.Context, *x509.Certificate, enrollment.Node, int64, []byte) (upgradegrant.SettlementAck, error)
}

// EnableUpgradeSettlementReadback pins one installation before serving on
// the final TLS handler. The caller must independently verify the node,
// installation receipt and execution public key. An HTTP request cannot
// select or replace these pins. This never arms a first report reviewer.
func EnableUpgradeSettlementReadback(handler http.Handler, node, install, publicKey string) error {
	h, ok := handler.(*Handler)
	if !ok || h == nil || !h.secure || h.service == nil || !h.machines.SharesDatabase(h.service.Database()) ||
		!h.enrollment.SharesDatabase(h.service.Database()) {
		return machines.ErrInvalid
	}
	reader, err := h.machines.NewUpgradeSettlementReader(node, install, publicKey)
	if err != nil {
		return err
	}
	return h.registerUpgradeSettlement(node, upgradeSettlementCheck{time.Second, reader.Confirm})
}

func (h *Handler) registerUpgradeSettlement(node string, check upgradeSettlementCheck) error {
	if check.budget <= 0 || check.budget > 8*time.Second || check.confirm == nil {
		return machines.ErrInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.upgradeSettlements[node]; exists {
		return machines.ErrConflict
	}
	if h.upgradeSettlements == nil {
		h.upgradeSettlements = make(map[string]upgradeSettlementCheck)
	}
	h.upgradeSettlements[node] = check
	return nil
}

// Machine endpoints accept no browser session identity. Redemption uses a one-use
// ticket; heartbeats require a verified TLS client certificate and current DB state.
func (h *Handler) machineRequest(w http.ResponseWriter, r *http.Request) {
	if h.enrollment == nil || !h.secure {
		failure(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		failure(w, 415, "json_required")
		return
	}
	if r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" {
		failure(w, 403, "machine_credentials_required")
		return
	}
	if r.URL.Path == "/v1/node-enrollments/redeem" || r.URL.Path == "/v1/node-certificate-recoveries/redeem" {
		if !h.redeem.admitClient(r) {
			throttled(w)
			return
		}
		if !h.admitSharedCredential(w, r, sharedAddress(h.sharedClasses.redeem, r)) {
			return
		}
		var input struct {
			Token string `json:"token"`
			CSR   string `json:"csr_pem"`
		}
		if !decode(w, r, &input) {
			return
		}
		var identity enrollment.Identity
		var err error
		if r.URL.Path == "/v1/node-certificate-recoveries/redeem" {
			identity, err = h.enrollment.RedeemCertificateRecovery(r.Context(), input.Token, []byte(input.CSR))
		} else {
			identity, err = h.enrollment.Redeem(r.Context(), input.Token, []byte(input.CSR))
		}
		if err != nil {
			nodeError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"node_id": identity.NodeID, "pool": identity.Pool, "certificate_pem": string(identity.CertificatePEM), "ca_pem": string(identity.CAPEM), "expires_at": identity.ExpiresAt})
		return
	}
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		failure(w, 401, "node_identity_required")
		return
	}
	if !h.admitNode(w, r.TLS.PeerCertificates[0]) {
		return
	}

	if h.nodeRebootRequest(w, r) || h.nodeCheckpointRequest(w, r) || h.nodePublicationRequest(w, r) || h.nodeSnapshotRequest(w, r) || h.nodeFileRequest(w, r) || h.nodeExecRequest(w, r) || h.nodeExecJobRequest(w, r) {
		return
	}

	if h.qualificationProvenanceRequest(w, r) {
		return
	}
	if r.URL.Path == "/v1/nodes/commands/lifecycle-priority" {
		if h.machines == nil {
			failure(w, 404, "not_found")
			return
		}
		var input struct {
			After string `json:"after"`
		}
		if !decode(w, r, &input) {
			return
		}
		ids, e := h.machines.LifecyclePriority(r.Context(), r.TLS.PeerCertificates[0], input.After)
		if e != nil {
			machineError(w, e)
			return
		}
		writeJSON(w, 200, map[string]any{"operation_ids": ids})
		return
	}
	if r.URL.Path == "/v1/nodes/commands/desired" || r.URL.Path == "/v1/nodes/commands/authorize-stop" || r.URL.Path == "/v1/nodes/commands/stopped" {
		if h.machines == nil {
			failure(w, 404, "not_found")
			return
		}
		if r.URL.Path == "/v1/nodes/commands/stopped" {
			var input machines.StopResult
			if !decode(w, r, &input) {
				return
			}
			receipt, replayed, e := h.machines.CompleteStop(r.Context(), r.TLS.PeerCertificates[0], input)
			if e != nil {
				machineError(w, e)
				return
			}
			writeJSON(w, 200, map[string]any{"receipt": receipt, "replayed": replayed})
			return
		}
		var input struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decode(w, r, &input) {
			return
		}
		if r.URL.Path == "/v1/nodes/commands/desired" {
			result, e := h.machines.Desired(r.Context(), r.TLS.PeerCertificates[0], input.OperationID, input.CommandSHA256)
			if e != nil {
				machineError(w, e)
				return
			}
			writeJSON(w, 200, result)
			return
		}
		result, e := h.machines.AuthorizeStop(r.Context(), r.TLS.PeerCertificates[0], input.OperationID, input.CommandSHA256)
		if e != nil {
			machineError(w, e)
			return
		}
		writeJSON(w, 200, result)
		return
	}

	if r.URL.Path == "/v1/nodes/commands/authorize-delete" || r.URL.Path == "/v1/nodes/commands/deleted" {
		if h.machines == nil {
			failure(w, 404, "not_found")
			return
		}
		if r.URL.Path == "/v1/nodes/commands/authorize-delete" {
			var input struct {
				OperationID   string `json:"operation_id"`
				CommandSHA256 string `json:"command_sha256"`
			}
			if !decode(w, r, &input) {
				return
			}
			grant, e := h.machines.AuthorizeDelete(r.Context(), r.TLS.PeerCertificates[0], input.OperationID, input.CommandSHA256)
			if e != nil {
				machineError(w, e)
				return
			}
			writeJSON(w, 200, grant)
			return
		}
		var input struct {
			Receipt hostruntime.DeleteReceipt `json:"receipt"`
		}
		if !decode(w, r, &input) {
			return
		}
		receipt, replayed, e := h.machines.CompleteDelete(r.Context(), r.TLS.PeerCertificates[0], input.Receipt)
		if e != nil {
			machineError(w, e)
			return
		}
		writeJSON(w, 200, map[string]any{"receipt": receipt, "replayed": replayed})
		return
	}
	if r.URL.Path == "/v1/nodes/commands/observe" {
		if h.machines == nil {
			failure(w, 404, "not_found")
			return
		}
		var input machines.RuntimeObservation
		if !decode(w, r, &input) {
			return
		}
		receipt, replayed, err := h.machines.ObserveRuntime(r.Context(), r.TLS.PeerCertificates[0], input)
		if err != nil {
			machineError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"receipt": receipt, "replayed": replayed})
		return
	}
	if r.URL.Path == "/v1/nodes/commands/vmm-exit" {
		// INS-40: the helper's typed exit class of the node's own machine's
		// dead VMM. Recorded only; the answer carries no machine state, and
		// nothing is restarted or released.
		if h.machines == nil {
			failure(w, 404, "not_found")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		var input machines.VMMExitReport
		if !decode(w, r, &input) {
			return
		}
		replayed, err := h.machines.RecordVMMExit(r.Context(), r.TLS.PeerCertificates[0], input)
		if err != nil {
			machineError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"recorded": true, "replayed": replayed})
		return
	}
	if r.URL.Path == "/v1/nodes/commands/next" || r.URL.Path == "/v1/nodes/commands/ack" || r.URL.Path == "/v1/nodes/commands/authorize-start" {
		if h.machines == nil {
			failure(w, 404, "not_found")
			return
		}
		if r.URL.Path == "/v1/nodes/commands/next" {
			var input struct{}
			if !decode(w, r, &input) {
				return
			}
			command, err := h.machines.NextCommand(r.Context(), r.TLS.PeerCertificates[0])
			if err != nil {
				machineError(w, err)
				return
			}
			writeJSON(w, 200, map[string]any{"command": command})
			return
		}
		var input struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decode(w, r, &input) {
			return
		}
		if r.URL.Path == "/v1/nodes/commands/authorize-start" {
			grant, err := h.machines.AuthorizeStart(r.Context(), r.TLS.PeerCertificates[0], input.OperationID, input.CommandSHA256)
			if err != nil {
				machineError(w, err)
				return
			}
			writeJSON(w, 200, grant)
			return
		}
		receipt, err := h.machines.AckCommand(r.Context(), r.TLS.PeerCertificates[0], input.OperationID, input.CommandSHA256)
		if err != nil {
			machineError(w, err)
			return
		}
		writeJSON(w, 200, receipt)
		return
	}
	if r.URL.Path == "/v1/nodes/qualification/status" {
		var input struct {
			Key string `json:"key"`
		}
		if !decode(w, r, &input) {
			return
		}
		result, err := h.enrollment.QualificationStatus(r.Context(), r.TLS.PeerCertificates[0], input.Key)
		if err != nil {
			nodeError(w, err)
			return
		}
		writeJSON(w, 200, result)
		return
	}
	if r.URL.Path == "/v1/nodes/qualification/retire" {
		var input enrollment.QualificationRetirement
		if !decode(w, r, &input) {
			return
		}
		result, err := h.enrollment.RetireQualification(r.Context(), r.TLS.PeerCertificates[0], input)
		if err != nil {
			nodeError(w, err)
			return
		}
		writeJSON(w, 200, result)
		return
	}
	if r.URL.Path == "/v1/nodes/qualification/challenge" {
		var input struct {
			Key              string `json:"key"`
			GenerationSHA256 string `json:"generation_sha256"`
		}
		if !decode(w, r, &input) {
			return
		}
		challenge, err := h.enrollment.Challenge(r.Context(), r.TLS.PeerCertificates[0], input.Key, input.GenerationSHA256)
		if err != nil {
			nodeError(w, err)
			return
		}
		writeJSON(w, 200, challenge)
		return
	}
	if r.URL.Path == "/v1/nodes/qualification/result" {
		var input hostruntime.Receipt
		if !decode(w, r, &input) {
			return
		}
		result, err := h.enrollment.AcceptQualification(r.Context(), r.TLS.PeerCertificates[0], input)
		if err != nil {
			nodeError(w, err)
			return
		}
		writeJSON(w, 200, result)
		return
	}
	if r.URL.Path == "/v1/nodes/rotate" || r.URL.Path == "/v1/nodes/rotate/ack" {
		var input struct {
			Key string `json:"rotation_key"`
			CSR string `json:"csr_pem"`
		}
		if !decode(w, r, &input) {
			return
		}
		if r.URL.Path == "/v1/nodes/rotate/ack" {
			if input.CSR != "" {
				failure(w, 400, "invalid_request")
				return
			}
			if err := h.enrollment.AcknowledgeRotation(r.Context(), r.TLS.PeerCertificates[0], input.Key); err != nil {
				nodeError(w, err)
				return
			}
			writeJSON(w, 200, map[string]bool{"acknowledged": true})
			return
		}
		identity, err := h.enrollment.Rotate(r.Context(), r.TLS.PeerCertificates[0], input.Key, []byte(input.CSR))
		if err != nil {
			nodeError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"node_id": identity.NodeID, "pool": identity.Pool, "certificate_pem": string(identity.CertificatePEM), "ca_pem": string(identity.CAPEM), "expires_at": identity.ExpiresAt})
		return
	}
	var input struct {
		Sequence     int64           `json:"sequence"`
		Capabilities json.RawMessage `json:"capabilities"`
	}
	// Preserve a single sequence and capability object through admission.
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	defer r.Body.Close()
	if err := jsonv2.UnmarshalRead(r.Body, &input, jsonv2.RejectUnknownMembers(true)); err != nil {
		failure(w, 400, "invalid_request")
		return
	}
	// Budget only the optional comparison. A slow heartbeat still gets its
	// full request lifetime and never waits an extra second for readback.
	started := time.Now()
	node, err := h.enrollment.Heartbeat(r.Context(), r.TLS.PeerCertificates[0], input.Sequence, input.Capabilities)
	if err != nil {
		nodeError(w, err)
		return
	}
	h.mu.Lock()
	check, registered := h.upgradeSettlements[node.ID]
	h.mu.Unlock()
	until := started.Add(check.budget)
	if registered && r.URL.Path == "/v1/nodes/heartbeat" && r.URL.RawPath == "" && time.Now().Before(until) {
		step, cancel := context.WithDeadline(r.Context(), until)
		defer cancel()
		ack, err := check.confirm(step, r.TLS.PeerCertificates[0], node, input.Sequence, input.Capabilities)
		if err == nil && step.Err() == nil && time.Now().Before(until) && ack.Node == node.ID {
			writeJSON(w, 200, struct {
				enrollment.Node
				Settlement upgradegrant.Terminal `json:"service_upgrade_settlement"`
			}{node, ack.Report})
			return
		}
	}
	// The accepted inventory is still the ordinary liveness response.
	writeJSON(w, 200, node)
}
func (h *Handler) adminNodeRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	path := r.URL.Path
	ticketCancel := strings.HasPrefix(path, "/v1/node-enrollments/") && strings.HasSuffix(path, "/cancel")
	recoveryCancel := isRecoveryCancelPath(path)
	if path != "/v1/node-enrollments" && path != "/v1/nodes" && !ticketCancel && !recoveryCancel && !(strings.HasPrefix(path, "/v1/nodes/") && (strings.HasSuffix(path, "/revoke") || strings.HasSuffix(path, "/certificate-recovery"))) {
		return false
	}
	if h.enrollment == nil {
		failure(w, 404, "not_found")
		return true
	}
	switch {
	case strings.HasSuffix(path, "/certificate-recovery") && r.Method == http.MethodPost:
		parts := strings.Split(strings.TrimPrefix(path, "/v1/nodes/"), "/")
		if len(parts) != 2 || parts[0] == "" {
			failure(w, 404, "not_found")
			return true
		}
		var input struct {
			Key   string `json:"key"`
			Prior string `json:"prior_fingerprint"`
			CSR   string `json:"csr_sha256"`
			TTL   int64  `json:"ttl_seconds"`
		}
		if !decode(w, r, &input) {
			return true
		}
		if input.TTL < 60 || input.TTL > 600 {
			failure(w, 400, "invalid_request")
			return true
		}
		ticket, err := h.enrollment.IssueCertificateRecovery(r.Context(), actor, parts[0], input.Key, input.Prior, input.CSR, time.Duration(input.TTL)*time.Second)
		if err != nil {
			nodeError(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"id": ticket.ID, "node_id": ticket.NodeID, "expires_at": ticket.ExpiresAt, "token": ticket.Token, "token_available": ticket.Token != ""})
	case path == "/v1/node-enrollments" && r.Method == http.MethodPost:
		var input struct {
			Pool       string `json:"pool"`
			Key        string `json:"key"`
			TTLSeconds int64  `json:"ttl_seconds"`
		}
		if !decode(w, r, &input) {
			return true
		}
		if input.TTLSeconds < 60 || input.TTLSeconds > 3600 {
			failure(w, 400, "invalid_request")
			return true
		}
		ticket, err := h.enrollment.Issue(r.Context(), actor, input.Pool, input.Key, time.Duration(input.TTLSeconds)*time.Second)
		if err != nil {
			nodeError(w, err)
			return true
		}
		response := map[string]any{"id": ticket.ID, "pool": ticket.Pool, "expires_at": ticket.ExpiresAt, "token": ticket.Token, "token_available": ticket.Token != ""}
		if ticket.ReservedNodeID != "" {
			response["reserved_node_id"] = ticket.ReservedNodeID
		}
		writeJSON(w, 200, response)
	case recoveryCancel && r.Method == http.MethodPost:
		// /v1/nodes/{node}/certificate-recoveries/{id}/cancel (INS-08).
		parts := strings.Split(strings.TrimPrefix(path, "/v1/nodes/"), "/")
		var input struct {
			Reason string `json:"reason"`
		}
		if !decode(w, r, &input) {
			return true
		}
		cancelled, err := h.enrollment.CancelCertificateRecovery(r.Context(), actor, parts[0], parts[2], input.Reason)
		if err != nil {
			nodeError(w, err)
			return true
		}
		writeJSON(w, 200, cancelled)
	case ticketCancel && r.Method == http.MethodPost:
		parts := strings.Split(strings.TrimPrefix(path, "/v1/node-enrollments/"), "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] != "cancel" {
			failure(w, 404, "not_found")
			return true
		}
		var input struct {
			Reason string `json:"reason"`
		}
		if !decode(w, r, &input) {
			return true
		}
		cancelled, err := h.enrollment.CancelTicket(r.Context(), actor, parts[0], input.Reason)
		if err != nil {
			nodeError(w, err)
			return true
		}
		writeJSON(w, 200, cancelled)
	case path == "/v1/nodes" && r.Method == http.MethodGet && r.URL.RawQuery != "":
		after, limit, ok := nodePageQuery(r.URL.RawQuery)
		if !ok {
			failure(w, 400, "invalid_request")
			return true
		}
		nodes, next, err := h.enrollment.ListPage(r.Context(), actor, after, limit)
		if err != nil {
			nodeError(w, err)
			return true
		}
		page := map[string]any{"nodes": nodes}
		if next != "" {
			page["next_after"] = next
		}
		writeJSON(w, 200, page)
	case path == "/v1/nodes" && r.Method == http.MethodGet:
		nodes, err := h.enrollment.List(r.Context(), actor)
		if err != nil {
			nodeError(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"nodes": nodes})
	case strings.HasSuffix(path, "/revoke") && r.Method == http.MethodPost:
		parts := strings.Split(strings.TrimPrefix(path, "/v1/nodes/"), "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] != "revoke" {
			failure(w, 404, "not_found")
			return true
		}
		// The reason is optional (SEC-07): an empty body revokes as before.
		// accept_checkpoint_hold_leak admits a revoke that leaves checkpoint
		// holds charged (CKP-104); without it such a revoke is a typed 409.
		var input struct {
			Reason                   string `json:"reason,omitempty"`
			AcceptCheckpointHoldLeak bool   `json:"accept_checkpoint_hold_leak,omitempty"`
		}
		if !decode(w, r, &input) {
			return true
		}
		result, err := h.enrollment.RevokeNode(r.Context(), actor, parts[0], enrollment.RevokeRequest{Reason: input.Reason, AcceptCheckpointHoldLeak: input.AcceptCheckpointHoldLeak})
		var holds *enrollment.CheckpointHoldsError
		if errors.As(err, &holds) {
			count, disk := holds.Total()
			writeJSON(w, 409, map[string]any{"error": "checkpoint_holds_remain", "node_id": holds.NodeID, "checkpoint_holds": count, "checkpoint_hold_disk_mib": disk, "holds": holds.Holds})
			return true
		}
		if err != nil {
			nodeError(w, err)
			return true
		}
		// Refresh this process's relay refusal snapshot now; other control-plane
		// processes converge within revocationRefresh.
		if h.revocations != nil {
			h.revocations.refresh(r.Context())
		}
		// A revoke that left checkpoint holds names the record it wrote; every
		// other revoke answers 204 as before.
		if result.Leak != nil {
			writeJSON(w, 200, map[string]any{"node_id": parts[0], "revoked": true, "checkpoint_hold_leak": result.Leak})
			return true
		}
		w.WriteHeader(204)
	default:
		failure(w, 405, "method_not_allowed")
	}
	return true
}

// isRecoveryCancelPath reports whether path is
// /v1/nodes/{node}/certificate-recoveries/{id}/cancel with non-empty segments.
// The identifiers are validated by the store, after the administrator check.
func isRecoveryCancelPath(path string) bool {
	if !strings.HasPrefix(path, "/v1/nodes/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/v1/nodes/"), "/")
	return len(parts) == 4 && parts[0] != "" && parts[1] == "certificate-recoveries" && parts[2] != "" && parts[3] == "cancel"
}

func nodeError(w http.ResponseWriter, err error) {
	var revoked *enrollment.RevokedError
	switch {
	case errors.As(err, &revoked):
		// Typed revocation for the node agent: only lockIdentity produces it,
		// after the mTLS certificate matched this node. The agent stops for
		// good on it (nodeclient.ErrNodeRevoked), so it must stay distinct
		// from every other 403.
		writeJSON(w, 403, map[string]string{"error": "node_revoked", "node_id": revoked.NodeID})
	case errors.Is(err, enrollment.ErrInvalid):
		failure(w, 400, "invalid_request")
	case errors.Is(err, enrollment.ErrUnauthorized):
		failure(w, 403, "unauthorized")
	case errors.Is(err, enrollment.ErrUnavailable):
		failure(w, 409, "unavailable")
	case errors.Is(err, enrollment.ErrQualificationHistoryFull):
		// Typed, never the shared "unavailable" body: a non-retryable 4xx
		// the node agent defers on, which the operator can tell apart.
		failure(w, 409, "qualification_history_full")
	case errors.Is(err, enrollment.ErrQualificationRateLimited):
		failure(w, 409, "qualification_rate_limited")
	case errors.Is(err, enrollment.ErrRecoveryRedeemed):
		// Typed: cancellation cannot undo a redemption; revoke the node.
		failure(w, 409, "recovery_redeemed")
	case errors.Is(err, enrollment.ErrStaleSequence):
		failure(w, 409, "stale_sequence")
	case errors.Is(err, enrollment.ErrConflict):
		failure(w, 409, "conflict")
	default:
		failure(w, 503, "temporarily_unavailable")
	}
}

// nodeInventoryQuery reports whether a request is the one browser route that
// accepts a query string: the paginated administrator node inventory. Its
// parameters are validated strictly by nodePageQuery.
func nodeInventoryQuery(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.Path == "/v1/nodes" && r.URL.RawQuery != "" && !r.URL.ForceQuery
}

// nodePageQuery parses "limit=N[&after=ID]": limit is a canonical decimal in
// 1..enrollment.MaxNodePage, after an optional node ID cursor. Unknown, repeated,
// empty or non-canonical parameters are refused.
func nodePageQuery(raw string) (string, int, bool) {
	if len(raw) > 256 {
		return "", 0, false
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", 0, false
	}
	for key := range values {
		if key != "limit" && key != "after" {
			return "", 0, false
		}
	}
	limits, afters := values["limit"], values["after"]
	if len(limits) != 1 || len(afters) > 1 {
		return "", 0, false
	}
	text := limits[0]
	limit, err := strconv.Atoi(text)
	if err != nil || limit < 1 || limit > enrollment.MaxNodePage || strconv.Itoa(limit) != text {
		return "", 0, false
	}
	after := ""
	if len(afters) == 1 {
		after = afters[0]
		if after == "" || !enrollment.ValidNodeCursor(after) {
			return "", 0, false
		}
	}
	return after, limit, true
}
