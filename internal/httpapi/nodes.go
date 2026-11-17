package httpapi

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/enrollment"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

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

	if h.nodeRebootRequest(w, r) || h.nodeCheckpointRequest(w, r) || h.nodePublicationRequest(w, r) || h.nodeSnapshotRequest(w, r) || h.nodeFileRequest(w, r) || h.nodeExecRequest(w, r) {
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
	if !decode(w, r, &input) {
		return
	}
	node, err := h.enrollment.Heartbeat(r.Context(), r.TLS.PeerCertificates[0], input.Sequence, input.Capabilities)
	if err != nil {
		nodeError(w, err)
		return
	}
	writeJSON(w, 200, node)
}
func (h *Handler) adminNodeRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	path := r.URL.Path
	if path != "/v1/node-enrollments" && path != "/v1/nodes" && !(strings.HasPrefix(path, "/v1/nodes/") && (strings.HasSuffix(path, "/revoke") || strings.HasSuffix(path, "/certificate-recovery"))) {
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
		var input struct{}
		if !decode(w, r, &input) {
			return true
		}
		if err := h.enrollment.Revoke(r.Context(), actor, parts[0]); err != nil {
			nodeError(w, err)
			return true
		}
		// Refresh this process's relay refusal snapshot now; other control-plane
		// processes converge within revocationRefresh.
		if h.revocations != nil {
			h.revocations.refresh(r.Context())
		}
		w.WriteHeader(204)
	default:
		failure(w, 405, "method_not_allowed")
	}
	return true
}
func nodeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, enrollment.ErrInvalid):
		failure(w, 400, "invalid_request")
	case errors.Is(err, enrollment.ErrUnauthorized):
		failure(w, 403, "unauthorized")
	case errors.Is(err, enrollment.ErrUnavailable):
		failure(w, 409, "unavailable")
	case errors.Is(err, enrollment.ErrStaleSequence):
		failure(w, 409, "stale_sequence")
	case errors.Is(err, enrollment.ErrConflict):
		failure(w, 409, "conflict")
	default:
		failure(w, 503, "temporarily_unavailable")
	}
}
