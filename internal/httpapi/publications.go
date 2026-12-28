package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
)

func (h *Handler) publicationRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if strings.HasPrefix(r.URL.Path, "/v1/publication-quotas/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/publication-quotas/")
		if h.machines == nil || id == "" || strings.Contains(id, "/") {
			failure(w, 404, "not_found")
			return true
		}
		if r.Method != http.MethodPost {
			failure(w, 405, "method_not_allowed")
			return true
		}
		var in machines.PublicationQuota
		if !decodeFile(w, r, &in) {
			return true
		}
		if e := h.machines.ConfigurePublicationQuota(r.Context(), actor, id, in); e != nil {
			machineError(w, e)
		} else {
			w.WriteHeader(204)
		}
		return true
	}

	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "publication-restore-abort" {
		if h.machines == nil {
			failure(w, 404, "not_found")
			return true
		}
		if r.Method != http.MethodPost {
			failure(w, 405, "method_not_allowed")
			return true
		}
		var in struct {
			Key string `json:"key"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.AbortPublicationRestore(r.Context(), actor, p[0], p[2], in.Key)
		if e != nil {
			machineError(w, e)
		} else {
			telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: v.Abort.AbortOperationID, Machine: v.Command.MachineID, Node: v.Command.NodeID, Generation: v.Command.Generation}, "machine.restore.abort")
			writeJSON(w, 202, map[string]any{"abort": v, "replayed": replay})
		}
		return true
	}
	create := len(p) == 4 && p[0] != "" && p[1] == "snapshots" && p[2] != "" && p[3] == "publications"
	catalog := len(p) >= 2 && len(p) <= 4 && p[0] != "" && p[1] == "publications"
	if !create && !catalog {
		return false
	}
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if catalog && len(p) >= 3 && p[2] == "" {
		failure(w, 404, "not_found")
		return true
	}
	if catalog && r.Method == http.MethodGet {
		if len(p) == 2 {
			v, e := h.machines.ListPublications(r.Context(), actor, p[0])
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"publications": v})
			}
			return true
		}
		if len(p) == 3 {
			v, e := h.machines.GetPublication(r.Context(), actor, p[0], p[2])
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, v)
			}
			return true
		}
	}
	if catalog && len(p) == 4 && p[3] == "retention" && r.Method == http.MethodGet {
		v, e := h.machines.GetPublicationTombstone(r.Context(), actor, p[0], p[2])
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"tombstone": v})
		}
		return true
	}
	if catalog && len(p) == 4 && (p[3] == "delete" || p[3] == "delete-revoke") && r.Method == http.MethodPost {
		var in struct {
			Key                  string          `json:"key"`
			TombstoneOperationID json.RawMessage `json:"tombstone_operation_id"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		var v machines.PublicationTombstone
		var replay bool
		var e error
		if in.TombstoneOperationID != nil {
			// Only omission selects the legacy current-deletion operation.
			var operation string
			if p[3] != "delete-revoke" || json.Unmarshal(in.TombstoneOperationID, &operation) != nil || operation == "" {
				failure(w, 400, "invalid_request")
				return true
			}
			v, replay, e = h.machines.RevokeReviewedPublicationTombstone(r.Context(), actor, p[0], p[2], in.Key, operation)
		} else if p[3] == "delete" {
			grace := h.publicationRetentionGrace
			if grace == 0 {
				grace = machines.DefaultPublicationRetentionGrace
			}
			v, replay, e = h.machines.TombstonePublication(r.Context(), actor, p[0], p[2], in.Key, grace)
		} else {
			v, replay, e = h.machines.RevokePublicationTombstone(r.Context(), actor, p[0], p[2], in.Key)
		}
		if e != nil {
			machineError(w, e)
		} else {
			op, action := v.OperationID, "snapshot.publication.delete"
			if p[3] == "delete-revoke" {
				op, action = v.RevokeOperationID, "snapshot.publication.delete.revoke"
			}
			telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: op, Node: v.NodeID}, action)
			writeJSON(w, 202, map[string]any{"tombstone": v, "replayed": replay})
		}
		return true
	}
	if catalog && len(p) == 4 && p[3] == "collection-reassign" && r.Method == http.MethodPost {
		// Platform administrators only (checked in the store, with write
		// membership): move a tombstone's collection off a revoked or lost node.
		var in struct {
			Key         string `json:"key"`
			ToNodeID    string `json:"to_node_id"`
			Disposition string `json:"disposition"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.ReassignPublicationCollection(r.Context(), actor, p[0], p[2], in.Key, in.ToNodeID, in.Disposition, h.publicationBackend)
		if e != nil {
			// Under publication_collector_holders "enforce", an ineligible
			// target is a typed 409 naming why (SNP-06/SNP-13 S3).
			publicationHolderError(w, e)
		} else {
			telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: v.OperationID, Node: v.ToNodeID}, "snapshot.publication.collection.reassign")
			writeJSON(w, 202, map[string]any{"assignment": v, "replayed": replay})
		}
		return true
	}
	if catalog && len(p) == 4 && p[3] == "restore" && r.Method == http.MethodPost {
		var in struct {
			Key string `json:"key"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.RestorePublication(r.Context(), actor, p[0], p[2], in.Key, h.publicationBackend)
		if e != nil {
			machineError(w, e)
		} else {
			h.writeRestore(w, r, v, replay, "machine.restore.publication")
		}
		return true
	}
	if r.Method == http.MethodPost && (create || (catalog && len(p) == 4 && p[3] == "cancel")) {
		var in struct {
			Key string `json:"key"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		var v machines.SnapshotPublication
		var replay bool
		var e error
		if create {
			v, replay, e = h.machines.CreatePublication(r.Context(), actor, p[0], p[2], in.Key, h.publicationBackend)
		} else {
			v, replay, e = h.machines.CancelPublication(r.Context(), actor, p[0], p[2], in.Key)
		}
		if e != nil {
			machineError(w, e)
		} else {
			op, action := v.OperationID, "snapshot.publish"
			if !create {
				op, action = v.CancelOperationID, "snapshot.publish.cancel"
			}
			telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: op, Node: v.NodeID}, action)
			writeJSON(w, 202, map[string]any{"publication": v, "replayed": replay})
		}
		return true
	}
	failure(w, 405, "method_not_allowed")
	return true
}
func isNodePublicationRoute(path string) bool {
	switch path {
	case "/v1/nodes/publication-restores/abort-get", "/v1/nodes/publication-restores/abort-drain", "/v1/nodes/publication-restores/abort-authorize", "/v1/nodes/publication-restores/abort-complete", "/v1/nodes/publication-restores/authorize", "/v1/nodes/publication-restores/failure", "/v1/nodes/publications/next", "/v1/nodes/publications/authorize", "/v1/nodes/publications/complete", "/v1/nodes/publications/released", "/v1/nodes/publications/cancellation-next", "/v1/nodes/publications/cancellation-get", "/v1/nodes/publications/drained", "/v1/nodes/publications/cancellation-released", "/v1/nodes/publications/cancellation-refused", "/v1/nodes/publications/journal-retire", "/v1/nodes/publications/collection-next", "/v1/nodes/publications/collection-page", "/v1/nodes/publications/collection-progress", "/v1/nodes/publications/collection-complete":
		return true
	}
	return false
}

// A missing digest means a legacy report. A present field must not silently
// clear previous evidence through null, an empty string or a duplicate key.
// The store validates the digest, role and backend together.
type reportedAccessKeyDigest string

func (d *reportedAccessKeyDigest) UnmarshalJSON(data []byte) error {
	var value string
	if *d != "" || json.Unmarshal(data, &value) != nil || value == "" {
		return machines.ErrInvalid
	}
	*d = reportedAccessKeyDigest(value)
	return nil
}

func (h *Handler) nodePublicationRequest(w http.ResponseWriter, r *http.Request) bool {
	if !isNodePublicationRoute(r.URL.Path) {
		return false
	}
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/publication-restores/abort-get":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.GetPublicationRestoreAbort(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"abort": v})
		}
	case "/v1/nodes/publication-restores/abort-drain", "/v1/nodes/publication-restores/abort-authorize":
		var in struct {
			Abort hostruntime.PublicationImportAbort `json:"abort"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		if strings.HasSuffix(r.URL.Path, "abort-drain") {
			v, e := h.machines.DrainPublicationRestoreAbort(r.Context(), leaf, in.Abort)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, v)
			}
		} else {
			v, e := h.machines.AuthorizePublicationRestoreAbort(r.Context(), leaf, in.Abort)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, v)
			}
		}
	case "/v1/nodes/publication-restores/abort-complete":
		var in struct {
			Receipt hostruntime.PublicationImportAbortReceipt `json:"receipt"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.CompletePublicationRestoreAbort(r.Context(), leaf, in.Receipt)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, v)
		}
	case "/v1/nodes/publication-restores/failure":
		var in machines.PublicationRestoreFailureReport
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.ReportPublicationRestoreFailure(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, v)
		}
	case "/v1/nodes/publication-restores/authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
			Scope         string `json:"scope"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.AuthorizePublicationRestore(r.Context(), leaf, in.OperationID, in.CommandSHA256, in.Scope, h.publicationBackend)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, v)
		}
	case "/v1/nodes/publications/cancellation-next", "/v1/nodes/publications/cancellation-get":
		var v machines.PublicationCancellation
		var found bool
		var e error
		if r.URL.Path == "/v1/nodes/publications/cancellation-next" {
			var in struct{}
			if !decodeFile(w, r, &in) {
				return true
			}
			v, found, e = h.machines.NextPublicationCancellation(r.Context(), leaf)
		} else {
			var in struct {
				PublicationID string `json:"publication_id"`
				CommandSHA256 string `json:"command_sha256"`
			}
			if !decodeFile(w, r, &in) {
				return true
			}
			v, found, e = h.machines.GetPublicationCancellation(r.Context(), leaf, in.PublicationID, in.CommandSHA256)
		}
		if e != nil {
			machineError(w, e)
		} else {
			var cancellation *machines.PublicationCancellation
			if found {
				cancellation = &v
			}
			writeJSON(w, 200, map[string]any{"cancellation": cancellation})
		}
	case "/v1/nodes/publications/drained":
		var in machines.PublicationCancellation
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompletePublicationDrain(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"completion": v, "replayed": replay})
		}
	case "/v1/nodes/publications/cancellation-released":
		var in struct {
			Cancellation machines.PublicationCancellation `json:"cancellation"`
			Receipt      hostruntime.ExportStatus         `json:"receipt"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompletePublicationCancellationRelease(r.Context(), leaf, in.Cancellation, in.Receipt)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"completion": v, "replayed": replay})
		}
	case "/v1/nodes/publications/cancellation-refused":
		// A typed refusal of a handed-out cancellation the node could not
		// journal. It is recorded for operators and grants nothing.
		var in machines.PublicationCancellationRefusalRequest
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.RefusePublicationCancellation(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"refusal": v})
		}
	case "/v1/nodes/publications/journal-retire":
		// The node frees its journal record only after this confirmation.
		var in machines.PublicationJournalRetirementRequest
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.RetirePublicationJournal(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"retirement": v, "replayed": replay})
		}
	case "/v1/nodes/publications/collection-next":
		// Backend is the destination identity the node is configured with. It
		// contains no endpoint or secret. Older nodes send an empty body.
		// Paged nodes receive the first bounded page of the plan; nodes that
		// cannot fetch pages receive only plans that fit one page.
		// CredentialRole is the role the node's own backend file names
		// (SNP-06/SNP-13 S2). Nodes send it only when their file sets one, so
		// a REV_S3 node's body is unchanged. It is recorded as evidence next
		// to the administrator's holder record and grants nothing.
		var in struct {
			Backend           *machines.PublicationBackend `json:"backend,omitempty"`
			Paged             bool                         `json:"paged,omitempty"`
			CredentialRole    string                       `json:"credential_role,omitempty"`
			AccessKeyIDSHA256 reportedAccessKeyDigest      `json:"access_key_id_sha256,omitempty"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		if (in.CredentialRole != "" && (!machines.ValidPublicationCredentialRole(in.CredentialRole) || in.Backend == nil)) ||
			(in.AccessKeyIDSHA256 != "" && (!in.Paged || in.CredentialRole == "")) {
			failure(w, 400, "invalid_request")
			return true
		}
		if in.Paged {
			v, e := h.machines.NextPublicationCollectionPageWithCredentialReport(r.Context(), leaf, h.publicationBackend, in.Backend, in.CredentialRole, string(in.AccessKeyIDSHA256))
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"collection_page": v})
			}
			return true
		}
		v, e := h.machines.NextPublicationCollectionSinglePageWithRole(r.Context(), leaf, h.publicationBackend, in.Backend, in.CredentialRole)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"collection": v})
		}
	case "/v1/nodes/publications/collection-page":
		var in machines.PublicationCollectionPageRequest
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.PublicationCollectionPage(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"collection_page": v})
		}
	case "/v1/nodes/publications/collection-progress":
		var in machines.PublicationCollectionProgressReport
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.ReportPublicationCollectionProgress(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"progress": v, "replayed": replay})
		}
	case "/v1/nodes/publications/collection-complete":
		var in machines.PublicationCollectionResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompletePublicationCollection(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"tombstone": v, "replayed": replay})
		}
	case "/v1/nodes/publications/next":
		var in struct{}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.NextPublication(r.Context(), leaf, h.publicationBackend)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"command": v})
		}
	case "/v1/nodes/publications/authorize":
		var in struct {
			PublicationID string `json:"publication_id"`
			CommandSHA256 string `json:"command_sha256"`
			Scope         string `json:"scope"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.AuthorizePublication(r.Context(), leaf, in.PublicationID, in.CommandSHA256, in.Scope, h.publicationBackend)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, v)
		}
	case "/v1/nodes/publications/complete":
		var in machines.PublicationResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompletePublication(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"completion": v, "replayed": replay})
		}
	case "/v1/nodes/publications/released":
		var in hostruntime.ExportStatus
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompletePublicationRelease(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"completion": v, "replayed": replay})
		}
	}
	return true
}
