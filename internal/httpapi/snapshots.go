package httpapi

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
	"net/http"
	"strings"
)

func (h *Handler) snapshotRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	create := len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "snapshots"
	catalog := len(p) >= 2 && len(p) <= 4 && p[0] != "" && p[1] == "snapshots"
	if !create && !catalog {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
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
			v, e := h.machines.ListSnapshots(r.Context(), actor, p[0])
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"snapshots": v})
			}
			return true
		}
		if len(p) == 3 {
			v, e := h.machines.GetSnapshot(r.Context(), actor, p[0], p[2])
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, v)
			}
			return true
		}
	}
	if r.Method == http.MethodPost && (create || (catalog && len(p) == 4 && (p[3] == "delete" || p[3] == "restore"))) {
		var in struct {
			Key string `json:"key"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		if create {
			v, replay, e := h.machines.CreateSnapshot(r.Context(), actor, p[0], p[2], in.Key)
			if e != nil {
				machineError(w, e)
			} else {
				telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: v.CreateOperationID, Machine: v.SourceMachineID, Node: v.NodeID}, "snapshot.create")
				writeJSON(w, 202, map[string]any{"snapshot": v, "replayed": replay})
			}
		} else if p[3] == "delete" {
			v, replay, e := h.machines.DeleteSnapshot(r.Context(), actor, p[0], p[2], in.Key)
			if e != nil {
				machineError(w, e)
			} else {
				telemetry.Annotate(r.Context(), telemetry.Correlation{
					Operation: v.OperationID, Machine: v.Command.SourceMachineID,
					Node: v.NodeID, Generation: v.Command.SourceGeneration,
				}, "snapshot.delete")
				writeJSON(w, 202, map[string]any{"operation": v, "replayed": replay})
			}
		} else {
			v, replay, e := h.machines.RestoreSnapshot(r.Context(), actor, p[0], p[2], in.Key)
			if e != nil {
				machineError(w, e)
			} else {
				h.writeRestore(w, r, v, replay, "machine.restore")
			}
		}
		return true
	}
	failure(w, 405, "method_not_allowed")
	return true
}

func isNodeSnapshotRoute(path string) bool {
	return path == "/v1/nodes/snapshots/next" || path == "/v1/nodes/snapshots/authorize" || path == "/v1/nodes/snapshots/complete"
}

// Node routing has already rejected browser credentials and verified mTLS.
func (h *Handler) nodeSnapshotRequest(w http.ResponseWriter, r *http.Request) bool {
	if !isNodeSnapshotRoute(r.URL.Path) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/snapshots/next":
		var in struct {
			Busy []string `json:"busy_source_machine_ids,omitempty"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.NextSnapshotOutside(r.Context(), leaf, in.Busy)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"operation": v})
		}
	case "/v1/nodes/snapshots/authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.AuthorizeSnapshot(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, v)
		}
	case "/v1/nodes/snapshots/complete":
		var in hostruntime.SnapshotResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteSnapshot(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"completion": v, "replayed": replay})
		}
	}
	return true
}

// writeRestore answers an admitted snapshot or publication restore (a fork).
// Every fork carries the fork disclosure of its template (Android or Linux):
// the disks, including application data and credentials, are copied; only
// platform identity is reset. The field is additive, so older clients ignore
// it. If the disclosure cannot be read the admitted fork is not reported as
// accepted; the caller retries the same idempotency key and receives the
// replayed machine.
func (h *Handler) writeRestore(w http.ResponseWriter, r *http.Request, m machines.Machine, replay bool, opType string) {
	// Admission has committed before disclosure lookup. Keep the original
	// restore ID on replay, even if a different operation is now current.
	telemetry.Annotate(r.Context(), telemetry.Correlation{
		Operation: m.OperationID, Machine: m.ID, Node: m.NodeID, Generation: m.Generation,
	}, opType)
	disclosure, e := h.machines.ForkDisclosure(r.Context(), m.TemplateID)
	if e != nil {
		machineError(w, e)
		return
	}
	body := map[string]any{"machine": m, "replayed": replay}
	if disclosure != nil {
		body["fork_disclosure"] = disclosure
	}
	writeJSON(w, 202, body)
}
