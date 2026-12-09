package httpapi

import (
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"strings"
)

func (h *Handler) idleRequest(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if len(parts) < 4 || parts[1] != "machines" || (parts[3] != "idle-policy" && parts[3] != "keepalive-leases" && parts[3] != "wake" && parts[3] != "activity") {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	project, machine := parts[0], parts[2]
	if len(parts) == 4 && parts[3] == "idle-policy" {
		var out machines.IdleState
		var e error
		if r.Method == http.MethodGet {
			out, e = h.machines.GetIdlePolicy(r.Context(), p, project, machine)
		} else if r.Method == http.MethodPost {
			var in machines.IdlePolicy
			if !decodeFile(w, r, &in) {
				return true
			}
			out, e = h.machines.SetIdlePolicy(r.Context(), p, project, machine, in)
		} else {
			failure(w, 405, "method_not_allowed")
			return true
		}
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, out)
		}
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if len(parts) == 4 && parts[3] == "activity" {
		var in struct {
			Reporter   string `json:"reporter"`
			Generation int64  `json:"generation"`
			Sequence   int64  `json:"sequence"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		if e := h.machines.RecordApplicationActivity(r.Context(), p, project, machine, in.Reporter, in.Generation, in.Sequence); e != nil {
			machineError(w, e)
		} else {
			w.WriteHeader(204)
		}
		return true
	}
	if len(parts) == 4 && parts[3] == "wake" {
		var in struct{}
		if !decodeFile(w, r, &in) {
			return true
		}
		out, e := h.machines.Wake(r.Context(), p, project, machine)
		if e != nil {
			machineError(w, e)
		} else {
			switch out.Status {
			case "running":
				writeJSON(w, 200, out)
			case "resuming":
				writeJSON(w, 202, out)
			default:
				writeJSON(w, 409, map[string]any{"error": out.Status, "status": out.Status, "machine": out.Machine})
			}
		}
		return true
	}
	var out machines.KeepaliveLease
	var e error
	if len(parts) == 4 && parts[3] == "keepalive-leases" {
		var in struct {
			Key string `json:"key"`
			TTL int    `json:"ttl_seconds"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		out, e = h.machines.AcquireKeepalive(r.Context(), p, project, machine, in.Key, in.TTL)
	} else if len(parts) == 6 && parts[3] == "keepalive-leases" && parts[5] == "renew" {
		var in struct {
			TTL int `json:"ttl_seconds"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		out, e = h.machines.RenewKeepalive(r.Context(), p, project, machine, parts[4], in.TTL)
	} else if len(parts) == 6 && parts[3] == "keepalive-leases" && parts[5] == "release" {
		var in struct{}
		if !decodeFile(w, r, &in) {
			return true
		}
		out, e = h.machines.ReleaseKeepalive(r.Context(), p, project, machine, parts[4])
	} else {
		failure(w, 404, "not_found")
		return true
	}
	if e != nil {
		machineError(w, e)
	} else {
		writeJSON(w, 200, out)
	}
	return true
}
