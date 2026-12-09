package localhelper

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

type runtimePublicationAborter interface {
	AbortPublicationRestore(context.Context, hostruntime.PublicationImportAbort) (hostruntime.PublicationImportAbortReceipt, error)
	LookupPublicationRestoreAbort(context.Context, hostruntime.PublicationImportAbort) (hostruntime.PublicationImportAbortReceipt, bool, error)
}

// Cleanup is bound to a historical immutable command and a fresh scoped grant.
// It must remain possible after backend removal or current artifact revocation.
func (h *runtimeHandler) servePublicationRestoreAbort(w http.ResponseWriter, r *http.Request, lookup bool) {
	manager, ok := h.manager.(runtimePublicationAborter)
	if !ok {
		http.Error(w, "publication abort unavailable", 404)
		return
	}
	var command machines.Command
	var abort hostruntime.PublicationImportAbort
	var grant executiongrant.Grant
	if lookup {
		var in struct {
			Command machines.Command                   `json:"command"`
			Abort   hostruntime.PublicationImportAbort `json:"abort"`
		}
		if !publicationRestoreDecode(w, r, &in) {
			return
		}
		command, abort = in.Command, in.Abort
	} else {
		var in RuntimePublicationRestoreAbortRequest
		if !publicationRestoreDecode(w, r, &in) {
			return
		}
		command, abort, grant = in.Command, in.Abort, in.Grant
	}
	spec, err := command.PublicationRestoreSpec()
	if err != nil || !abort.ValidFor(spec) {
		http.Error(w, "invalid publication abort binding", 400)
		return
	}
	if command.NodeID != h.trust.NodeID {
		http.Error(w, "publication abort node differs", 403)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if lookup {
		receipt, found, err := manager.LookupPublicationRestoreAbort(r.Context(), abort)
		if err != nil || found && !receipt.ValidFor(abort) {
			http.Error(w, "publication abort ownership uncertain", 409)
			return
		}
		reply := map[string]any{"version": 1, "abort_sha256": abort.SHA256(), "found": found}
		if found {
			reply["receipt"] = receipt
		}
		json.NewEncoder(w).Encode(reply)
		return
	}
	if executiongrant.VerifyPublicationRestoreAbortFor(h.trust.verifierFor(grant), grant, abort.SHA256(), command.NodeID, command.NodeGeneration, abort.AbortOperationID, time.Now().UTC()) != nil {
		http.Error(w, "publication abort authority unavailable", 403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), grant.Payload.ExpiresAt)
	defer cancel()
	receipt, err := manager.AbortPublicationRestore(ctx, abort)
	if err != nil || !receipt.ValidFor(abort) {
		http.Error(w, "publication abort incomplete; ownership retained", 409)
		return
	}
	json.NewEncoder(w).Encode(receipt)
}
