package localhelper

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"mime"
	"net/http"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestfilestream"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// OperatorFileStreamRepairPath serves a local root operator's guest
// file-stream journal diagnosis or repair (BRW-80) on the operator socket.
// The socket (root, 0600, peer credential checked) is the only authority:
// no grant, no network route.
const OperatorFileStreamRepairPath = "/v1/operator/file-stream-repair"

type operatorFileStreamRepairRuntime interface {
	FileStreamRepair(context.Context, hostruntime.FileStreamRepairRequest) (guestfilestream.RepairReport, error)
}

func serveOperatorFileStreamRepair(w http.ResponseWriter, r *http.Request, runtime operatorFileStreamRepairRuntime) {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if runtime == nil || r.Method != "POST" || r.URL.Path != OperatorFileStreamRepairPath || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, "invalid file-stream repair request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input hostruntime.FileStreamRepairRequest
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || !input.Valid() {
		http.Error(w, "invalid file-stream repair request", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	report, e := runtime.FileStreamRepair(ctx, input)
	if e != nil {
		log.Printf("guest file-stream repair unavailable: %v", e)
		http.Error(w, "guest file-stream repair unavailable; the machine must be running under this exact start operation", 409)
		return
	}
	if !report.ValidFor(input.Repair) {
		http.Error(w, "invalid file-stream repair result", 500)
		return
	}
	if input.Repair.Target != nil {
		log.Printf("guest file-stream repair %s: transfer %s entry %q kind %s dry_run=%v applied=%v refusal=%q", input.Repair.RepairID, input.Repair.Target.TransferID, input.Repair.Target.Entry, input.Repair.Target.Kind, input.Repair.DryRun, report.Applied, report.Refusal)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}
