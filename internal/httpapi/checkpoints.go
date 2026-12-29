package httpapi

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
	"io"
	"net/http"
	"strings"
)

func (h *Handler) checkpointRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-resume-dispose" {
		return h.checkpointResumeDisposalRequest(w, r, actor, p[0], p[2])
	}
	if len(p) == 5 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-resume-disposals" && p[4] != "" {
		return h.checkpointResumeDisposalGet(w, r, actor, p[0], p[2], p[4])
	}
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-ordinary-resume-recovery-repair" {
		return h.checkpointOrdinaryRecoveryRepairRequest(w, r, actor, p[0], p[2])
	}
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-ordinary-resume-cleanup" {
		return h.checkpointOrdinaryCleanupRequest(w, r, actor, p[0], p[2])
	}
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-ordinary-resume-cleanup-repair" {
		return h.checkpointOrdinaryCleanupRepairRequest(w, r, actor, p[0], p[2])
	}
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-ordinary-resume-disposal-repair" {
		return h.checkpointOrdinaryDisposalRepairRequest(w, r, actor, p[0], p[2])
	}
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-ordinary-resume-dispose" {
		return h.checkpointOrdinaryDisposalRequest(w, r, actor, p[0], p[2])
	}
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-ordinary-resume-recover" {
		return h.checkpointOrdinaryRecoveryRequest(w, r, actor, p[0], p[2])
	}
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-suspend-residue-dispose" {
		return h.checkpointSuspendResidueDisposalRequest(w, r, actor, p[0], p[2])
	}
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-damage-fence" {
		return h.checkpointDamageFenceRequest(w, r, actor, p[0], p[2])
	}
	if len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && p[3] == "checkpoint-resume-retire" {
		return h.checkpointResumeRetirementRequest(w, r, actor, p[0], p[2])
	}
	machine := len(p) == 4 && p[0] != "" && p[1] == "machines" && p[2] != "" && (p[3] == "suspend" || p[3] == "resume" || p[3] == "checkpoint-delete" || p[3] == "checkpoint-abort" || p[3] == "checkpoint-suspend-abort" || (p[3] == "checkpoint-cold-recover" || (p[3] == "checkpoint-cold-dispose" || (p[3] == "checkpoint-cold-recover-uncertain" || p[3] == "checkpoint-cold-recover-contained"))))
	catalog := (len(p) == 3 || len(p) == 4) && p[0] != "" && p[1] == "checkpoints" && p[2] != ""
	if !machine && !catalog {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if machine && (p[3] == "checkpoint-cold-recover" || (p[3] == "checkpoint-cold-dispose" || (p[3] == "checkpoint-cold-recover-uncertain" || p[3] == "checkpoint-cold-recover-contained"))) {
		return h.checkpointColdRequest(w, r, actor, p[0], p[2])
	}
	if catalog && len(p) == 3 && r.Method == http.MethodGet {
		v, e := h.machines.GetCheckpoint(r.Context(), actor, p[0], p[2])
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, v)
		}
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	var v machines.CheckpointOperation
	var replay bool
	var e error
	if machine {
		var in struct {
			Key string `json:"key"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		if p[3] == "suspend" {
			v, replay, e = h.machines.Suspend(r.Context(), actor, p[0], p[2], in.Key)
		} else if p[3] == "checkpoint-abort" {
			v, replay, e = h.machines.AbortCheckpointResume(r.Context(), actor, p[0], p[2], in.Key)
		} else if p[3] == "checkpoint-suspend-abort" {
			// CKP-105 follow-up S4: a project writer aborts a suspend that
			// failed after its durable intent back to running.
			v, replay, e = h.machines.AbortCheckpointSuspend(r.Context(), actor, p[0], p[2], in.Key)
		} else if p[3] == "checkpoint-delete" {
			v, replay, e = h.machines.DeleteCheckpointMachine(r.Context(), actor, p[0], p[2], in.Key)
		} else {
			v, replay, e = h.machines.Resume(r.Context(), actor, p[0], p[2], in.Key)
		}
	} else if len(p) == 4 && p[3] == "collect" {
		var in struct {
			Key string `json:"key"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.CollectCheckpoint(r.Context(), actor, p[0], p[2], in.Key)
	} else if len(p) == 4 && p[3] == "cancel" {
		var in struct {
			Key string `json:"key"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.CancelCheckpointDiscovery(r.Context(), actor, p[0], p[2], in.Key)
	} else if len(p) == 4 && p[3] == "discovery-refresh" {
		var in struct {
			DiscoverySHA256 string `json:"discovery_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.RefreshCheckpointDiscovery(r.Context(), actor, p[0], p[2], in.DiscoverySHA256)
	} else {
		failure(w, 404, "not_found")
		return true
	}
	if e != nil {
		machineError(w, e)
	} else {
		annotateCheckpointAdmission(r, p, &v)
		writeJSON(w, 202, map[string]any{"checkpoint": v.TenantView(), "replayed": replay})
	}
	return true
}
func isNodeCheckpointRoute(path string) bool {
	switch path {
	case "/v1/nodes/checkpoints/transition-resume-authorization-lookup", "/v1/nodes/checkpoints/transition-resume-select", "/v1/nodes/checkpoints/transition-resume-prepare-authorize", "/v1/nodes/checkpoints/transition-resume-authorize", "/v1/nodes/checkpoints/transition-resume-complete":
		return true
	case "/v1/nodes/checkpoints/transition-ownership-observation-authorize", "/v1/nodes/checkpoints/transition-ownership-observation-complete":
		return true
	case "/v1/nodes/checkpoints/transition-collect-authorize", "/v1/nodes/checkpoints/transition-collect-complete":
		return true
	case "/v1/nodes/checkpoints/transition-cleanup-authorize", "/v1/nodes/checkpoints/transition-cleanup-complete":
		return true
	case "/v1/nodes/checkpoints/transition-ambiguous-prepare-authorize", "/v1/nodes/checkpoints/transition-ambiguous-authorize", "/v1/nodes/checkpoints/transition-ambiguous-complete":
		return true
	case "/v1/nodes/checkpoints/transition-predecessor-disposal-prepare-authorize", "/v1/nodes/checkpoints/transition-predecessor-disposal-authorize", "/v1/nodes/checkpoints/transition-predecessor-disposal-complete":
		return true
	case "/v1/nodes/checkpoints/transition-ambiguous-disposal-prepare-authorize", "/v1/nodes/checkpoints/transition-ambiguous-disposal-authorize", "/v1/nodes/checkpoints/transition-ambiguous-disposal-complete":
		return true
	case "/v1/nodes/checkpoints/transition-disposal-prepare-authorize", "/v1/nodes/checkpoints/transition-disposal-authorize", "/v1/nodes/checkpoints/transition-disposal-complete":
		return true
	case "/v1/nodes/checkpoints/transition-terminal-prepare-authorize", "/v1/nodes/checkpoints/transition-terminal-authorize", "/v1/nodes/checkpoints/transition-terminal-complete":
		return true
	case transitionAcceptPath:
		return true
	case "/v1/nodes/checkpoints/damage-fence-next", "/v1/nodes/checkpoints/damage-fence-authorize", "/v1/nodes/checkpoints/damage-fence-complete":
		return true
	case "/v1/nodes/checkpoints/resume-disposal-next", "/v1/nodes/checkpoints/resume-disposal-prepare-authorize", "/v1/nodes/checkpoints/resume-disposal-authorize", "/v1/nodes/checkpoints/resume-disposal-complete":
		return true
	case "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-next", "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-authorize", "/v1/nodes/checkpoints/ordinary-resume-cleanup-next", "/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize", "/v1/nodes/checkpoints/ordinary-resume-cleanup-complete":
		return true
	case "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-next", "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-next", "/v1/nodes/checkpoints/ordinary-resume-disposal-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-complete":
		return true
	case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-next", "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-complete":
		return true
	case "/v1/nodes/checkpoints/ordinary-resume-recovery-next", "/v1/nodes/checkpoints/ordinary-resume-recovery-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-complete":
		return true
	case "/v1/nodes/checkpoints/resume-retirement-prepare-authorize", "/v1/nodes/checkpoints/resume-retirement-authorize", "/v1/nodes/checkpoints/resume-retirement-complete", "/v1/nodes/checkpoints/resume-retirement-refuse":
		return true
	case "/v1/nodes/checkpoints/suspend-residue-next", "/v1/nodes/checkpoints/suspend-residue-authorize", "/v1/nodes/checkpoints/suspend-residue-complete":
		return true
	case "/v1/nodes/checkpoints/collect-authorize", "/v1/nodes/checkpoints/collect-complete", "/v1/nodes/checkpoints/cold-contained-recovery-authorize", "/v1/nodes/checkpoints/cold-contained-recovery-complete", "/v1/nodes/checkpoints/discovery-cancellation", "/v1/nodes/checkpoints/cold-launch-recovery-authorize", "/v1/nodes/checkpoints/cold-launch-recovery-complete", "/v1/nodes/checkpoints/cold-disposal-authorize", "/v1/nodes/checkpoints/cold-disposal-complete", "/v1/nodes/checkpoints/cold-next", "/v1/nodes/checkpoints/cold-authorize", "/v1/nodes/checkpoints/cold-complete", "/v1/nodes/checkpoints/refusal-probe", "/v1/nodes/checkpoints/refusal-observed", "/v1/nodes/checkpoints/resume-failure", "/v1/nodes/checkpoints/suspend-failure", "/v1/nodes/checkpoints/suspend-recovery-probe", "/v1/nodes/checkpoints/suspend-recovery-observed", "/v1/nodes/checkpoints/damage-probe", "/v1/nodes/checkpoints/damage-observed", "/v1/nodes/checkpoints/damage-startup-receipt", "/v1/nodes/checkpoints/damage-startup", "/v1/nodes/checkpoints/damage-startup-next", "/v1/nodes/checkpoints/damage-recovery-next", "/v1/nodes/checkpoints/damage-recovery-authorize", "/v1/nodes/checkpoints/suspend-abort-authorize", "/v1/nodes/checkpoints/suspend-abort-complete", "/v1/nodes/checkpoints/suspend-abort-refuse", "/v1/nodes/checkpoints/abort-authorize", "/v1/nodes/checkpoints/abort-complete", "/v1/nodes/checkpoints/recovery-probe", "/v1/nodes/checkpoints/recovery-observed", "/v1/nodes/checkpoints/cleanup-authorize", "/v1/nodes/checkpoints/cleanup-complete", "/v1/nodes/checkpoints/next", "/v1/nodes/checkpoints/discovery-authorize", "/v1/nodes/checkpoints/discovery-complete", "/v1/nodes/checkpoints/suspend-authorize", "/v1/nodes/checkpoints/suspend-complete", "/v1/nodes/checkpoints/resume-authorize", "/v1/nodes/checkpoints/resume-complete":
		return true
	}
	return false
}

// The outer machine router enforces POST/JSON, no browser credentials, and mTLS.
func (h *Handler) nodeCheckpointRequest(w http.ResponseWriter, r *http.Request) bool {
	if !isNodeCheckpointRoute(r.URL.Path) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/transition-terminal-") {
		return h.nodeCheckpointTransitionTerminalRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/transition-disposal-") {
		return h.nodeCheckpointTransitionDisposalRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/transition-ambiguous-disposal-") {
		return h.nodeCheckpointTransitionAmbiguousDisposalRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/transition-predecessor-disposal-") {
		return h.nodeCheckpointTransitionPredecessorDisposalRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/transition-ambiguous-") {
		return h.nodeCheckpointTransitionAmbiguousRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/transition-cleanup-") {
		return h.nodeCheckpointTransitionCleanupRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/transition-collect-") {
		return h.nodeCheckpointTransitionCollectRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/transition-ownership-observation-") {
		return h.nodeCheckpointTransitionObservationRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/transition-resume-") {
		return h.nodeCheckpointTransitionLaunchRequest(w, r)
	}
	if h.checkpointTransitionAccept(w, r) {
		return true
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/damage-fence-") {
		return h.nodeCheckpointDamageFenceRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/resume-disposal-") {
		return h.nodeCheckpointResumeDisposalRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-") {
		return h.nodeCheckpointOrdinaryRecoveryRepairRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/ordinary-resume-cleanup-") {
		return h.nodeCheckpointOrdinaryCleanupRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/ordinary-resume-disposal-") {
		return h.nodeCheckpointOrdinaryDisposalRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/ordinary-resume-recovery-") {
		return h.nodeCheckpointOrdinaryRecoveryRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/resume-retirement-") {
		return h.nodeCheckpointResumeRetirementRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/suspend-residue-") {
		return h.nodeCheckpointSuspendResidueDisposalRequest(w, r)
	}
	if strings.HasPrefix(r.URL.Path, "/v1/nodes/checkpoints/cold-") {
		return h.nodeCheckpointColdRequest(w, r)
	}
	leaf := r.TLS.PeerCertificates[0]
	if r.URL.Path == "/v1/nodes/checkpoints/discovery-cancellation" {
		var in struct {
			CheckpointID    string `json:"checkpoint_id"`
			DiscoverySHA256 string `json:"discovery_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.CheckpointDiscoveryCancellation(r.Context(), leaf, in.CheckpointID, in.DiscoverySHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, v)
		}
		return true
	}

	if r.URL.Path == "/v1/nodes/checkpoints/refusal-probe" {
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		probe, grant, e := h.machines.CheckpointRefusalProbe(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"probe": probe, "grant": grant})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/refusal-observed" {
		var in hostruntime.CheckpointResumeRefusalResult
		if !decodeFile(w, r, &in) {
			return true
		}
		observed, replay, e := h.machines.ObserveCheckpointRefusal(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"observation": observed, "replay": replay})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/damage-probe" {
		// CKP-10 S1: the read-only damage probe challenge of the node's own
		// pre-claim resume whose refusal probe got no helper observation.
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		probe, grant, e := h.machines.CheckpointDamageProbe(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"probe": probe, "grant": grant})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/damage-recovery-next" {
		var in struct {
			After string `json:"after"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		next, err := h.machines.NextDamageRecovery(r.Context(), leaf, in.After)
		if err != nil {
			machineError(w, err)
		} else {
			writeJSON(w, 200, map[string]any{"recovery": next})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/damage-recovery-authorize" {
		var in struct {
			DamageChallenge string `json:"damage_challenge"`
			CheckpointID    string `json:"checkpoint_id"`
			OperationID     string `json:"operation_id"`
			CommandSHA256   string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		grant, err := h.machines.AuthorizeDamageRecovery(r.Context(), leaf, in.CheckpointID, in.OperationID, in.CommandSHA256, in.DamageChallenge)
		if err != nil {
			machineError(w, err)
		} else {
			writeJSON(w, 200, map[string]any{"grant": grant})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/damage-startup-next" {
		var in struct {
			After string `json:"after"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		ref, err := h.machines.NextDamageStartup(r.Context(), leaf, in.After)
		if err != nil {
			machineError(w, err)
		} else {
			writeJSON(w, 200, map[string]any{"attempt": ref})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/damage-startup" {
		var in hostruntime.CheckpointDamageRecoveryResult
		if !decodeFile(w, r, &in) {
			return true
		}
		replay, err := h.machines.RecordDamageStartup(r.Context(), leaf, in)
		if err != nil {
			machineError(w, err)
		} else {
			writeJSON(w, 200, map[string]any{"result_sha256": in.SHA256(), "replay": replay})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/damage-startup-receipt" {
		var in struct {
			OperationID  string `json:"operation_id"`
			ResultSHA256 string `json:"result_sha256"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		if !decodeFile(w, r, &in) {
			return true
		}
		receipt, err := h.machines.LookupDamageStartup(r.Context(), leaf, in.OperationID, in.ResultSHA256)
		if err != nil {
			machineError(w, err)
		} else {
			writeJSON(w, 200, map[string]any{"receipt": receipt})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/damage-observed" {
		var in hostruntime.CheckpointDamageObservation
		if !decodeFile(w, r, &in) {
			return true
		}
		observed, replay, e := h.machines.ObserveCheckpointDamage(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"observation": observed, "replay": replay})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/resume-failure" {
		// CKP-12: diagnostic cause of the node's own failed resume attempt.
		// Recorded only; the answer carries no checkpoint or tenant state.
		// A valid report encodes to well under 1 KiB (the table CHECK is
		// 2 KiB); refuse anything larger before decoding.
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var in machines.CheckpointResumeFailureReport
		if !decodeFile(w, r, &in) {
			return true
		}
		replay, e := h.machines.RecordCheckpointResumeFailure(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"recorded": true, "replay": replay})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/suspend-failure" {
		// CKP-105 follow-up S1: the typed cause of the node's own suspend
		// that can no longer succeed. Recorded once; the answer carries no
		// checkpoint or tenant state. A valid report encodes to well under
		// 1 KiB; refuse anything larger before decoding.
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var in machines.SuspendFailureReport
		if !decodeFile(w, r, &in) {
			return true
		}
		replay, e := h.machines.RecordCheckpointSuspendFailure(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"recorded": true, "replay": replay})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/suspend-recovery-probe" {
		// CKP-105 follow-up S2: the read-only probe challenge of the node's
		// own suspend whose typed failure is recorded.
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var in struct {
			CheckpointID  string `json:"checkpoint_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		probe, grant, e := h.machines.CheckpointSuspendRecoveryProbe(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"probe": probe, "grant": grant})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/suspend-recovery-observed" {
		var in hostruntime.SuspendRecoveryObservation
		if !decodeFile(w, r, &in) {
			return true
		}
		observed, replay, e := h.machines.ObserveCheckpointSuspendRecovery(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"observation": observed, "replay": replay})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/suspend-abort-refuse" {
		// CKP-105 follow-up S4: the helper's typed, final refusal of the
		// node's own suspend abort. The checkpoint is held.
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var in machines.SuspendAbortRefusalReport
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.RefuseCheckpointSuspendAbort(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"checkpoint": v, "replayed": replay})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/recovery-probe" {
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		probe, grant, e := h.machines.CheckpointRecoveryProbe(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"probe": probe, "grant": grant})
		}
		return true
	}
	if r.URL.Path == "/v1/nodes/checkpoints/recovery-observed" {
		var in hostruntime.CheckpointRecoveryProbeResult
		if !decodeFile(w, r, &in) {
			return true
		}
		observed, replay, e := h.machines.ObserveCheckpointRecovery(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"observation": observed, "replay": replay})
		}
		return true
	}
	if strings.HasSuffix(r.URL.Path, "/next") {
		var in struct{}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.NextCheckpoint(r.Context(), leaf)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"checkpoint": v})
		}
		return true
	}
	if strings.HasSuffix(r.URL.Path, "-authorize") {
		var in struct {
			CheckpointID  string `json:"checkpoint_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/suspend-abort-authorize":
			g, e := h.machines.AuthorizeCheckpointSuspendAbort(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"grant": g})
			}
		case "/v1/nodes/checkpoints/abort-authorize":
			g, e := h.machines.AuthorizeCheckpointAbort(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"grant": g})
			}
		case "/v1/nodes/checkpoints/discovery-authorize":
			g, e := h.machines.AuthorizeCheckpointDiscovery(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"grant": g})
			}
		case "/v1/nodes/checkpoints/suspend-authorize":
			g, e := h.machines.AuthorizeSuspend(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"grant": g})
			}
		case "/v1/nodes/checkpoints/collect-authorize":
			g, e := h.machines.AuthorizeCheckpointCollect(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"grant": g})
			}
		case "/v1/nodes/checkpoints/cleanup-authorize":
			g, e := h.machines.AuthorizeCheckpointCleanup(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"grant": g})
			}
		case "/v1/nodes/checkpoints/resume-authorize":
			g, e := h.machines.AuthorizeResume(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"grant": g})
			}
		}
		return true
	}
	var v machines.CheckpointOperation
	var replay bool
	var e error
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/suspend-abort-complete":
		var in hostruntime.SuspendAbortResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.CompleteCheckpointSuspendAbort(r.Context(), leaf, in)
	case "/v1/nodes/checkpoints/abort-complete":
		var in hostruntime.CheckpointAbortResult
		if !decodeCheckpointCleanup(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.CompleteCheckpointAbort(r.Context(), leaf, in)
	case "/v1/nodes/checkpoints/discovery-complete":
		var in hostruntime.CheckpointDiscoveryResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.CompleteCheckpointDiscovery(r.Context(), leaf, in)
	case "/v1/nodes/checkpoints/suspend-complete":
		var in hostruntime.SuspendResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.CompleteSuspend(r.Context(), leaf, in)
	case "/v1/nodes/checkpoints/collect-complete":
		var in hostruntime.CheckpointCollectResult
		if !decodeCheckpointCleanup(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.CompleteCheckpointCollect(r.Context(), leaf, in)
	case "/v1/nodes/checkpoints/cleanup-complete":
		var in hostruntime.CheckpointCleanupResult
		if !decodeCheckpointCleanup(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.CompleteCheckpointCleanup(r.Context(), leaf, in)
	case "/v1/nodes/checkpoints/resume-complete":
		var in hostruntime.ResumeResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e = h.machines.CompleteResume(r.Context(), leaf, in)
	}
	if e != nil {
		machineError(w, e)
	} else {
		writeJSON(w, 200, map[string]any{"checkpoint": v, "replayed": replay})
	}
	return true
}

// A full 1024-generation cleanup pin set exceeds the ordinary64KiB control
// envelope; only this typed terminal receipt receives a bounded256KiB allowance.
func decodeCheckpointCleanup(w http.ResponseWriter, r *http.Request, value any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(&struct{}{}) != io.EOF {
		failure(w, 400, "invalid_request")
		return false
	}
	return true
}

// checkpointRouteAction maps an already-dispatched checkpoint route to a
// bounded action name for log correlation.
func checkpointRouteAction(p []string) string {
	if len(p) == 4 {
		switch p[3] {
		case "suspend", "resume", "checkpoint-abort", "checkpoint-suspend-abort", "checkpoint-delete", "collect", "cancel", "discovery-refresh":
			return p[3]
		}
	}
	return "other"
}

// A replay can include commands from other stages. Attribute only the operation
// for this request, before TenantView removes helper commands. Discovery refresh
// has no new operation. Cancellation and deletion use the store's admission
// ID because neither path necessarily sends a helper command.
func annotateCheckpointAdmission(r *http.Request, p []string, v *machines.CheckpointOperation) {
	action := checkpointRouteAction(p)
	c := telemetry.Correlation{Machine: v.MachineID, Node: v.NodeID}
	switch {
	case action == "suspend":
		c.Operation = v.Discovery.Source.SuspendOperationID
	case action == "resume" && v.ResumeCommand != nil:
		c.Operation = v.ResumeCommand.OperationID
	case action == "checkpoint-abort" && v.AbortCommand != nil:
		c.Operation = v.AbortCommand.OperationID
	case action == "checkpoint-suspend-abort" && v.SuspendAbortCommand != nil:
		c.Operation = v.SuspendAbortCommand.OperationID
	case action == "checkpoint-delete" || action == "cancel":
		c.Operation = v.AdmissionOperationID
	case action == "collect" && v.CollectCommand != nil:
		c.Operation = v.CollectCommand.OperationID
	}
	telemetry.Annotate(r.Context(), c, "checkpoint."+action)
}

// annotateRecovery accepts the store action constant and the operation
// admitted by this request. A prior operation may share the same machine.
func annotateRecovery(r *http.Request, action, operation, machine, node string) {
	telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: operation, Machine: machine, Node: node}, action)
}
