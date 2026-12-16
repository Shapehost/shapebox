package hostruntime

import (
	"context"
	"errors"
	"os"
)

// CheckpointResumeFailure preserves the original error for callers while naming
// a fixed host-side gate. Neither Err.Error() nor arbitrary Stage/Probe strings
// are safe to log; use CheckpointResumeDiagnostic at the helper boundary.
type CheckpointResumeFailure struct {
	Stage string
	Probe string
	Err   error
}

func (e *CheckpointResumeFailure) Error() string { return e.Err.Error() }
func (e *CheckpointResumeFailure) Unwrap() error { return e.Err }
func checkpointResumeFailure(stage string, err error) error {
	if err == nil {
		return nil
	}
	var existing *CheckpointResumeFailure
	if errors.As(err, &existing) {
		return err
	}
	return &CheckpointResumeFailure{Stage: stage, Err: err}
}

// The fixed enum sets of CheckpointResumeDiagnostic. FailureCause.Valid
// accepts exactly these values, so a cause read back from the helper or the
// node can never carry a value the helper's own projection could not emit.
var resumeDiagnosticStages = enumSet("fleet_validation", "fleet_source", "fleet_lookup", "fleet_profile", "fleet_entries", "fleet_capacity", "fleet_runtime", "fleet_alias", "fleet_activity",
	"manager_validation", "manager_profile", "manager_open", "manager_receipt", "manager_source", "manager_projection", "manager_compatibility", "manager_store", "manager_ownership", "manager_fence", "manager_claim", "manager_intent", "backend_start", "backend_contract", "manager_inspect", "runtime_identity", "result_validation", "ownership_running", "resume_receipt",
	"runtime_cgroup", "runtime_workspace", "runtime_artifacts", "runtime_network", "runtime_preparation", "runtime_spawn", "runtime_api", "runtime_launch_receipt", "snapshot_load", "guest_ready", "clock_sync", "guest_identity", "network_rebind", "block_probe", "network_probe", "runtime_inspect")
var resumeDiagnosticProbes = enumSet("gateway-mac-observation", "net-config", "dns-allow", "http-allow", "tcp443-allow", "deny-probe-table", "deny-probe-cleanup", "private-deny", "metadata-deny", "gateway-deny", "port-deny", "inter-vm-deny", "spoof-ip-config", "spoof-ip-deny", "ipv6-config", "ipv6-deny", "restore-ip", "spoof-mac-deny", "restore-network")
var resumeDiagnosticClasses = enumSet("unknown", "deadline_exceeded", "canceled", "recovery_required", "busy", "profile_conflict", "invalid", "not_found", "permission")

// transitionResumeStages name the transition resume steps before the shared
// runtime boot stages (CKP-12). They appear only in transition causes and
// the transition journal event, never in the v1 checkpoint_resume_failure
// event, whose stage set the frozen lab parser lists.
var transitionResumeStages = enumSet("transition_validation", "transition_route", "transition_provenance", "transition_absence", "transition_payload", "transition_session", "transition_authority", "transition_source_fence", "transition_journal", "transition_generation")

func enumSet(values ...string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, v := range values {
		out[v] = true
	}
	return out
}

// CheckpointResumeDiagnostic returns only enums, never error text, guest output,
// paths, grants or request bodies. Unknown error implementations remain opaque.
func CheckpointResumeDiagnostic(err error) (stage, class, probe string) {
	stage, class = "unknown", "unknown"
	var failure *CheckpointResumeFailure
	if errors.As(err, &failure) && failure != nil {
		if resumeDiagnosticStages[failure.Stage] {
			stage = failure.Stage
		}
		if stage == "network_probe" && resumeDiagnosticProbes[failure.Probe] {
			probe = failure.Probe
		}
		err = failure.Err
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		class = "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		class = "canceled"
	case errors.Is(err, ErrRecoveryRequired):
		class = "recovery_required"
	case errors.Is(err, ErrBusy):
		class = "busy"
	case errors.Is(err, ErrProfileConflict):
		class = "profile_conflict"
	case errors.Is(err, ErrInvalid):
		class = "invalid"
	case errors.Is(err, os.ErrNotExist):
		class = "not_found"
	case errors.Is(err, os.ErrPermission):
		class = "permission"
	}
	return
}
