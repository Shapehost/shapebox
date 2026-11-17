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

// CheckpointResumeDiagnostic returns only enums, never error text, guest output,
// paths, grants or request bodies. Unknown error implementations remain opaque.
func CheckpointResumeDiagnostic(err error) (stage, class, probe string) {
	stage, class = "unknown", "unknown"
	var failure *CheckpointResumeFailure
	if errors.As(err, &failure) && failure != nil {
		switch failure.Stage {
		case "fleet_validation", "fleet_source", "fleet_lookup", "fleet_profile", "fleet_entries", "fleet_capacity", "fleet_runtime", "fleet_alias", "fleet_activity",
			"manager_validation", "manager_profile", "manager_open", "manager_receipt", "manager_source", "manager_projection", "manager_compatibility", "manager_store", "manager_ownership", "manager_fence", "manager_claim", "manager_intent", "backend_start", "backend_contract", "manager_inspect", "runtime_identity", "result_validation", "ownership_running", "resume_receipt",
			"runtime_cgroup", "runtime_workspace", "runtime_artifacts", "runtime_network", "runtime_preparation", "runtime_spawn", "runtime_api", "runtime_launch_receipt", "snapshot_load", "guest_ready", "clock_sync", "guest_identity", "network_rebind", "block_probe", "network_probe", "runtime_inspect":
			stage = failure.Stage
		}
		if stage == "network_probe" {
			switch failure.Probe {
			case "gateway-mac-observation", "net-config", "dns-allow", "http-allow", "tcp443-allow", "private-deny", "metadata-deny", "gateway-deny", "port-deny", "inter-vm-deny", "spoof-ip-config", "spoof-ip-deny", "ipv6-config", "ipv6-deny", "restore-ip", "spoof-mac-deny", "restore-network":
				probe = failure.Probe
			}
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
