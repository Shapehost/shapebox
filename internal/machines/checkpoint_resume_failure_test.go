package machines

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CKP-12: the optional attempt_kind and phase of a resume failure report.
// An ordinary report keeps the #663 shape exactly and never names a
// transition-only stage; a transition report names its phase.
func TestCheckpointResumeFailureReportKinds(t *testing.T) {
	ordinary := CheckpointResumeFailureReport{Version: 1, CheckpointID: strings.Repeat("a", 32), OperationID: strings.Repeat("b", 32), CommandSHA256: strings.Repeat("c", 64), Cause: hostruntime.FailureCause{Version: 1, Stage: "guest_ready", Class: "deadline_exceeded"}}
	if !ordinary.Valid() {
		t.Fatal("ordinary report refused")
	}
	transition := ordinary
	transition.AttemptKind, transition.Phase = ResumeAttemptTransition, "launch"
	transition.Cause.Stage = "transition_payload"
	if !transition.Valid() {
		t.Fatal("transition report refused")
	}
	prepare := transition
	prepare.Phase = "prepare"
	if !prepare.Valid() {
		t.Fatal("prepare report refused")
	}
	shared := transition
	shared.Cause.Stage = "network_rebind"
	if !shared.Valid() {
		t.Fatal("transition report with a shared runtime stage refused")
	}
	for name, mutate := range map[string]func(*CheckpointResumeFailureReport){
		"ordinary phase":            func(r *CheckpointResumeFailureReport) { r.AttemptKind, r.Phase = "", "launch" },
		"ordinary transition stage": func(r *CheckpointResumeFailureReport) { r.AttemptKind, r.Phase = "", "" },
		"kind":                      func(r *CheckpointResumeFailureReport) { r.AttemptKind = "Transition" },
		"phase":                     func(r *CheckpointResumeFailureReport) { r.Phase = "lookup" },
		"no phase":                  func(r *CheckpointResumeFailureReport) { r.Phase = "" },
		"cause":                     func(r *CheckpointResumeFailureReport) { r.Cause.Message = "open /etc/shadow" },
		"digest":                    func(r *CheckpointResumeFailureReport) { r.CommandSHA256 = strings.Repeat("C", 64) },
	} {
		r := transition
		mutate(&r)
		if r.Valid() {
			t.Fatalf("%s accepted: %+v", name, r)
		}
	}
	raw, _ := json.Marshal(transition)
	if !strings.Contains(string(raw), `"attempt_kind":"transition","phase":"launch","cause":`) {
		t.Fatal("transition wire form", string(raw))
	}
	raw, _ = json.Marshal(ordinary)
	if strings.Contains(string(raw), "attempt_kind") || strings.Contains(string(raw), "phase") {
		t.Fatal("ordinary wire form gained a field", string(raw))
	}
	// The table CHECK is 2 KiB and the route bound 4 KiB; the largest
	// valid transition report stays well below both.
	big := transition
	big.Cause = hostruntime.FailureCause{Version: 1, Stage: "transition_source_fence", Class: "recovery_required", Errno: 4095, ErrnoName: "E" + strings.Repeat("Z", 15), Message: strings.Repeat("a", hostruntime.MaxFailureCauseMessage)}
	if raw, _ = json.Marshal(big); !big.Valid() || len(raw) > 1024 {
		t.Fatal("largest report", big.Valid(), len(raw))
	}
}
