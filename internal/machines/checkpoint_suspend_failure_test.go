package machines

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// A suspend cause is never a resume report, ordinary or transition
// (CKP-105 follow-up S1), and a resume cause is never a suspend report.
func TestCheckpointResumeFailureRejectsSuspendCause(t *testing.T) {
	base := CheckpointResumeFailureReport{Version: 1, CheckpointID: strings.Repeat("c", 32), OperationID: strings.Repeat("d", 32), CommandSHA256: strings.Repeat("e", 64), Cause: hostruntime.FailureCause{Version: 1, Stage: "snapshot_load", Class: "unknown"}}
	if !base.Valid() {
		t.Fatal("valid resume report refused")
	}
	for _, cause := range []hostruntime.FailureCause{{Version: 1, Stage: "snapshot_create", Class: "deadline_exceeded"}, {Version: 1, Stage: "unknown", Class: hostruntime.SuspendIntentRetainedClass}} {
		for _, kind := range []string{"", ResumeAttemptTransition} {
			r := base
			r.Cause = cause
			if kind != "" {
				r.AttemptKind, r.Phase = kind, "launch"
			}
			if r.Valid() {
				t.Fatalf("resume report with suspend cause %+v (kind %q) accepted", cause, kind)
			}
		}
	}
	s := SuspendFailureReport{Version: 1, CheckpointID: base.CheckpointID, OperationID: base.OperationID, CommandSHA256: base.CommandSHA256, Cause: hostruntime.FailureCause{Version: 1, Stage: "copy", Class: "unknown"}}
	if !s.Valid() {
		t.Fatal("valid suspend report refused")
	}
	for name, cause := range map[string]hostruntime.FailureCause{
		"resume stage":     {Version: 1, Stage: "snapshot_load", Class: "unknown"},
		"pre-intent":       {Version: 1, Stage: "unknown", Class: "busy"},
		"transition stage": {Version: 1, Stage: "transition_route", Class: "unknown"},
	} {
		bad := s
		bad.Cause = cause
		if bad.Valid() {
			t.Fatal(name, "accepted")
		}
	}
	// The tenant summary carries only the enums.
	raw, _ := json.Marshal(CheckpointSuspendFailureSummary{Stage: "copy", Class: "unknown"})
	if strings.Contains(string(raw), "errno") || strings.Contains(string(raw), "message") {
		t.Fatal(string(raw))
	}
}
