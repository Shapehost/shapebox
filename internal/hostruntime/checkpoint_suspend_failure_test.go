package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// CKP-105 follow-up S1: every suspend step after the intent names itself, the
// innermost tag wins, the retained-intent refusal has its own class, and the
// cause never carries error text.
func TestCheckpointSuspendFailureStageMapping(t *testing.T) {
	cut := fmt.Errorf("firecracker PUT /snapshot/create: %s: %w", failureSecret, context.DeadlineExceeded)
	for _, stage := range SuspendFailureStages() {
		c := CheckpointSuspendFailureCause(checkpointSuspendFailure(stage, cut))
		if !c.Valid() || c.Stage != stage || c.Class != "deadline_exceeded" || strings.Contains(c.Message, "GUEST_SECRET") {
			t.Fatalf("%s: cause %+v", stage, c)
		}
		if !SuspendFailureCauseRetained(c) || !SuspendOnlyStage(stage) || TransitionOnlyStage(stage) {
			t.Fatalf("%s: not a retained suspend stage", stage)
		}
		if !errors.Is(checkpointSuspendFailure(stage, cut), context.DeadlineExceeded) {
			t.Fatalf("%s: tag hides the error", stage)
		}
	}
	if len(SuspendFailureStages()) != len(suspendFailureStages) {
		t.Fatal("stage list and set differ")
	}
	// The innermost step wins over the manager's outer default.
	inner := checkpointSuspendFailure("snapshot_create", withHostDetail("checkpoint snapshot create", cut))
	if c := CheckpointSuspendFailureCause(checkpointSuspendFailure("pre_pause", inner)); c.Stage != "snapshot_create" || c.Message != "checkpoint snapshot create" {
		t.Fatalf("outer tag replaced the inner one: %+v", c)
	}
	if checkpointSuspendFailure("copy", nil) != nil {
		t.Fatal("nil error tagged")
	}
	// An unknown stage string is never emitted.
	if c := CheckpointSuspendFailureCause(&CheckpointSuspendFailure{Stage: "guest_secret", Err: cut}); c.Stage != "unknown" {
		t.Fatalf("unknown stage emitted: %+v", c)
	}
	// The retained-intent refusal: class intent_retained, stage unknown, and
	// it still matches ErrRecoveryRequired for every existing caller.
	retained := fmt.Errorf("%s: %w", failureSecret, ErrSuspendIntentRetained)
	c := CheckpointSuspendFailureCause(retained)
	if !c.Valid() || c.Stage != "unknown" || c.Class != SuspendIntentRetainedClass || c.Message != "" || !SuspendFailureCauseRetained(c) {
		t.Fatalf("retained cause %+v", c)
	}
	if !errors.Is(retained, ErrRecoveryRequired) || errors.Is(ErrRecoveryRequired, ErrSuspendIntentRetained) {
		t.Fatal("ErrSuspendIntentRetained must refine ErrRecoveryRequired")
	}
	// A plain recovery-required refusal before the intent is not retained.
	if c := CheckpointSuspendFailureCause(ErrRecoveryRequired); c.Class != "recovery_required" || c.Stage != "unknown" || SuspendFailureCauseRetained(c) {
		t.Fatalf("pre-intent refusal %+v", c)
	}
	// The resume projection never names a suspend stage.
	if stage, _, _ := CheckpointResumeDiagnostic(checkpointSuspendFailure("copy", cut)); stage != "unknown" {
		t.Fatal("resume diagnostic read a suspend stage", stage)
	}
}

// The cause's fixed sets: intent_retained only with stage unknown, and the
// bounded header encoding stays well under the client's 512-byte bound.
func TestFailureCauseSuspendEnums(t *testing.T) {
	valid := FailureCause{Version: 1, Stage: "snapshot_create", Class: "deadline_exceeded", Errno: 110, ErrnoName: "ETIMEDOUT", Message: strings.Repeat("a", MaxFailureCauseMessage)}
	if !valid.Valid() {
		t.Fatal("valid suspend cause refused")
	}
	raw, _ := json.Marshal(valid)
	if len(raw) > 400 {
		t.Fatalf("largest suspend cause encodes to %d bytes", len(raw))
	}
	for name, c := range map[string]FailureCause{
		"retained with a stage": {Version: 1, Stage: "pause", Class: SuspendIntentRetainedClass},
		"unknown class":         {Version: 1, Stage: "copy", Class: "retained"},
		"unknown stage":         {Version: 1, Stage: "suspend", Class: "unknown"},
		"probe on suspend":      {Version: 1, Stage: "copy", Class: "unknown", Probe: "net-config"},
	} {
		if c.Valid() {
			t.Fatalf("%s accepted", name)
		}
	}
	if (FailureCause{Version: 1, Stage: "unknown", Class: SuspendIntentRetainedClass}).Valid() != true {
		t.Fatal("intent_retained refused")
	}
	// Only post-intent causes are retained.
	for _, c := range []FailureCause{{Version: 1, Stage: "unknown", Class: "profile_conflict"}, {Version: 1, Stage: "manager_claim", Class: "recovery_required"}, {Version: 1, Stage: "transition_route", Class: "unknown"}} {
		if SuspendFailureCauseRetained(c) {
			t.Fatalf("%+v counted as retained", c)
		}
	}
}

// The typed lookup answer's shape: fixed scope, distinct operations, and a
// stage/class pair that is either unknown/unknown or a retained cause.
func TestSuspendUnsettledRuntimeValid(t *testing.T) {
	ok := SuspendUnsettledRuntime{Version: 1, Scope: "persistent_runtime_suspend_unsettled", OperationID: strings.Repeat("a", 32), CommandSHA256: strings.Repeat("b", 64), SuspendOperationID: strings.Repeat("d", 32), CheckpointID: strings.Repeat("c", 32), Stage: "snapshot_create", Class: "deadline_exceeded"}
	if !ok.Valid() {
		t.Fatal("valid answer refused")
	}
	unknown := ok
	unknown.Stage, unknown.Class = "unknown", "unknown"
	if !unknown.Valid() {
		t.Fatal("unknown answer refused")
	}
	for name, mutate := range map[string]func(*SuspendUnsettledRuntime){
		"scope":        func(s *SuspendUnsettledRuntime) { s.Scope = "persistent_runtime_suspended" },
		"version":      func(s *SuspendUnsettledRuntime) { s.Version = 2 },
		"same op":      func(s *SuspendUnsettledRuntime) { s.SuspendOperationID = s.OperationID },
		"checkpoint":   func(s *SuspendUnsettledRuntime) { s.CheckpointID = "x" },
		"digest":       func(s *SuspendUnsettledRuntime) { s.CommandSHA256 = "b" },
		"pre-intent":   func(s *SuspendUnsettledRuntime) { s.Stage, s.Class = "unknown", "profile_conflict" },
		"resume stage": func(s *SuspendUnsettledRuntime) { s.Stage = "snapshot_load" },
		"half unknown": func(s *SuspendUnsettledRuntime) { s.Stage = "unknown" },
	} {
		s := ok
		mutate(&s)
		if s.Valid() {
			t.Fatalf("%s accepted", name)
		}
	}
	e := &SuspendUnsettledRuntimeError{Runtime: ok}
	if !errors.Is(e, ErrRuntimeSuspendUnsettled) || errors.Is(e, ErrRecoveryRequired) || errors.Is(e, ErrRuntimeSuspended) {
		t.Fatal("unsettled answer matches another state")
	}
	if !strings.Contains(e.Error(), ok.CheckpointID) || !strings.Contains(e.Error(), "snapshot_create") || strings.Contains(e.Error(), "helper probe rejected") {
		t.Fatal(e.Error())
	}
}
