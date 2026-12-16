package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCheckpointResumeDiagnosticPreservesStageAndCause(t *testing.T) {
	cause := fmt.Errorf("guest output SECRET /private/path: %w", context.DeadlineExceeded)
	inner := &CheckpointResumeFailure{Stage: "network_probe", Probe: "http-allow", Err: cause}
	err := checkpointResumeFailure("backend_start", errors.Join(fmt.Errorf("wrapped: %w", inner), ErrRecoveryRequired))
	stage, class, probe := CheckpointResumeDiagnostic(err)
	if stage != "network_probe" || class != "deadline_exceeded" || probe != "http-allow" || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("lost primary stage/cause %q %q %q", stage, class, probe)
	}
	if !strings.Contains(err.Error(), "SECRET") {
		t.Fatal("original error contract changed")
	}
	for _, e := range []error{errors.New("SECRET"), &CheckpointResumeFailure{Stage: "SECRET", Probe: "SECRET", Err: errors.New("SECRET")}} {
		s, c, p := CheckpointResumeDiagnostic(e)
		if s != "unknown" || c != "unknown" || p != "" {
			t.Fatal("untrusted text escaped enum projection")
		}
	}
	if checkpointResumeFailure("manager_validation", nil) != nil {
		t.Fatal("successful operation changed")
	}
}
func TestCheckpointResumeDiagnosticActualManagerRefusal(t *testing.T) {
	m, _, c, backend := checkpointManagerFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := m.Resume(ctx, c)
	stage, class, _ := CheckpointResumeDiagnostic(err)
	if stage != "manager_validation" || class != "canceled" || backend.calls != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("refusal changed: %s %s %v", stage, class, err)
	}
	c.ProfileSHA256 = strings.Repeat("f", 64)
	_, err = m.Resume(context.Background(), c)
	stage, class, _ = CheckpointResumeDiagnostic(err)
	if stage != "manager_profile" || class != "profile_conflict" || backend.calls != 0 {
		t.Fatalf("profile refusal changed: %s %s %v", stage, class, err)
	}
}

func TestCheckpointResumeDiagnosticDenyTable(t *testing.T) {
	for _, label := range []string{"deny-probe-table", "deny-probe-cleanup"} {
		for _, project := range []func(error) FailureCause{CheckpointResumeFailureCause, TransitionResumeFailureCause} {
			failure := &CheckpointResumeFailure{Stage: "network_probe", Probe: label, Err: errors.New("SECRET")}
			want := FailureCause{Version: FailureCauseVersion, Stage: "network_probe", Class: "unknown", Probe: label}
			if got := project(failure); got != want || !got.Valid() {
				t.Fatalf("unexpected projection for %s: %+v", label, got)
			}
			failure.Stage = "network_rebind"
			want.Stage = failure.Stage
			if project(failure).Probe != "" || want.Valid() {
				t.Fatal("accepted deny probe outside network qualification")
			}
			failure.Stage, failure.Probe = "network_probe", label+"-extra"
			want.Stage, want.Probe = failure.Stage, failure.Probe
			if project(failure).Probe != "" || want.Valid() {
				t.Fatal("accepted unlisted probe suffix")
			}
		}
	}
}
