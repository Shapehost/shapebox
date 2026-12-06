package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A suspend failure names where it stopped through host-authored details only
// (W3″: the snapshot create was cut at the 2 s per-call bound and the helper
// journal held no line), and never carries error text.
func TestCheckpointSuspendFailureCause(t *testing.T) {
	cut := fmt.Errorf("firecracker PUT /snapshot/create: %s: %w", failureSecret, context.DeadlineExceeded)
	for _, tc := range []struct {
		name    string
		err     error
		class   string
		message string
	}{
		{"snapshot deadline", withHostDetail("checkpoint snapshot create", cut), "deadline_exceeded", "checkpoint snapshot create"},
		{"pause refused", withHostDetail("checkpoint pause", fmt.Errorf("%s: %w", failureSecret, ErrRecoveryRequired)), "recovery_required", "checkpoint pause"},
		{"retained intent", fmt.Errorf("%s: %w", failureSecret, ErrRecoveryRequired), "recovery_required", ""},
		{"busy", ErrBusy, "busy", ""},
		{"opaque", errors.New(failureSecret), "unknown", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := CheckpointSuspendFailureCause(tc.err)
			if !c.Valid() || c.Stage != "unknown" || c.Class != tc.class || c.Message != tc.message || c.Probe != "" {
				t.Fatalf("cause %+v", c)
			}
			if strings.Contains(c.Message, "GUEST_SECRET") || strings.Contains(c.Message, "/private") {
				t.Fatal("error text leaked into the cause")
			}
		})
	}
	if c := CheckpointSuspendFailureCause(nil); !c.Valid() || c.Stage != "response_validation" || c.Class != "invalid_result" {
		t.Fatalf("nil error cause %+v", c)
	}
}
