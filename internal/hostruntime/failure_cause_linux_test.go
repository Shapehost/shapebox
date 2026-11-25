//go:build linux

package hostruntime

import (
	"context"
	"strings"
	"testing"
)

// A real failed bounded command keeps its historical text and gains only its
// program name and exit status; its stderr never reaches the cause.
func TestBoundedCommandFailureKeepsExitStatusOnly(t *testing.T) {
	_, err := networkCommand(context.Background(), "", "/bin/sh", "-c", "echo GUEST_SECRET /private/path >&2; exit 3")
	if err == nil || err.Error() != "bounded network command failed" {
		t.Fatal("command error text changed", err)
	}
	c := CheckpointResumeFailureCause(checkpointResumeFailure("runtime_network", err))
	if c.Stage != "runtime_network" || c.Message != "sh exit 3" || !c.Valid() {
		t.Fatalf("lost command status: %+v", c)
	}
	if strings.Contains(c.Message, "SECRET") || strings.Contains(c.Message, "private") {
		t.Fatal("stderr leaked")
	}
}

// The restore gate route step (the 13345 failure boundary) names itself.
func TestRestoreGateFailureNamesItsStep(t *testing.T) {
	for _, step := range []struct{ fail, want string }{{"up", "restore gate link up: sh exit 2"}, {"add", "restore gate guest route: sh exit 2"}} {
		n := &PersistentNetwork{claim: poolClaim{Slot: 1}, net: &smokeNetwork{outer: "acpo0123456789", executor: func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
			for _, a := range args {
				if a == step.fail {
					return networkCommand(ctx, "", "/bin/sh", "-c", "echo 'Nexthop has invalid gateway' >&2; exit 2")
				}
			}
			return nil, nil
		}}}
		err := n.openRestoreGate(context.Background())
		c := CheckpointResumeFailureCause(checkpointResumeFailure("network_rebind", err))
		if err == nil || err.Error() != "bounded network command failed" || c.Stage != "network_rebind" || c.Message != step.want {
			t.Fatalf("%s: %v %+v", step.fail, err, c)
		}
	}
}
