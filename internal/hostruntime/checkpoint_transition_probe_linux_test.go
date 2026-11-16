//go:build linux

package hostruntime

import (
	"context"
	"os"
	"testing"
)

func TestTransitionProbeRejectsLiveAndReusedPID(t *testing.T) {
	self, err := ownershipProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	reused := self
	reused.StartTicks++
	for _, identity := range []ProcessIdentity{self, reused} {
		if err := transitionProbeProcessesAbsent(context.Background(), identity, identity); err == nil {
			t.Fatal("accepted extant PID", identity)
		}
	}
}
