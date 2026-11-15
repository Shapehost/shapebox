//go:build linux

package hostruntime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRebootSmokeDispatchRejectsPublishedRootFence(t *testing.T) {
	q, _ := inventoryFixture(t)
	state := filepath.Join(q.Root.AllowedParent.Path, "smoke-recovery-state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	identity, err := RecoveryRegistryIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	p := WithRecoveryState(q.FleetProfile, state, identity)
	if err := recoveryAdmissionFence(p); err != nil {
		t.Fatal("fresh registry", err)
	}
	// Model a long-lived non-fleet helper: it was admitted before another
	// recovery executor durably published this retained root's fence.
	if err := os.Mkdir(filepath.Join(state, rebootRootKey(p.Workspace)), 0700); err != nil {
		t.Fatal(err)
	}
	assertRebootSmokeDispatchBlocked(t, p, &fakeRunner{})
}
