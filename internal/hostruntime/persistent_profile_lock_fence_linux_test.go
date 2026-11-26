//go:build linux

package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// persistentProfileLock is exempt from the static owner-lock guard
// (TestOwnerLockGuardRejectsUnfencedPrimitives): the guard trusts it to apply
// recoveryAdmissionFence. Many entry points also fence on their own, so a
// wrapper that dropped the fence passed every other test. This pins the
// wrapper itself: a retained reboot-recovery entry for the root refuses the
// owner lock with ErrRecoveryRequired and releases it.
func TestPersistentProfileLockAppliesRebootRecoveryFence(t *testing.T) {
	base := t.TempDir()
	root, state := filepath.Join(base, "root"), filepath.Join(base, "recovery-state")
	for _, dir := range []string{root, state} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	identity, err := RecoveryRegistryIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	p := WithRecoveryState(Profile{Workspace: root}, state, identity)
	lock, err := persistentProfileLock(p)
	if err != nil {
		t.Fatal("unfenced root refused", err)
	}
	if err = lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(state, rebootRootKey(root)), 0700); err != nil {
		t.Fatal(err)
	}
	if lock, err = persistentProfileLock(p); !errors.Is(err, ErrRecoveryRequired) {
		if lock != nil {
			lock.Close()
		}
		t.Fatalf("owner lock taken on a reboot-fenced root: %v", err)
	}
	// The refused attempt must not keep the workspace lock.
	held, err := persistentLock(root)
	if err != nil {
		t.Fatal("refused attempt kept the owner lock", err)
	}
	held.Close()
}
