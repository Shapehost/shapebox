package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRebootSmokeDispatchFailsClosedBeforeCallbacks(t *testing.T) {
	p, runner := fixture(t)
	p = WithRecoveryState(p, filepath.Join(t.TempDir(), "missing-registry"), ObjectIdentity{Device: 1, Inode: 1})
	assertRebootSmokeDispatchBlocked(t, p, runner)
}

func assertRebootSmokeDispatchBlocked(t *testing.T, p Profile, runner *fakeRunner) {
	t.Helper()
	observed, residue := false, false
	_, err := run(context.Background(), p, testID, runner, func(context.Context, Profile) (HostGeneration, error) {
		observed = true
		return HostGeneration{}, errors.New("observer must not run")
	})
	if !errors.Is(err, ErrRecoveryRequired) || observed || runner.calls != 0 {
		t.Fatalf("smoke crossed fence: err=%v observed=%v runner=%d", err, observed, runner.calls)
	}
	_, err = fence(context.Background(), p, testID, func(Profile) error { residue = true; return nil })
	if !errors.Is(err, ErrRecoveryRequired) || residue {
		t.Fatalf("fence crossed registry: err=%v residue=%v", err, residue)
	}
	if _, err := os.Lstat(filepath.Join(p.Workspace, "operations")); !os.IsNotExist(err) {
		t.Fatalf("dispatch mutated journal: %v", err)
	}
}
