//go:build !linux

package hostruntime

import (
	"context"
	"errors"
	"os"
)

func persistentLock(string) (*os.File, error) {
	return nil, errors.New("persistent runtime requires Linux")
}
func persistentLockAt(*os.File) (*os.File, error) {
	return nil, errors.New("persistent runtime requires Linux")
}
func persistentAdmission(Profile, int, uint64) error {
	return errors.New("persistent runtime requires Linux")
}
func startPersistentSession(context.Context, Profile, string, string) (persistentBackend, error) {
	return nil, errors.New("persistent runtime requires Linux")
}
func persistentDeleteResourcesAbsent(string) error { return ErrRecoveryRequired }
func persistentDeletedAbsent(string, string) error { return ErrRecoveryRequired }
func removePersistentOwned(string, string) error   { return ErrRecoveryRequired }

func sealRetainedPair(context.Context, Profile, string) (retainedDiskSeal, retainedDiskSeal, error) {
	return retainedDiskSeal{}, retainedDiskSeal{}, ErrRecoveryRequired
}
func prepareRestartHandoff(context.Context, Profile, restartPhase) error { return ErrRecoveryRequired }
func startPreparedPersistentSession(context.Context, Profile, string, string) (persistentBackend, error) {
	return nil, ErrRecoveryRequired
}
func retiredRestartCount(string, map[string]PersistentStatus) (int, error) {
	return 0, ErrRecoveryRequired
}

func startContainedPreparedPersistentSession(context.Context, Profile, string, string) (persistentBackend, error) {
	return nil, ErrRecoveryRequired
}
