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
func persistentAdmission(Profile, int) error { return errors.New("persistent runtime requires Linux") }
func startPersistentSession(context.Context, Profile, string) (persistentBackend, error) {
	return nil, errors.New("persistent runtime requires Linux")
}
func persistentDeleteResourcesAbsent(string) error { return ErrRecoveryRequired }
func persistentDeletedAbsent(string, string) error { return ErrRecoveryRequired }
func removePersistentOwned(string, string) error   { return ErrRecoveryRequired }
