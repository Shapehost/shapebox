//go:build !linux

package hostruntime

import "os"

func fleetHostCapacity(string, int64, int64) error { return ErrRecoveryRequired }

func fleetIdentityLock(FleetLimits) (*os.File, error) { return nil, ErrRecoveryRequired }

func fleetHostResourceCapacity(string, int64, int64) error { return ErrRecoveryRequired }

func fleetIdentityIntact(*os.File, FleetLimits) bool { return false }
