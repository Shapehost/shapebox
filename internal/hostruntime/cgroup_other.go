//go:build !linux

package hostruntime

import "context"

func PrepareDelegatedCgroups(context.Context, Profile, ...FleetLimits) error { return ErrInvalid }
