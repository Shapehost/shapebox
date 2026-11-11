//go:build !linux

package hostruntime

import "context"

func qualificationFenceResidue(context.Context, Profile, string) error { return ErrRecoveryRequired }

func qualificationIdleResidue(context.Context, Profile) error { return ErrRecoveryRequired }
