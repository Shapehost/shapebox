//go:build !linux

package hostruntime

import "context"

func qualificationFenceResidue(context.Context, Profile, string) error { return ErrRecoveryRequired }

func qualificationIdleResidue(context.Context, Profile) error { return ErrRecoveryRequired }

// Qualification never runs off Linux, so there is no history to retain.
func (f *PersistentFleet) pruneQualificationHistoryLocked(context.Context, string) error { return nil }

// Tenant network pools exist only on Linux.
func (f *PersistentFleet) pruneTenantNetworkHistoryLocked(context.Context) (tenantNetworkPruneResult, error) {
	return tenantNetworkPruneResult{}, nil
}

type tenantNetworkPruneResult struct{ Occupancy TenantNetworkPoolOccupancy }
