// Package serviceupgrade holds the pure, decision-free pieces of the node-service
// upgrade (docs/design/node-service-upgrade.md, INS-01). Nothing here touches a node,
// a unit, a journal or the control plane: callers pass in what they observed and get a
// verdict. The fresh-install path (internal/serviceinstall) does not import it.
package serviceupgrade

import (
	"errors"

	"github.com/ccycv/agents-cloud/internal/release"
)

var (
	// ErrReleaseCompatMissing: the target release carries no compatibility record
	// (design §3.2: such a release can be an upgrade source, never a target).
	ErrReleaseCompatMissing = errors.New("release_compat_missing: an upgrade target must carry share/agents-cloud/compat.json")
	// ErrDowngradeNotAcknowledged: the target is older than the installed release
	// and the plan does not say --downgrade.
	ErrDowngradeNotAcknowledged = errors.New("downgrade_not_acknowledged: the target is older than the installed release")
	// ErrDowngradeNotNeeded: --downgrade was given for a target that is not older,
	// so the acknowledgement would be recorded for a change it does not describe.
	ErrDowngradeNotNeeded = errors.New("downgrade_not_needed: the target is not older than the installed release")
	// ErrVersionOrderAmbiguous: two different versions have equal precedence (they
	// differ only in build metadata), so neither "upgrade" nor "downgrade" holds.
	ErrVersionOrderAmbiguous = errors.New("version_order_ambiguous: target and installed differ only in build metadata")
	// ErrBelowRollbackFloor: a release that ran since the target last ran declares a
	// node_rollback_floor above the target.
	ErrBelowRollbackFloor = errors.New("below_rollback_floor: a newer release that ran on this node wrote bytes the target cannot read")
	// ErrRollbackFloorUnknown: a release that ran since the target last ran has no
	// compatibility record, so its floor is unknown.
	ErrRollbackFloorUnknown = errors.New("rollback_floor_unknown: a release that ran since the target has no compatibility record")
	// ErrInvalidChain: the installed history is empty or inconsistent.
	ErrInvalidChain = errors.New("invalid installed release chain")
)

// ChainRelease is one release that ran on the node, as the installed chain records it
// (the fresh install, then each upgrade receipt, oldest first). Compat is nil only for
// a release built without a compatibility record; every upgrade target has one.
type ChainRelease struct {
	Version string
	Compat  *release.Compat
}

// CheckTarget applies the plan-time anti-rollback and rollback-floor rule (design §2.2
// "Rollback", §3.2 "Anti-rollback"). The installed release is the last chain entry.
//
//   - A target newer than the installed release is an upgrade; --downgrade is refused.
//   - The same version is not a downgrade (a class (i) change keeps the release).
//   - A target older than the installed release needs --downgrade, and must be at or
//     above the node_rollback_floor of every release that ran on the node since the
//     target last ran. The floors come from the chain, never from the target: an older
//     release cannot know what a newer one wrote.
//
// The check is the node's; the control plane does not enforce it (design Q2).
func CheckTarget(chain []ChainRelease, target *release.Compat, downgrade bool) error {
	if target == nil {
		return ErrReleaseCompatMissing
	}
	if len(chain) == 0 {
		return ErrInvalidChain
	}
	for _, r := range chain {
		if _, e := release.CompareVersions(r.Version, r.Version); e != nil || (r.Compat != nil && r.Compat.Release != r.Version) {
			return ErrInvalidChain
		}
	}
	installed := chain[len(chain)-1].Version
	order, e := release.CompareVersions(target.Release, installed)
	if e != nil {
		return ErrInvalidChain
	}
	switch {
	case order == 0 && target.Release != installed:
		return ErrVersionOrderAmbiguous
	case order >= 0:
		if downgrade {
			return ErrDowngradeNotNeeded
		}
		return nil
	case !downgrade:
		return ErrDowngradeNotAcknowledged
	}
	since := chain
	for i := len(chain) - 1; i >= 0; i-- {
		if chain[i].Version == target.Release {
			since = chain[i+1:]
			break
		}
	}
	for _, r := range since {
		// A release reads every byte it writes itself, so its floor is never above
		// its own version: one not newer than the target admits it trivially, even
		// without a record (a fresh install built before slice U1).
		if older, e := release.CompareVersions(r.Version, target.Release); e != nil {
			return ErrInvalidChain
		} else if older <= 0 {
			continue
		}
		if r.Compat == nil {
			return ErrRollbackFloorUnknown
		}
		floor, e := release.CompareVersions(target.Release, r.Compat.NodeRollbackFloor)
		if e != nil {
			return ErrInvalidChain
		}
		if floor < 0 {
			return ErrBelowRollbackFloor
		}
	}
	return nil
}
