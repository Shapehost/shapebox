package serviceinstall

import (
	"context"
	"errors"
	"fmt"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Upgrade preflight (M5-06/M7-02). A RAM/device checkpoint is bound to the
// exact host stack that captured it: kernel, microcode, Firecracker/jailer,
// helper and device layout. Installing a new runtime stack over a workspace
// that still holds one would strand it, so the installer refuses.
//
// There is no installer override. The maintenance plan offers only typed CP
// operations for such a machine: resume it on the unchanged stack and stop it
// (drain the node), or run explicit checkpoint recovery or deletion.
var (
	// ErrUpgradeCheckpointDependency means checkpoint history in the runtime
	// workspace is not a verified, fully collected history: a suspended RAM
	// checkpoint (or an unresolved checkpoint operation) depends on the host.
	ErrUpgradeCheckpointDependency = errors.New("upgrade refused: a suspended RAM checkpoint depends on this host's runtime stack; resume and stop it on the unchanged stack, or recover or delete it explicitly, then retry")
	// ErrUpgradeRuntimeNotDrained means the runtime workspace still holds
	// runtime state that is not proven terminal.
	ErrUpgradeRuntimeNotDrained = errors.New("upgrade refused: the runtime workspace is not drained; stop or recover every machine bound to this host, then retry")
)

// errCheckpointHistoryUnresolved marks drain failures caused by checkpoint
// history so the preflight can report the checkpoint dependency precisely.
var errCheckpointHistoryUnresolved = errors.New("checkpoint history is not verified terminal")

// upgradePreflight checks the plan's runtime workspace before any installation
// side effect. A plan without a runtime profile installs no runtime stack.
func upgradePreflight(ctx context.Context, p Plan) error {
	if p.SmokeProfile == nil {
		return nil
	}
	profile, e := hostruntime.LoadPinnedProfileForInspection(p.SmokeProfile.Path, p.SmokeProfile.SHA256)
	if e != nil {
		return e
	}
	if e = runtimeUpgradePreflight(ctx, profile.Workspace); e != nil {
		return e
	}
	if p.Config.Runtime != nil {
		if e = hostruntime.VerifyFleetWorkspace(profile, p.Config.Runtime.Capacity); e != nil {
			return fmt.Errorf("installation refused: selected workspace cannot reopen with this fleet profile and capacity: %w", e)
		}
	}
	return nil
}
