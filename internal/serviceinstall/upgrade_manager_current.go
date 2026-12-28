package serviceinstall

import "context"

// Check the manager separately from file identity. A successful reload
// alone cannot establish that the manager considers every fragment current.
func showUpgradeReload(ctx context.Context, unit string) ([]byte, error) {
	return command(ctx, "/usr/bin/systemctl", "show", unit, "--all", "--no-pager", "--property=NeedDaemonReload")
}

func requireCurrentUnits(ctx context.Context, p Plan, show func(context.Context, string) ([]byte, error)) error {
	for _, unit := range installationUnits(p) {
		if show == nil || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		raw, err := show(ctx, unit)
		if err != nil || string(raw) != "NeedDaemonReload=no\n" || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
	}
	return nil
}
