//go:build linux && integration && ins01vm && !ins01cycle

package serviceinstall

import "context"

const (
	ins01R1 = "v0.0.0-ci"
	ins01R2 = "v0.0.0-ci.2"
)

func (first ins01VMFirst) inspectCycle(ctx context.Context, initial upgradeInitialInstall, archive upgradeReleaseArchive, check ins01VMCheck) string {
	return check(ctx, first, initial, archive)
}

func (first ins01VMFirst) proveCycle(context.Context) string { return "" }
