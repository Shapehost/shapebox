//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import "context"

const (
	ins01PlanFile      = "/etc/shapebox-input/plan.json"
	ins01InstallerData = "/var/lib/shapebox"
)

type ins01LaunchRoots = recoveryRoots
type ins01WorkerHold = recoveryWorkerHold

func openINS01LaunchRoots(ctx context.Context, p Plan) (ins01LaunchRoots, error) {
	if p.Snapshot.DataDir != ins01InstallerData || p.Config.Installer.DataDir != ins01InstallerData || p.Agent.SHA256 != ins01CycleAgent {
		return ins01LaunchRoots{}, ErrRecoveryRequired
	}
	return openRecoveryRoots(ctx, p)
}
