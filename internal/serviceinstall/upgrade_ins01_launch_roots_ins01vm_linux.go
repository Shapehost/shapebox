//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

const (
	ins01PlanFile      = "/etc/shapebox-input/plan.json"
	ins01InstallerData = "/var/lib/shapebox"
)

// The two processes open their own descriptor sets. The supervisor never
// acquires the child's DATA or agent locks while it is running.
type ins01LaunchRoots struct {
	state restoredObserverState
	root  *os.File
	forms observationRoots
}

func (r *ins01LaunchRoots) close() error {
	var err error
	for _, file := range []*os.File{r.forms.config, r.forms.units, r.forms.opt, r.root, r.state.agent, r.state.data} {
		if file != nil && file.Close() != nil {
			err = ErrRecoveryRequired
		}
	}
	*r = ins01LaunchRoots{}
	return err
}
func (r ins01LaunchRoots) holds(p Plan) bool {
	if p.Snapshot.DataDir != ins01InstallerData || p.Config.Installer.DataDir != ins01InstallerData ||
		!stoppedUpgradeRoot(r.root) || !r.forms.intact() || r.state.agent == nil || !rollbackRootMatches(r.state.data, ins01InstallerData) {
		return false
	}
	original, mount, ok := upgradeAgentLockParent(r.state.agent)
	if !ok {
		return false
	}
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	agent, err := files.open(r.state.data, "service-agent", true)
	if err != nil {
		return false
	}
	current, held, ok := upgradeAgentLockParent(agent)
	return agent.Close() == nil && ok && mount == held && current.Dev == original.Dev && current.Ino == original.Ino
}

func openINS01LaunchRoots(ctx context.Context, p Plan) (ins01LaunchRoots, error) {
	var dirs ins01LaunchRoots
	if upgradeReviewExpired(ctx) || ValidatePlan(p) != nil || p.Snapshot.DataDir != ins01InstallerData || p.Forwarding != nil || p.Agent.SHA256 != ins01CycleAgent {
		return dirs, ErrRecoveryRequired
	}
	for _, want := range []struct {
		path string
		dst  **os.File
	}{
		{ins01InstallerData, &dirs.state.data}, {"/sys/fs/cgroup", &dirs.root}, {"/opt", &dirs.forms.opt}, {TeardownUnitDir, &dirs.forms.units}, {configRoot, &dirs.forms.config},
	} {
		fd, err := unix.Openat2(unix.AT_FDCWD, want.path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
		if err != nil {
			dirs.close()
			return dirs, ErrRecoveryRequired
		}
		*want.dst = os.NewFile(uintptr(fd), want.path)
	}
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	var err error
	dirs.state.agent, err = files.open(dirs.state.data, "service-agent", true)
	if err != nil || !dirs.holds(p) || !dirs.state.intactInstallation(p, p.Snapshot, false) || upgradeReviewExpired(ctx) {
		dirs.close()
		return dirs, ErrRecoveryRequired
	}
	return dirs, nil
}
func (r ins01LaunchRoots) input(p Plan, check func(context.Context) error) installedObservationInput {
	in := installedObservationInput{state: r.state, root: r.root, roots: r.forms}
	in.protected = func(step context.Context) error {
		if check == nil || upgradeReviewExpired(step) || !r.holds(p) || check(step) != nil || !r.holds(p) || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	return in
}
