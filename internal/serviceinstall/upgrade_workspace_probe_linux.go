package serviceinstall

import (
	"context"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"golang.org/x/sys/unix"
)

func installedWorkspaceProbe(installed Plan) upgradeNodeProbe {
	return func(ctx context.Context, pid int) (localhelper.ProbeResponse, error) {
		return probeStoppedWorkspace(ctx, installed, configRoot+"/smoke-profile.json", pid, stoppedHelperProbe)
	}
}

// The original input path need not survive installation. Use the installed
// copy with the original digest. Never create a workspace or claim a lease.
// The two drain checks are observations, not a substitute for quiescence.
func probeStoppedWorkspace(ctx context.Context, installed Plan, path string, pid int, probe upgradeNodeProbe) (localhelper.ProbeResponse, error) {
	var reply localhelper.ProbeResponse
	if probe == nil || pid <= 1 || pid > 1<<31-1 {
		return reply, ErrRecoveryRequired
	}
	err := withPinnedUpgradeWorkspace(ctx, installed, path, func(drain func(context.Context) error, _ func() bool) error {
		if drain(ctx) != nil {
			return ErrRecoveryRequired
		}
		var err error
		reply, err = probe(ctx, pid)
		if err != nil || drain(ctx) != nil {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil {
		return localhelper.ProbeResponse{}, ErrRecoveryRequired
	}
	return reply, nil
}

// Hold one set of descriptors across every observation. An absent workspace
// cannot satisfy a post-thaw drain, even though a fresh install permits it.
func withPinnedUpgradeWorkspace(ctx context.Context, installed Plan, path string, run func(func(context.Context) error, func() bool) error) error {
	if upgradeReviewExpired(ctx) || run == nil || installed.SmokeProfile == nil || installed.Config.Runtime == nil || !validHash(installed.SmokeProfile.SHA256) {
		return ErrRecoveryRequired
	}
	capacity := installed.Config.Runtime.Capacity
	var files []*os.File
	var heldDir []bool
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	var stamps []upgradeJournalStamp
	pin := func(name string, dir bool) bool {
		if rootPath(name, dir) != nil {
			return false
		}
		fd, err := unix.Openat2(unix.AT_FDCWD, name, &unix.OpenHow{
			Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			return false
		}
		files = append(files, os.NewFile(uintptr(fd), name))
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return false
		}
		if dir {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return false
			}
		} else if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
			return false
		}
		heldDir = append(heldDir, dir)
		stamps = append(stamps, interruptedStamp(st))
		return true
	}
	if !pin(path, false) {
		return ErrRecoveryRequired
	}
	profile, err := hostruntime.LoadPinnedProfileForInspection(path, installed.SmokeProfile.SHA256)
	if err != nil || !pin(profile.Workspace, true) {
		return ErrRecoveryRequired
	}
	binding := filepath.Join(profile.Workspace, "runtime-base-profile.json")
	// Legacy fleets can lack a binding. Explicit profiles must already
	// have one, even if an empty workspace would pass a fresh install.
	if _, err := os.Lstat(binding); profile.RuntimeProfile != nil || !os.IsNotExist(err) {
		if !pin(binding, false) {
			return ErrRecoveryRequired
		}
	}
	stable := func() bool {
		for i, f := range files {
			var named, held unix.Stat_t
			if rootPath(f.Name(), heldDir[i]) != nil || unix.Fstat(int(f.Fd()), &held) != nil || unix.Lstat(f.Name(), &named) != nil ||
				interruptedStamp(held) != stamps[i] || interruptedStamp(named) != stamps[i] {
				return false
			}
		}
		return !upgradeReviewExpired(ctx)
	}
	drain := func(step context.Context) error {
		if upgradeReviewExpired(step) || !stable() {
			return ErrRecoveryRequired
		}
		err := runtimeUpgradePreflight(step, profile.Workspace)
		if upgradeReviewExpired(step) || !stable() {
			return ErrRecoveryRequired
		}
		if err != nil {
			return err
		}
		if hostruntime.VerifyFleetWorkspace(profile, capacity) != nil || upgradeReviewExpired(step) || !stable() {
			return ErrRecoveryRequired
		}
		return nil
	}
	if !stable() {
		return ErrRecoveryRequired
	}
	err = run(drain, stable)
	if !stable() {
		return ErrRecoveryRequired
	}
	return err
}
