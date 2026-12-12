package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"os"
	"path/filepath"
	"syscall"
)

// RetainedRecoveryBinding is root-controlled historical metadata, not a fresh
// generation observation. It permits neither qualification nor guest launch.
type RetainedRecoveryBinding struct {
	fsidentity.Stamp
	Version              int    `json:"version"`
	NodeGenerationSHA256 string `json:"node_generation_sha256"`
	ProfileSHA256        string `json:"profile_sha256"`
	WorkspaceDevice      uint64 `json:"workspace_device"`
	WorkspaceInode       uint64 `json:"workspace_inode"`
	FleetDevice          uint64 `json:"fleet_device"`
	FleetInode           uint64 `json:"fleet_inode"`
}

func (b RetainedRecoveryBinding) Valid() bool {
	return b.Stamp.Valid() && (b.FilesystemUUID == "" || b.FleetDevice == b.WorkspaceDevice) && b.Version == 1 && digestPattern.MatchString(b.NodeGenerationSHA256) && digestPattern.MatchString(b.ProfileSHA256) && b.WorkspaceDevice != 0 && b.WorkspaceInode != 0 && b.FleetDevice != 0 && b.FleetInode != 0
}

func (b RetainedRecoveryBinding) retainedRecoveryDirectory(path string, device, inode uint64) error {
	if e := trusted(path, true); e != nil {
		return e
	}
	info, e := os.Lstat(path)
	if e != nil {
		return e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode().Perm() != 0700 || !b.Stamp.MatchesPath(path, device, uint64(st.Dev), st.Ino) || st.Ino != inode {
		return ErrRecoveryRequired
	}
	return nil
}

// OpenRetainedRecoveryFleet opens only an existing exactly bound fleet. It does
// not bootstrap directories, write a profile binding, prepare cgroups, observe
// generation, enable a qualification lane, or construct background managers.
// The ordinary global UID lease remains necessary to exclude competing helpers.
func OpenRetainedRecoveryFleet(ctx context.Context, p Profile, limits FleetLimits, b RetainedRecoveryBinding) (*PersistentFleet, error) {
	return openRetainedRecoveryFleet(ctx, p, limits, b, validateProfile)
}

func openRetainedRecoveryFleet(ctx context.Context, p Profile, limits FleetLimits, b RetainedRecoveryBinding, validate func(context.Context, Profile) error) (*PersistentFleet, error) {
	if os.Geteuid() != 0 || !b.Valid() || !limits.Valid() || profileHash(p) != b.ProfileSHA256 {
		return nil, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if e := validate(ctx, p); e != nil {
		return nil, e
	}
	dir := filepath.Join(p.Workspace, "fleet")
	check := func() error {
		if e := b.retainedRecoveryDirectory(p.Workspace, b.WorkspaceDevice, b.WorkspaceInode); e != nil {
			return e
		}
		if e := b.retainedRecoveryDirectory(dir, b.FleetDevice, b.FleetInode); e != nil {
			return e
		}
		raw, e := readJournalMode(filepath.Join(p.Workspace, "runtime-base-profile.json"), true)
		var binding workspaceProfileBinding
		if e != nil || decode(raw, &binding) != nil || binding.Version != 1 || binding.ProfileSHA256 != b.ProfileSHA256 {
			return ErrRecoveryRequired
		}
		return nil
	}
	if e := check(); e != nil {
		return nil, e
	}
	identity, e := fleetIdentityLock(limits)
	if e != nil {
		return nil, e
	}
	keep := false
	defer func() {
		if !keep {
			identity.Close()
		}
	}()
	lock, e := persistentLock(dir)
	if e != nil {
		return nil, e
	}
	defer func() {
		if !keep {
			lock.Close()
		}
	}()
	runtimeLock, e := persistentProfileLock(p)
	if e != nil {
		return nil, e
	}
	defer func() {
		if !keep {
			runtimeLock.Close()
		}
	}()
	if e = check(); e != nil {
		return nil, e
	}
	if e = recoveryAdmissionFence(p); e != nil {
		return nil, e
	}
	if e = fleetLegacyClear(p, runtimeLock); e != nil {
		return nil, e
	}
	service, cancel := context.WithCancel(ctx)
	f := &PersistentFleet{ctx: service, cancel: cancel, p: copyPreviewPolicy(p), limits: limits, dir: dir, lock: lock, runtimeLock: runtimeLock, identityLock: identity, managers: map[string]*PersistentManager{}}
	if _, e = f.entries(); e != nil {
		cancel()
		return nil, e
	}
	keep = true
	return f, nil
}
