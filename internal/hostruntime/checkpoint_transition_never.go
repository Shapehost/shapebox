package hostruntime

import (
	"context"
	"path/filepath"
)

type transitionNeverPlan struct {
	Version         int                       `json:"version"`
	Command         TransitionTerminalCommand `json:"command"`
	Objects         []resumeRetirementObject  `json:"objects"`
	RetainedDiskMiB int64                     `json:"retained_disk_mib"`
}
type transitionNeverExecutorEvidence struct {
	Path   string
	Object ObjectIdentity
}

// Read existing fleet identity without manager bootstrap, generation rewrite,
// sweepers or new artifact directories.
func (f *PersistentFleet) transitionTerminalManager(ctx context.Context, c TransitionResumeCommand) (*PersistentManager, func(), context.Context, error) {
	return f.transitionTerminalManagerForRepair(ctx, c, false)
}
func (f *PersistentFleet) transitionTerminalManagerForRepair(ctx context.Context, c TransitionResumeCommand, repair bool) (*PersistentManager, func(), context.Context, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	entries, err := f.entries()
	if err != nil {
		return nil, nil, nil, err
	}
	entry, ok := entries[c.Identity.OperationID]
	if !ok && repair {
		entry, ok = entries[c.Manifest.Source.StartOperationID]
		if !ok || entry.CommandSHA256 != c.Manifest.Source.StartCommandSHA256 || entry.Owner != c.Manifest.Source.DiskOwnerOperationID {
			return nil, nil, nil, ErrProfileConflict
		}
	} else if !ok || entry.CommandSHA256 != c.SHA256() || entry.Owner != c.Manifest.Source.DiskOwnerOperationID {
		return nil, nil, nil, ErrProfileConflict
	}
	m := f.managers[entry.Owner]
	if m == nil {
		p := f.p
		p.RuntimeProfile = cloneRuntimeProfile(entry.RuntimeProfile)
		p.RuntimeProfileSHA256 = entry.RuntimeProfileSHA256
		p.Workspace = filepath.Join(f.dir, entry.Owner)
		p.UID = entry.RuntimeUID
		p.GID = entry.RuntimeGID
		p.PersistentNetworkMode = entry.NetworkMode
		p.networkWorkspace = f.p.Workspace
		m = &PersistentManager{ctx: f.ctx, p: p}
	}
	if profileHash(m.p) != c.ProfileSHA256 {
		return nil, nil, nil, ErrProfileConflict
	}
	call, done, err := f.beginRecoveryObservationLocked(ctx, entry.Owner)
	return m, done, call, err
}
