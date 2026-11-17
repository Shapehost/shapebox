//go:build linux

package hostruntime

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// VerifyOrdinaryCleanedCheckpointHistory validates terminal cleanup from retained
// protected receipts. The failed launched attempt has a distinct classification;
// this never creates an accepted resume or a never-launched retirement.
func VerifyOrdinaryCleanedCheckpointHistory(ctx context.Context, workspace string) (out CheckpointDrainHistory, err error) {
	if ctx == nil || filepath.Base(filepath.Dir(workspace)) != "fleet" || !operationPattern.MatchString(filepath.Base(workspace)) {
		return out, ErrInvalid
	}
	if err = trusted(workspace, true); err != nil {
		return out, err
	}
	root, err := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	defer unix.Close(root)
	dir, err := ordinaryCleanupDirectory(root, false)
	if err != nil {
		return out, err
	}
	file := os.NewFile(uintptr(dir), "ordinary-cleanup-drain")
	defer file.Close()
	names, err := file.Readdirnames(4097)
	if err != nil && err != io.EOF {
		return out, err
	}
	if len(names) > 4096 {
		return out, ErrRecoveryRequired
	}
	var result OrdinaryResumeCleanupResult
	found := false
	for _, name := range names {
		if !strings.HasSuffix(name, ".completed.json") {
			continue
		}
		if found {
			return out, ErrRecoveryRequired
		}
		if err = ordinaryCleanupRead(root, name, &result); err != nil {
			return out, err
		}
		found = true
	}
	if !found || !result.ValidFor(result.Command) || result.Command.DiskOwnerOperationID != filepath.Base(workspace) {
		return out, ErrRecoveryRequired
	}
	c := result.Command
	resume := c.Disposal.Command.Recovery.Command.Resume
	g, err := readCheckpointProjectionBound(ctx, workspace, c.ProfileSHA256, resume.Manifest.Resources)
	if err != nil {
		return out, err
	}
	p := Profile{Workspace: workspace, networkWorkspace: filepath.Dir(filepath.Dir(workspace))}
	verified, done, err := ordinaryCleanupCompletedBound(ctx, p, c.ProfileSHA256, g)
	if err != nil || !done || verified.SHA256() != result.SHA256() {
		return out, ErrRecoveryRequired
	}
	chain, err := readOrdinaryCleanupChainBound(ctx, workspace, c.ProfileSHA256, c, g)
	if err != nil {
		return out, err
	}
	out = CheckpointDrainHistory{DiskOwnerOperationID: c.DiskOwnerOperationID, ProfileSHA256: c.ProfileSHA256, Operations: map[string]CheckpointDrainedOperation{}, CheckpointResumed: map[string]bool{}, Unlaunched: map[string]string{}, RecoveredLaunched: map[string]OrdinaryResumeRecoveryResult{resume.Identity.OperationID: c.Disposal.Command.Recovery}}
	for _, s := range chain.Suspended {
		id := s.Manifest.Source.StartOperationID
		var started PersistentStatus
		if accepted, ok := chain.Accepted[id]; ok {
			started = accepted.Status
			out.CheckpointResumed[id] = true
		} else {
			if err = trusted(filepath.Join(workspace, "persistent"), true); err != nil {
				return CheckpointDrainHistory{}, err
			}
			if err = execRead(filepath.Join(workspace, "persistent", id+".started.json"), &started); err != nil {
				return CheckpointDrainHistory{}, err
			}
		}
		if !started.ValidObservation() || !started.StartedSuccessfully() || started.OperationID != id || started.CommandSHA256 != s.Manifest.Source.StartCommandSHA256 || started.ProfileSHA256 != c.ProfileSHA256 || s.SourceExit.ExitedAt.Before(started.StartedAt) {
			return CheckpointDrainHistory{}, ErrRecoveryRequired
		}
		out.Operations[id] = CheckpointDrainedOperation{CommandSHA256: started.CommandSHA256, ProfileSHA256: c.ProfileSHA256, StartedAt: started.StartedAt, ExitedAt: s.SourceExit.ExitedAt}

	}
	return out, ctx.Err()
}
