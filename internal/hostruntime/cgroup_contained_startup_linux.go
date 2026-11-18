//go:build linux

package hostruntime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// retainedContainedStartup authenticates an existing leaf solely to let a new
// helper serve explicit recovery. It neither adopts an executor nor releases
// resources. The recovery operation independently repeats these checks.
func retainedContainedStartup(ctx context.Context, p Profile, limits FleetLimits, id string, leafFD int) error {
	if !limits.Valid() || !operationPattern.MatchString(id) {
		return ErrRecoveryRequired
	}
	f := &PersistentFleet{p: p, limits: limits, dir: filepath.Join(p.Workspace, "fleet")}
	return retainedContainedStartupFleet(ctx, f, id, leafFD)
}
func retainedContainedStartupFleet(ctx context.Context, f *PersistentFleet, id string, leafFD int) (resultErr error) {
	if !operationPattern.MatchString(id) {
		return ErrRecoveryRequired
	}
	stage := "fleet-lock"
	defer func() {
		if resultErr != nil {
			resultErr = fmt.Errorf("contained startup %s: %w", stage, resultErr)
		}
	}()
	lock, e := persistentLock(f.dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = recoveryAdmissionFence(f.p); e != nil {
		return e
	}
	stage = "fleet-inventory"
	entries, e := f.entries()
	if e != nil {
		return e
	}
	target, ok := entries[id]
	if !ok || target.Owner != id {
		return ErrRecoveryRequired
	}
	targetProfile := f.publicationAbortProfile(target)
	stage = "target-lock"
	targetLock, e := persistentProfileLock(targetProfile)
	if e != nil {
		return e
	}
	defer targetLock.Close()
	stage = "cold-intent"
	var cold CheckpointColdRecoveryCommand
	raw, e := readCheckpointCleanupFile(filepath.Join(targetProfile.Workspace, "checkpoint-cold-recovery", "intent.json"))
	if e != nil || decode(raw, &cold) != nil || !cold.Valid() || cold.Identity.OperationID != id || cold.SHA256() != target.CommandSHA256 {
		return ErrRecoveryRequired
	}
	source := cold.Abort.Command.Resume.Manifest.Source
	entry, ok := entries[source.DiskOwnerOperationID]
	if !ok || entry.Owner != source.DiskOwnerOperationID {
		return ErrRecoveryRequired
	}
	sourceProfile := f.publicationAbortProfile(entry)
	stage = "source-lock"
	sourceLock, e := persistentProfileLock(sourceProfile)
	if e != nil {
		return e
	}
	defer sourceLock.Close()
	stage = "source-projection"
	graph, e := readCheckpointProjection(ctx, sourceProfile)
	if e != nil {
		return e
	}
	stage = "source-binding"
	if snapshotHash(graph.aborted[cold.Abort.Command.Resume.Identity.OperationID]) != snapshotHash(cold.Abort) || graph.coldClaims[cold.Abort.Command.Resume.Identity.OperationID].SHA256() != cold.SHA256() || len(graph.coldCompleted) != 0 || len(graph.coldDisposals) != 0 || len(graph.coldLaunchRecoveries) != 0 || len(graph.coldContainedRecovered) != 0 {
		return ErrRecoveryRequired
	}
	stage = "target-ownership"
	prepared, att, e := coldContainedOwnership(targetProfile, cold)
	if e != nil {
		return e
	}
	if !att.ValidFor(prepared) || prepared.BootID != cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID {
		return ErrRecoveryRequired
	}
	stage = "helper-death"
	if e = verifyContainedHelperDead(prepared); e != nil {
		return e
	}
	stage = "leaf-identity"
	return containedLeaf(leafFD, prepared.Cgroup)
}

func persistentStartupCgroup(ctx context.Context, p Profile, limits []FleetLimits) error {
	raw, e := cgroupRead(filepath.Join(persistentCgroup, "cgroup.procs"))
	if e != nil || strings.TrimSpace(raw) != "" {
		return ErrRecoveryRequired
	}
	entries, e := cgroupEntries(persistentCgroup)
	if e != nil {
		return e
	}
	fd, e := openOwnershipPath(persistentCgroup, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			return ErrRecoveryRequired
		}
		if !entry.IsDir() {
			continue
		}
		if len(limits) != 1 {
			return ErrRecoveryRequired
		}
		child, e := unix.Openat(fd, entry.Name(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		e = retainedContainedStartup(ctx, p, limits[0], entry.Name(), child)
		unix.Close(child)
		if e != nil {
			return e
		}
	}
	return ctx.Err()
}
