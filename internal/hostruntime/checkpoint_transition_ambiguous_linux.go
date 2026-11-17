//go:build linux

package hostruntime

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// observeTransitionAmbiguous holds the existing network ownership lock and all
// prepared backing/resource descriptors while checking current absence. It never
// removes cgroups, namespace handles, journals, or data, and never invents a PID.
func observeTransitionAmbiguous(ctx context.Context, p Profile, c TransitionAmbiguousCommand) (TransitionAmbiguousAbsence, error) {
	return observeTransitionAmbiguousLocation(ctx, p, c, false)
}
func observeTransitionAmbiguousLocation(ctx context.Context, p Profile, c TransitionAmbiguousCommand, quarantined bool) (TransitionAmbiguousAbsence, error) {
	var out TransitionAmbiguousAbsence
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !c.Valid() {
		return out, ErrInvalid
	}
	if _, err := ownershipProcess(c.Prepared.Helper.PID); !os.IsNotExist(err) {
		return out, ErrRecoveryRequired
	}
	lock, err := checkpointProbePoolLock("/run/agents-cloud-helper-network.lock")
	if err != nil {
		return out, err
	}
	defer lock.Close()
	backing, err := pinCheckpointRecoveryBackingLocation(ctx, p, c.Prepared, c.Execution.Request.Command.Manifest, quarantined)
	if err != nil {
		return out, err
	}
	defer backing()
	resources, err := inspectRecoveryResourcesLocation(ctx, p, c.Prepared, nil, false, quarantined)
	if resources != nil {
		defer resources.close()
	}
	if err != nil {
		return out, err
	}
	// The general read-only inspector permits already-absent resources. Ambiguous
	// launch instead requires the exact retained cgroup and a kernel empty leaf.
	if resources.cgroup == nil {
		return out, ErrRecoveryRequired
	}
	if err = containedLeaf(int(resources.cgroup.Fd()), c.Prepared.Cgroup); err != nil {
		return out, err
	}
	populated, err := containedPopulated(int(resources.cgroup.Fd()))
	if err != nil || populated {
		return out, ErrRecoveryRequired
	}
	inventory, err := transitionOwnedProcessesAbsent(ctx, "/proc", c.Prepared.RuntimeUID)
	if err != nil {
		return out, err
	}
	// Repeat liveness and named-object checks after bounded global inspection.
	if _, err = ownershipProcess(c.Prepared.Helper.PID); !os.IsNotExist(err) {
		return out, ErrRecoveryRequired
	}
	cg, _, err := recoveryOpen(filepath.Join(persistentCgroup, c.Prepared.OperationID), c.Prepared.Cgroup, true, false)
	if err != nil {
		return out, err
	}
	defer cg.Close()
	populated, err = containedPopulated(int(cg.Fd()))
	if err != nil || populated {
		return out, ErrRecoveryRequired
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	pin, _ := c.Prepared.SHA256()
	out = TransitionAmbiguousAbsence{Version: 1, CommandSHA256: c.SHA256(), PreparedSHA256: pin, Cgroup: c.Prepared.Cgroup, Helper: c.Prepared.Helper, HelperAbsent: true, CgroupSubtreeEmpty: true, OwnedProcessesAbsent: true, ProcessInventorySHA256: inventory, ResourceInventorySHA256: snapshotHash(c.Prepared), ObservedAt: time.Now().UTC()}
	if !out.ValidFor(c) {
		return TransitionAmbiguousAbsence{}, ErrRecoveryRequired
	}
	return out, nil
}

// All real/effective/saved/filesystem UIDs are checked. An unreadable process
// makes the observation incomplete. Vanished processes can be omitted; helper
// death plus the pinned empty cgroup prevents this attempt from spawning anew.
func transitionOwnedProcessesAbsent(ctx context.Context, procRoot string, uid uint32) (string, error) {
	if uid == 0 {
		return "", ErrInvalid
	}
	entries, err := recoveryReadDir(procRoot, 32768)
	if err != nil {
		return "", err
	}
	type process struct {
		PID  int
		TID  int
		UIDs [4]uint32
	}
	observed := []process{}
	total := 0
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return "", err
		}
		pid, e := strconv.Atoi(entry.Name())
		if e != nil || pid < 1 {
			continue
		}

		tasks, e := recoveryReadDir(filepath.Join(procRoot, entry.Name(), "task"), 4096)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return "", e
		}
		total += len(tasks)
		if total > 65536 {
			return "", ErrRecoveryRequired
		}
		for _, task := range tasks {
			if err = ctx.Err(); err != nil {
				return "", err
			}
			tid, e := strconv.Atoi(task.Name())
			if e != nil || tid < 1 {
				return "", ErrRecoveryRequired
			}
			file, e := os.Open(filepath.Join(procRoot, entry.Name(), "task", task.Name(), "status"))

			if os.IsNotExist(e) {
				continue
			}
			if e != nil {
				return "", ErrRecoveryRequired
			}
			raw, e := io.ReadAll(io.LimitReader(file, 65537))
			file.Close()
			if e != nil || len(raw) > 65536 {
				return "", ErrRecoveryRequired
			}
			found := false
			record := process{PID: pid, TID: tid}
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 0 || fields[0] != "Uid:" {
					continue
				}
				if found || len(fields) != 5 {
					return "", ErrRecoveryRequired
				}
				found = true
				for i := 0; i < 4; i++ {
					value, e := strconv.ParseUint(fields[i+1], 10, 32)
					if e != nil || uint32(value) == uid {
						return "", ErrRecoveryRequired
					}
					record.UIDs[i] = uint32(value)
				}
			}
			if !found {
				return "", ErrRecoveryRequired
			}
			observed = append(observed, record)
		}
	}
	sort.Slice(observed, func(i, j int) bool {
		if observed[i].PID != observed[j].PID {
			return observed[i].PID < observed[j].PID
		}
		return observed[i].TID < observed[j].TID
	})
	return snapshotHash(observed), nil
}

// Only the dedicated ambiguous quarantine can replace the original prepared
// work location. The caller still verifies every original object identity.
func transitionRecoveryWorkRoot(p Profile, prepared PersistentOwnership, quarantined bool) (string, error) {
	if !operationPattern.MatchString(prepared.OperationID) {
		return "", ErrInvalid
	}
	name := "persistent-disks"
	if quarantined {
		name = "checkpoint-transition-ambiguous-quarantine"
	}
	parent := filepath.Join(p.Workspace, name)
	if quarantined {
		if err := trusted(parent, true); err != nil {
			return "", err
		}
	}
	return filepath.Join(parent, prepared.OperationID), nil
}
