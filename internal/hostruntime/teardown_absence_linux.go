package hostruntime

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// VerifyNoPairedHistoryAt is for offline comparison under a caller-pinned,
// drained workspace. Even an empty paired journal precludes this proof.
// Inspect all local routes and owner directories without taking an owner
// selection from the caller. The caller retains the pin and must separately
// verify the full inventory graph, qualification and ordinary terminals.
func VerifyNoPairedHistoryAt(ctx context.Context, workspace *os.File) error {
	if ctx == nil || workspace == nil {
		return ErrInvalid
	}
	st, err := journalStat(workspace)
	if err != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Ino == 0 {
		return ErrRecoveryRequired
	}
	r := deletedSnapshotReader{ctx: ctx, root: workspace, stats: map[string]unix.Stat_t{".": st}}
	err = r.noPairedHistory()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return ErrRecoveryRequired
	}
	return r.unchanged()
}

func (r *deletedSnapshotReader) noPairedHistory() error {
	// Record negative lookups too. Never open a payload or descend into
	// an existing snapshot, export, restore or publication journal.
	for _, name := range []string{snapshotArtifactDirectory, snapshotExportDirectory, snapshotRestoreDirectory, importAbortArtifactDirectory, importAllocationFamily} {
		fd, _, err := r.pin(name)
		if err == nil {
			unix.Close(fd)
		}
		if !errors.Is(err, unix.ENOENT) {
			return ErrRecoveryRequired
		}
		r.stats[name] = unix.Stat_t{}
	}

	remaining := MaxRebootGraphNodes
	list := func(name string, limit int) ([]string, error) {
		dir, err := r.open(name, true)
		if err != nil {
			return nil, err
		}
		defer dir.Close()
		limit = min(limit, remaining)
		names, err := dir.Readdirnames(limit + 1)
		if err != nil && err != io.EOF || len(names) > limit {
			return nil, ErrRecoveryRequired
		}
		remaining -= len(names)
		return names, nil
	}
	names, err := list("fleet", 2048)
	if err != nil {
		return err
	}
	owners := map[string]bool{}
	routes := map[string]fleetEntry{}
	for _, leaf := range names {
		base := "fleet/" + leaf
		if !operationPattern.MatchString(leaf) {
			if err := r.readUnpairedRoute("fleet", leaf, "", routes); err != nil {
				return err
			}
			continue
		}
		owners[leaf] = true
		children, err := list(base, remaining)
		if err != nil {
			return err
		}
		for _, child := range children {
			switch child {
			case restoreMarkerName, restorePreparedMarkerName, importMarkerName, importPreparedMarkerName, importDisksMarkerName, importAllocationFamily:
				return ErrRecoveryRequired
			case fleetRetiredRouteFamily:
				dir := base + "/" + child
				copies, err := list(dir, remaining)
				if err != nil {
					return err
				}
				for _, copyName := range copies {
					if err := r.readUnpairedRoute(dir, copyName, leaf, routes); err != nil {
						return err
					}
				}
			default:
				if !inventorySupportedFamily(child) {
					return ErrRecoveryRequired
				}
			}
		}
	}
	if len(owners) == 0 || len(owners) > 1024 {
		return ErrRecoveryRequired
	}
	for id := range owners {
		if routes[id].Owner != id {
			return ErrRecoveryRequired
		}
	}
	for _, route := range routes {
		if !owners[route.Owner] {
			return ErrRecoveryRequired
		}
	}
	return nil
}

func (r *deletedSnapshotReader) readUnpairedRoute(dir, leaf, retiredOwner string, routes map[string]fleetEntry) error {
	id, ok := strings.CutSuffix(leaf, ".json")
	if !ok || !operationPattern.MatchString(id) || id == retiredOwner {
		return ErrRecoveryRequired
	}
	raw, err := r.record(dir + "/" + leaf)
	var route fleetEntry
	if err != nil || !nodeHeldDecode(raw, &route) || route.Version != 1 || route.OperationID != id ||
		route.RestoreManifestSHA256 != "" || !operationPattern.MatchString(route.Owner) ||
		retiredOwner != "" && route.Owner != retiredOwner || !digestPattern.MatchString(route.CommandSHA256) ||
		!digestPattern.MatchString(route.ProfileSHA256) || !validRuntimeProfile(route.RuntimeProfile, route.RuntimeProfileSHA256) ||
		route.RuntimeUID == 0 || route.RuntimeGID == 0 || (route.NetworkMode != "isolated_no_nic" && route.NetworkMode != "restricted_ipv4_egress") {
		return ErrRecoveryRequired
	}
	if twin, exists := routes[id]; exists && !sameFleetEntry(twin, route) {
		return ErrRecoveryRequired
	}
	routes[id] = route
	return nil
}
