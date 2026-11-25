//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"io"
	"os"
	"sort"

	"golang.org/x/sys/unix"
)

// Fleet route retirement steps (docs/fleet-route-retention.md §3.1).
//
// This release ships only the durable mechanism, so the crash, I/O-error and
// power-loss matrices pin every state it can leave against the readers this
// release adds. Victim selection (D1-D7, K1-K10), locks (§2.1) and the
// renewal pass that would call it are the next release's;
// TestFleetRouteRetirementHasNoProductCaller keeps it unreachable until then.
//
// Each step is applied to every victim, then the step's directories are
// fsynced before the next step begins:
//
//  1. per owner, in fleet/<owner>/retired-routes/ (created 0700 when absent,
//     and always fsynced into the owner directory): an O_TMPFILE holding the exact
//     live bytes, fsynced, then linked as <op>.json; then one barrier on the
//     directory. An existing copy must already hold the same bytes (a
//     replay), or the call refuses.
//  2. unlink fleet/<op>.json for every victim whose live bytes still equal
//     the copy, then one barrier on fleet/.
//
// A crash leaves each victim in T0 (live only), T1 (both, equal bytes) or T2
// (copy only), and a replay converges to T2. The last cancellation check is
// before the first link; after it both steps run to their end or stop at the
// first I/O error with every later file in place.

// fleetRouteVictim is one route to retire: its owner, operation and the exact
// live bytes read under the fleet lock.
type fleetRouteVictim struct {
	Owner       string `json:"owner"`
	OperationID string `json:"operation_id"`
	Raw         []byte `json:"raw"`
}

// fleetRetiredRouteMax bounds one call (§2.1: 64 victims per renewal).
const fleetRetiredRouteMax = 64

func retireFleetRoutes(ctx context.Context, fleetDir string, victims []fleetRouteVictim) error {
	if len(victims) == 0 || len(victims) > fleetRetiredRouteMax {
		return ErrInvalid
	}
	victims = append([]fleetRouteVictim(nil), victims...)
	sort.Slice(victims, func(i, j int) bool { return victims[i].OperationID < victims[j].OperationID })
	seen := map[string]bool{}
	owners := map[string][]fleetRouteVictim{}
	for _, v := range victims {
		if !operationPattern.MatchString(v.Owner) || !operationPattern.MatchString(v.OperationID) || v.Owner == v.OperationID || seen[v.OperationID] || len(v.Raw) == 0 || len(v.Raw) > 65536 {
			return ErrInvalid
		}
		var route fleetEntry
		if decode(v.Raw, &route) != nil || route.Owner != v.Owner || route.OperationID != v.OperationID {
			return ErrInvalid
		}
		seen[v.OperationID] = true
		owners[v.Owner] = append(owners[v.Owner], v)
	}
	ownerIDs := make([]string, 0, len(owners))
	for owner := range owners {
		ownerIDs = append(ownerIDs, owner)
	}
	sort.Strings(ownerIDs)
	fleetfd, err := unix.Open(fleetDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fleetfd)
	// Every live route still holds the bytes it was selected with: nothing
	// is copied from a route that changed. A victim without its live route
	// is a replay after step 2 and must already have its copy: a route that
	// vanished by any other path is never resurrected as a retired copy.
	for _, v := range victims {
		raw, present, err := readRouteAt(fleetfd, v.OperationID+".json")
		if err != nil {
			return err
		}
		if present && !bytes.Equal(raw, v.Raw) {
			return ErrRecoveryRequired
		}
		if !present {
			if err = retiredCopyPresent(fleetfd, v); err != nil {
				return err
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// Step 1: the retired copies, one barrier per owner directory.
	for _, owner := range ownerIDs {
		if err = retireFleetRouteCopies(fleetfd, owner, owners[owner]); err != nil {
			return err
		}
	}
	// Step 2: unlink the live routes, then one barrier on fleet/ (also on a
	// replay after the unlinks, whose barrier may not have run).
	for _, v := range victims {
		name := v.OperationID + ".json"
		raw, present, err := readRouteAt(fleetfd, name)
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		if !bytes.Equal(raw, v.Raw) {
			return ErrRecoveryRequired
		}
		if err = durableNamespace("unlink", "fleet-route-retire:"+name, func() error { return unix.Unlinkat(fleetfd, name, 0) }); err != nil {
			return err
		}
	}
	return durableSyncDir(fleetfd, "fleet-route-retire:fleet")
}

func retireFleetRouteCopies(fleetfd int, owner string, victims []fleetRouteVictim) error {
	ownerfd, err := unix.Openat(fleetfd, owner, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(ownerfd)
	err = durableNamespace("mkdir", "fleet-route-retire:"+owner+"/"+fleetRetiredRouteFamily, func() error {
		return unix.Mkdirat(ownerfd, fleetRetiredRouteFamily, 0700)
	})
	if err != nil && err != unix.EEXIST {
		return err
	}
	dirfd, err := unix.Openat(ownerfd, fleetRetiredRouteFamily, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	var st unix.Stat_t
	if err = unix.Fstat(dirfd, &st); err != nil {
		return err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		return ErrRecoveryRequired
	}
	// Always: a replay after an ambiguous mkdir (or a crash before this
	// barrier) finds the directory present but not yet durable in its owner.
	if err = durableSyncDir(ownerfd, "fleet-route-retire:"+owner); err != nil {
		return err
	}
	for _, v := range victims {
		name := v.OperationID + ".json"
		existing, present, err := readRouteAt(dirfd, name)
		if err != nil {
			return err
		}
		if present {
			if !bytes.Equal(existing, v.Raw) {
				return ErrRecoveryRequired
			}
			continue
		}
		if err = linkRetiredRouteCopy(dirfd, name, v.Raw); err != nil {
			return err
		}
	}
	return durableSyncDir(dirfd, "fleet-route-retire:"+owner+"/"+fleetRetiredRouteFamily)
}

// retiredCopyPresent requires v's retired copy to exist with v's exact bytes
// (T2 replay). It never creates the directory.
func retiredCopyPresent(fleetfd int, v fleetRouteVictim) error {
	ownerfd, err := unix.Openat(fleetfd, v.Owner, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return ErrRecoveryRequired
	}
	if err != nil {
		return err
	}
	defer unix.Close(ownerfd)
	dirfd, err := unix.Openat(ownerfd, fleetRetiredRouteFamily, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return ErrRecoveryRequired
	}
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	existing, present, err := readRouteAt(dirfd, v.OperationID+".json")
	if err != nil {
		return err
	}
	if !present || !bytes.Equal(existing, v.Raw) {
		return ErrRecoveryRequired
	}
	return nil
}

// linkRetiredRouteCopy publishes exactly raw under name: no partial copy is
// ever visible by name (writeRebootJournalWithHook's pattern).
func linkRetiredRouteCopy(dirfd int, name string, raw []byte) error {
	fd, err := unix.Openat(dirfd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	label := "fleet-route-retire:" + name
	if err = unix.Fchmod(fd, 0600); err != nil {
		return err
	}
	n, err := durableWriter(f, label).Write(raw)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	if err = durableSyncFile(f, label); err != nil {
		return err
	}
	return durableNamespace("link", label, func() error { return unix.Linkat(fd, "", dirfd, name, unix.AT_EMPTY_PATH) })
}

// readRouteAt reads a route record by name below dirfd, refusing anything but
// a single-link 0600 regular file of this process's user.
func readRouteAt(dirfd int, name string) ([]byte, bool, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return nil, false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Size > 65536 {
		return nil, false, ErrRecoveryRequired
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}
