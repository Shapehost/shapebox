//go:build linux

package hostruntime

// SEC-90 slice 5d: the base's path forms of the tenant network prune and its
// tombstone readers (tenant_network_retention_linux.go before the slice),
// kept only to compare durable traces and answers
// (TestSEC90Slice5dBarriersMatchPathForms, TestSEC90Slice5dReaderEdges) and
// as the mutation baseline. Only the names changed: the owner the path form
// holds keeps the base's integer descriptors beside the fields the shared
// selection rules (tenantNetworkKeep, usable) read.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// sec90PathTenantOwner is the base's tenantNetworkOwner: the shared fields,
// and the workspace and tombstone directories as integer descriptors.
type sec90PathTenantOwner struct {
	tenantNetworkOwner
	wsfd, tdir int
}

// openQualificationHistoryDir opens a protected journal directory without
// following a final symlink (the base's form, used by the path forms only:
// slice 5d moved its last product callers below descriptors).
func openQualificationHistoryDir(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return -1, ErrRecoveryRequired
	}
	return fd, nil
}

// sameQualificationHistoryDir requires that path still names the directory
// fd was opened on (the base's form, as openQualificationHistoryDir).
func sameQualificationHistoryDir(fd int, path string) error {
	var a, b unix.Stat_t
	if unix.Fstat(fd, &a) != nil || unix.Lstat(path, &b) != nil || a.Dev != b.Dev || a.Ino != b.Ino {
		return ErrRecoveryRequired
	}
	return nil
}

func sec90PathReadTenantNetworkTombstone(ownerWorkspace, id string) ([]byte, poolClaim, error) {
	if !operationPattern.MatchString(id) {
		return nil, poolClaim{}, ErrInvalid
	}
	dir := filepath.Join(ownerWorkspace, tenantNetworkReleasedFamily)
	st, e := os.Lstat(dir)
	if e != nil {
		return nil, poolClaim{}, e
	}
	if !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return nil, poolClaim{}, ErrRecoveryRequired
	}
	raw, e := readJournalMode(filepath.Join(dir, id+".json"), true)
	if e != nil {
		return nil, poolClaim{}, e
	}
	claim, e := tenantNetworkTombstoneClaim(id, raw)
	if e != nil {
		return nil, poolClaim{}, e
	}
	return raw, claim, nil
}

func sec90PathTenantNetworkTombstoned(workspace, id string) (bool, error) {
	route := filepath.Join(workspace, "fleet", id+".json")
	// A plain read: the guard refuses, it never authorizes a removal.
	raw, e := readJournalMode(route, false)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	var v fleetEntry
	if decode(raw, &v) != nil || v.OperationID != id || !operationPattern.MatchString(v.Owner) {
		return false, ErrRecoveryRequired
	}
	_, e = os.Lstat(filepath.Join(workspace, "fleet", v.Owner, tenantNetworkReleasedFamily, id+".json"))
	if e == nil {
		return true, nil
	}
	if os.IsNotExist(e) {
		return false, nil
	}
	return false, e
}

func sec90PathWriteTenantNetworkTombstone(dirfd int, name string, raw []byte) error {
	fd, e := unix.Openat(dirfd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	label := "tenant-network-tombstone:" + name
	n, e := durableWriter(f, label).Write(raw)
	if e != nil {
		return e
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	if e = durableSyncFile(f, label); e != nil {
		return e
	}
	return durableNamespace("link", label, func() error {
		return unix.Linkat(unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(fd), dirfd, name, unix.AT_SYMLINK_FOLLOW)
	})
}

func sec90PathPruneTenantNetworkHistoryLocked(f *PersistentFleet, ctx context.Context) (tenantNetworkPruneResult, error) {
	var result tenantNetworkPruneResult
	if f.closed {
		return result, ErrInvalid
	}
	if e := recoveryAdmissionFence(f.p); e != nil {
		return result, e
	}
	if f.tenantNetworkSessionsInFlight() {
		return result, errQualificationPruneDeferred
	}
	poolDir := filepath.Join(f.p.Workspace, "persistent-network")
	if _, e := os.Lstat(poolDir); os.IsNotExist(e) {
		return result, nil
	} else if e != nil {
		return result, e
	}
	routes, e := f.entries()
	if e != nil {
		return result, e
	}
	lock, e := qualificationHistoryPoolLock(ctx)
	if e != nil {
		return result, e
	}
	defer lock.Close()
	pfd, e := openQualificationHistoryDir(poolDir)
	if e != nil {
		return result, e
	}
	defer unix.Close(pfd)
	entries, present, raws, e := readPoolRecordBytes(f.p.Workspace)
	if e != nil {
		return result, e
	}
	if e = sameQualificationHistoryDir(pfd, poolDir); e != nil {
		return result, e
	}
	result.Occupancy = TenantNetworkPoolOccupancy{Observed: true, Allocations: len(entries), Limit: persistentNetworkRecords}
	unreleasedLinks := map[string]int{}
	for id, entry := range entries {
		if !entry.Released {
			unreleasedLinks[id[:10]]++
		}
	}
	// The released tenant allocations, grouped by route owner.
	kept := map[string]int{}
	byOwner := map[string][]string{}
	for id, entry := range entries {
		if !entry.Released || entry.Claim.Namespace != "ac-persistent-"+id {
			continue
		}
		v, ok := routes[id]
		if !ok || v.NetworkMode != "restricted_ipv4_egress" || v.Owner == "" {
			kept[tenantKeptNoRoute]++
			continue
		}
		byOwner[v.Owner] = append(byOwner[v.Owner], id)
	}
	// The same rule as snapshotOwnerPending, read once for every owner.
	pending := map[string]bool{}
	if len(byOwner) != 0 {
		states, e := readSnapshots(filepath.Join(f.p.Workspace, "paired-snapshots"))
		if e != nil {
			return result, e
		}
		for _, s := range states {
			if !s.Ready && !s.Deleted {
				pending[s.Intent.Command.DiskOwnerOperationID] = true
			}
		}
	}
	ownerIDs := make([]string, 0, len(byOwner))
	for id, ids := range byOwner {
		// Classification is in ID order, so a run is deterministic: which
		// candidates precede an owner failure does not depend on map order.
		sort.Strings(ids)
		ownerIDs = append(ownerIDs, id)
	}
	sort.Strings(ownerIDs)
	owners := map[string]*sec90PathTenantOwner{}
	defer func() {
		for _, o := range owners {
			if o.tdir >= 0 {
				unix.Close(o.tdir)
			}
			if o.wsfd >= 0 {
				unix.Close(o.wsfd)
			}
		}
	}()
	for _, id := range ownerIDs {
		o := &sec90PathTenantOwner{tenantNetworkOwner: tenantNetworkOwner{id: id, wsPath: filepath.Join(f.dir, id)}, wsfd: -1, tdir: -1}
		owners[id] = o
		route, ok := routes[id]
		if !ok || route.Owner != id {
			o.err = ErrRecoveryRequired
			continue
		}
		o.route = route
		unlock, err := sec90PathHoldTenantNetworkOwner(f, o, pending[id])
		if unlock != nil {
			defer unlock()
		}
		if err != nil {
			o.err = err
		}
		// Every tombstone names a route of this owner.
		for tid := range o.tombstones {
			if v, ok := routes[tid]; !ok || v.Owner != id || v.NetworkMode != "restricted_ipv4_egress" {
				o.err = ErrRecoveryRequired
			}
		}
	}
	// Candidates, by owner.
	var candidates []tenantNetworkCandidate
	for _, ownerID := range ownerIDs {
		o := owners[ownerID]
		for _, id := range byOwner[ownerID] {
			entry := entries[id]
			c := tenantNetworkCandidate{ID: id, Owner: ownerID, CreatedAt: entry.Claim.CreatedAt}
			if entry.Staged {
				// A restore's stage-shaped set (phase 1 keeps it): the pool
				// reader accepts no stage-shaped midpoint, and the reboot
				// inventory refuses staged claims in any form.
				c.Kept = tenantKeptRestore
				candidates = append(candidates, c)
				continue
			}
			complete := tenantNetworkPoolComplete(entry, present[id])
			if !o.tenantNetworkOwner.usable() {
				if !complete {
					continue // a midpoint of a held or failed owner waits
				}
				c.Kept = o.kept
				if o.err != nil {
					c.Kept = tenantKeptOwnerSkipped
				}
				candidates = append(candidates, c)
				continue
			}
			tombstone, tombstoned := o.tombstones[id]
			if !complete || tombstoned {
				// D1's midpoint form: the tombstone already holds the
				// released bytes. Anything else (a partial set without a
				// tombstone, or one that differs) is a state no prune
				// leaves: the owner fails with every file in place.
				if !tombstoned || !bytes.Equal(tombstone, raws[id][".released.json"]) {
					o.err = ErrRecoveryRequired
					continue
				}
				// D2 to D5 still hold for a resumed midpoint; one that fails
				// them waits (every reader accepts it as it is).
				if reason := tenantNetworkKeep(&o.tenantNetworkOwner, entry, id, raws[id], routes[id].CommandSHA256, unreleasedLinks); reason != "" {
					kept[reason]++
					continue
				}
				c.Midpoint = true
				candidates = append(candidates, c)
				continue
			}
			c.Kept = tenantNetworkKeep(&o.tenantNetworkOwner, entry, id, raws[id], routes[id].CommandSHA256, unreleasedLinks)
			if c.Kept == "" {
				c.TerminalAt = *o.stopped[id].StoppedAt
			}
			candidates = append(candidates, c)
		}
	}
	// An owner failed while its candidates were classified keeps them all.
	filtered := candidates[:0]
	for _, c := range candidates {
		if o := owners[c.Owner]; o.err != nil {
			if c.Midpoint {
				continue
			}
			c.Kept = tenantKeptOwnerSkipped
		}
		filtered = append(filtered, c)
	}
	victims, selectionKept := tenantNetworkVictims(filtered, tenantNetworkClock(), tenantNetworkBatch)
	for k, v := range selectionKept {
		kept[k] += v
	}
	result.Occupancy.Kept = tenantNetworkKeptCounts(kept)
	ownerErr := error(nil)
	for _, id := range ownerIDs {
		if err := owners[id].err; err != nil && (ownerErr == nil || errors.Is(ownerErr, errTenantNetworkOwnerBusy)) {
			ownerErr = err
		}
	}
	if len(victims) == 0 {
		return result, ownerErr
	}
	// D3 durably: each victim's stopped record (data, then one barrier per
	// owner history directory) before anything it authorizes changes. A
	// stop only the page cache knows must never authorize a removal.
	synced := map[string]bool{}
	for _, id := range victims {
		o := owners[routes[id].Owner]
		dir := filepath.Join(o.wsPath, "persistent")
		if _, err := readJournalFile(filepath.Join(dir, id+".stopped.json"), true); err != nil {
			return result, err
		}
		if !synced[dir] {
			if err := syncDir(dir); err != nil {
				return result, err
			}
			synced[dir] = true
		}
	}
	// The last cancellation point. Once the first tombstone is written the
	// steps finish, with their barriers, or stop at the first I/O error: a
	// cancelled caller never leaves a step half applied and un-fsynced.
	if e = ctx.Err(); e != nil {
		return result, e
	}
	victimOwners := map[string]bool{}
	var early, released []string
	for _, id := range victims {
		o := owners[routes[id].Owner]
		victimOwners[o.id] = true
		if _, ok := o.tombstones[id]; !ok {
			if e = sec90PathEnsureTombstoneDirectory(o); e != nil {
				return result, e
			}
			if e = sec90PathWriteTenantNetworkTombstone(o.tdir, id+".json", raws[id][".released.json"]); e != nil {
				return result, e
			}
		}
		for _, kind := range present[id] {
			if kind == ".released.json" {
				released = append(released, id+kind)
			} else {
				early = append(early, id+kind)
			}
		}
	}
	// Step 1's barrier: each tombstone directory, then its name in the
	// owner workspace (a directory an interrupted prune created may not
	// be durable yet), before any pool record goes.
	for _, id := range ownerIDs {
		if o := owners[id]; victimOwners[id] && o.tdir >= 0 {
			if e = durableSyncDir(o.tdir, "tenant-network-tombstone"); e != nil {
				return result, e
			}
			if e = durableSyncDir(o.wsfd, "tenant-network-tombstone-dir"); e != nil {
				return result, e
			}
		}
	}
	step := func(label string, names []string) error {
		if len(names) == 0 {
			return nil
		}
		for _, name := range names {
			if err := durableNamespace("unlink", label+":"+name, func() error { return unix.Unlinkat(pfd, name, 0) }); err != nil {
				return err
			}
			result.Unlinked++
		}
		return durableSyncDir(pfd, label)
	}
	if e = step("tenant-network-pool", early); e != nil {
		return result, e
	}
	if e = step("tenant-network-released", released); e != nil {
		return result, e
	}
	result.Occupancy.Allocations -= len(victims)
	result.Occupancy.Removed = len(victims)
	return result, ownerErr
}

func sec90PathHoldTenantNetworkOwner(f *PersistentFleet, o *sec90PathTenantOwner, snapshotPending bool) (func(), error) {
	var release []func()
	unlock := func() {
		for i := len(release) - 1; i >= 0; i-- {
			release[i]()
		}
	}
	m := f.managers[o.id]
	if m != nil {
		if !m.mu.TryLock() {
			o.kept = tenantKeptOwnerSkipped
			return unlock, errTenantNetworkOwnerBusy
		}
		release = append(release, m.mu.Unlock)
		if m.closed {
			o.kept = tenantKeptOwnerSkipped
			return unlock, errTenantNetworkOwnerBusy
		}
	}
	p := f.ownerProfile(o.route)
	reader := m
	if m != nil && m.session != nil {
		// The live session holds the workspace lock in this process, and
		// every owner mutation runs under m.mu, which is held here.
		if m.lock == nil {
			return unlock, ErrRecoveryRequired
		}
		o.live = m.active.OperationID
	} else {
		lock, err := persistentProfileLock(p)
		if errors.Is(err, ErrBusy) {
			o.kept = tenantKeptOwnerSkipped
			return unlock, errTenantNetworkOwnerBusy
		}
		if err != nil {
			return unlock, err
		}
		release = append(release, func() { lock.Close() })
		if reader == nil {
			reader = &PersistentManager{p: p}
		}
	}
	// D4, owner level (the preconditions PersistentFleet.Delete uses).
	if f.checkpointActivities[o.id] != nil || snapshotPending || (m != nil && m.guestExecPending()) {
		o.kept = tenantKeptOwnerBusy
		return unlock, nil
	}
	if checkpointLifecycleFence(o.wsPath) != nil {
		o.kept = tenantKeptOwnerFenced
		return unlock, nil
	}
	if restarts, err := os.ReadDir(filepath.Join(o.wsPath, "persistent-restarts")); err == nil && len(restarts) != 0 {
		o.kept = tenantKeptOwnerFenced
		return unlock, nil
	} else if err != nil && !os.IsNotExist(err) {
		return unlock, err
	}
	stopped, err := reader.history()
	if err != nil {
		return unlock, err
	}
	o.stopped = stopped
	if o.recovering, err = sec90PathTenantNetworkOpenRecoveries(o.wsPath); err != nil {
		return unlock, err
	}
	fd, err := unix.Open(o.wsPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return unlock, err
	}
	o.wsfd = fd
	o.tombstones, err = sec90PathReadTombstones(o)
	return unlock, err
}

func sec90PathTenantNetworkOpenRecoveries(workspace string) (map[string]bool, error) {
	out := map[string]bool{}
	names, err := os.ReadDir(filepath.Join(workspace, "persistent-recovery"))
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	receipts := map[string]bool{}
	for _, entry := range names {
		name := entry.Name()
		switch {
		case strings.HasSuffix(name, ".intent.json"):
			out[strings.TrimSuffix(name, ".intent.json")] = true
		case strings.HasSuffix(name, ".receipt.json"):
			receipts[strings.TrimSuffix(name, ".receipt.json")] = true
		}
	}
	for id := range receipts {
		delete(out, id)
	}
	return out, nil
}

func sec90PathReadTombstones(o *sec90PathTenantOwner) (map[string][]byte, error) {
	out := map[string][]byte{}
	dir := filepath.Join(o.wsPath, tenantNetworkReleasedFamily)
	fd, err := openQualificationHistoryDir(dir)
	if err == unix.ENOENT {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	o.tdir = fd
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(persistentNetworkRecords + 1)
	f.Close()
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > persistentNetworkRecords {
		return nil, ErrRecoveryRequired
	}
	for _, name := range names {
		id := strings.TrimSuffix(name, ".json")
		if name != id+".json" || !operationPattern.MatchString(id) {
			return nil, ErrRecoveryRequired
		}
		raw, err := readJournalFile(filepath.Join(dir, name), true)
		if err != nil {
			return nil, err
		}
		if _, err = tenantNetworkTombstoneClaim(id, raw); err != nil {
			return nil, err
		}
		out[id] = raw
	}
	if len(out) != 0 {
		if err = syncDir(dir); err != nil {
			return nil, err
		}
	}
	if err = sameQualificationHistoryDir(fd, dir); err != nil {
		return nil, err
	}
	return out, nil
}

func sec90PathEnsureTombstoneDirectory(o *sec90PathTenantOwner) error {
	if o.tdir >= 0 {
		return nil
	}
	err := durableNamespace("mkdir", "tenant-network-tombstone-dir", func() error { return unix.Mkdirat(o.wsfd, tenantNetworkReleasedFamily, 0700) })
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	if err = durableSyncDir(o.wsfd, "tenant-network-tombstone-dir"); err != nil {
		return err
	}
	fd, err := openQualificationHistoryDir(filepath.Join(o.wsPath, tenantNetworkReleasedFamily))
	if err != nil {
		return err
	}
	o.tdir = fd
	return nil
}
