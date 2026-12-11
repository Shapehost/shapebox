//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// tenantNetworkClock is the tenant prune's notion of now (tests replay long
// runs on a synthetic clock).
var tenantNetworkClock = func() time.Time { return time.Now().UTC() }

// tenantNetworkTombstoneClaim validates a tombstone's exact bytes: one
// canonical pool claim of a tenant allocation id, of the active shape (the
// prune never tombstones a restore's stage-shaped claim).
func tenantNetworkTombstoneClaim(id string, raw []byte) (poolClaim, error) {
	var claim poolClaim
	if decode(raw, &claim) != nil || !claim.valid() || claim.ID != id || claim.Namespace != "ac-persistent-"+id || claim.HostIfIndex < 1 || !digestPattern.MatchString(claim.HostPolicySHA256) || !digestPattern.MatchString(claim.NamespacePolicySHA256) {
		return poolClaim{}, ErrRecoveryRequired
	}
	canonical, e := json.Marshal(claim)
	if e != nil || !bytes.Equal(canonical, raw) {
		return poolClaim{}, ErrRecoveryRequired
	}
	if claim.InnerIfIndex != 0 || claim.TapIfIndex != 0 || claim.NamespaceDevice != 0 || claim.NamespaceInode != 0 || claim.TapMAC != "" {
		return poolClaim{}, ErrRecoveryRequired
	}
	return claim, nil
}

// readTenantNetworkTombstone reads one tombstone of the owner workspace
// durably (data and directory barrier). A missing tombstone is returned as
// the os error; any other unexpected state is ErrRecoveryRequired.
//
// SEC-90 slice 5d: the workspace is pinned without following a final
// symlink, the tombstone directory opened below it and checked on its
// descriptor as the path form checked it (the helper's directory, mode bits
// 0700), and the tombstone read and the directory fsynced below it.
func readTenantNetworkTombstone(workspace, id string) ([]byte, poolClaim, error) {
	if !operationPattern.MatchString(id) {
		return nil, poolClaim{}, ErrInvalid
	}
	ws, e := pinTenantWorkspace(workspace)
	if e != nil {
		return nil, poolClaim{}, e
	}
	defer ws.Close()
	dir, e := openTenantOwnerDir(ws, tenantNetworkReleasedFamily)
	if e != nil {
		return nil, poolClaim{}, e
	}
	defer dir.Close()
	if st, e := journalStat(dir); e != nil || !journalPrivateDirectory(st) {
		return nil, poolClaim{}, ErrRecoveryRequired
	}
	raw, e := readJournalModeAt(dir, id+".json", true)
	if e != nil {
		return nil, poolClaim{}, e
	}
	claim, e := tenantNetworkTombstoneClaim(id, raw)
	if e != nil {
		return nil, poolClaim{}, e
	}
	return raw, claim, nil
}

// tenantNetworkTombstoned reports whether a tenant prune removed allocation
// id from the pool rooted at workspace: its route names an owner whose
// tombstone directory holds id. Setup uses it as defense in depth (design
// R2); the owner's persistent history and the exclusive route write are the
// primary reuse guards. An ID without a route (qualification) has none.
//
// SEC-90 slice 5d: the workspace is pinned without following a final
// symlink, and the fleet directory, the owner workspace and its tombstone
// directory are each opened below the one before (none was checked by the
// path form); the route is read and the tombstone looked up below them. A
// missing directory on the way is a missing tombstone, as it was.
func tenantNetworkTombstoned(workspace, id string) (bool, error) {
	root, e := pinTenantWorkspace(workspace)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	defer root.Close()
	fleet, e := openTenantOwnerDir(root, "fleet")
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	defer fleet.Close()
	// A plain read: the guard refuses, it never authorizes a removal.
	raw, e := readJournalModeAt(fleet, id+".json", false)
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
	owner, e := openTenantOwnerDir(fleet, v.Owner)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	defer owner.Close()
	dir, e := openTenantOwnerDir(owner, tenantNetworkReleasedFamily)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	defer dir.Close()
	_, e = lstatJournalAt(dir, id+".json")
	if e == nil {
		return true, nil
	}
	if os.IsNotExist(e) {
		return false, nil
	}
	return false, e
}

// writeTenantNetworkTombstone publishes exactly raw as dirfd/name: an
// unnamed O_TMPFILE inode is written and fsynced, then linked to its name.
// No partial tombstone is ever visible under its name (unlike writeExclusive,
// which creates the name first). The link goes through /proc/self/fd with
// AT_SYMLINK_FOLLOW, which (unlike AT_EMPTY_PATH) needs no
// CAP_DAC_READ_SEARCH. The caller fsyncs the directory. dir is the tombstone
// directory the prune opened below the pinned owner workspace (SEC-90 slice
// 5d): the inode is created in, and linked into, that directory.
func writeTenantNetworkTombstone(dir *os.File, name string, raw []byte) error {
	dirfd := int(dir.Fd())
	defer runtime.KeepAlive(dir)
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

// tenantNetworkOwner is one owner the prune holds while it runs.
type tenantNetworkOwner struct {
	id, wsPath string
	route      fleetEntry
	// kept, when set, keeps every allocation of the owner (a fixed reason).
	kept string
	// err, when set, failed the owner: its allocations are kept and the
	// prune reports the error's class.
	err        error
	live       string
	stopped    map[string]PersistentStatus
	recovering map[string]bool
	tombstones map[string][]byte
	// ws is the owner workspace pinned from the owner lock, tdir its
	// tombstone directory and journal its lifecycle journal, each opened
	// below ws (SEC-90 slice 5d); nil until opened.
	ws, tdir, journal *os.File
}

func (o *tenantNetworkOwner) usable() bool { return o.kept == "" && o.err == nil }

// tenantNetworkSessionsInFlight reports any fleet session that may still
// prepare a recovery, disposal, retirement or transition (D4, fleet level).
// Called with f.mu held.
func (f *PersistentFleet) tenantNetworkSessionsInFlight() bool {
	return len(f.ordinaryDisposalSessions) != 0 || len(f.ordinaryCleanupSessions) != 0 || len(f.transitionPredecessorDisposalSessions) != 0 || len(f.transitionResumeSessions) != 0 || len(f.transitionAmbiguousDisposalSessions) != 0 || len(f.transitionDisposalSessions) != 0 || len(f.transitionAmbiguousSessions) != 0 || len(f.transitionNeverSessions) != 0 || len(f.transitionTerminalSessions) != 0 || len(f.resumeDisposalSessions) != 0 || len(f.ordinaryRecoverySessions) != 0 || len(f.resumeRetirementSessions) != 0
}

// tenantNetworkPruneResult is what one tenant prune saw and did.
type tenantNetworkPruneResult struct {
	Occupancy TenantNetworkPoolOccupancy
	// Unlinked counts the pool records removed.
	Unlinked int
}

// pruneTenantNetworkHistoryLocked removes dead tenant allocations from the
// shared network pool, relocating each released record to its owner's
// tombstone first (tenant_network_retention.go). It is called with f.mu held,
// after the qualification history prune released the lane and pool locks.
//
// Locks: f.mu (held) freezes routes and session maps. The shared pool lock is
// taken with the bounded qualificationHistoryPoolWait
// (errQualificationHistoryBusy), and held from the pool read through the last
// directory fsync, so every locked pool reader sees the state before the
// prune or after a complete step. Each owner's manager mutex is then only
// tried (TryLock) and its workspace lock taken without waiting
// (persistentProfileLock, which also applies the reboot recovery fence),
// unless the owner's live session already holds it in this process. Neither
// can wait, so taking them after the pool lock adds no wait-for edge: the
// only blocking acquisition is the bounded pool wait. A held owner is skipped
// (errTenantNetworkOwnerBusy). The pool, each owner's persistent history,
// recovery journal and tombstones are read before anything changes, and any
// unreadable or unexpected record fails that owner with every file in place.
//
// Removal runs in three steps, each made durable before the next begins:
//
//  1. each victim's tombstone (O_TMPFILE, exact released bytes, fsync, link),
//     then each owner's tombstone directory fsync;
//  2. each victim's pre-release pool records, then the pool directory fsync;
//  3. each victim's released record, then the pool directory fsync.
//
// Every write, link, unlink and fsync goes through the durable seam.
// Cancellation is honoured only before the first tombstone write; from then
// on the steps run to the end or to the first I/O error. Every state a death,
// power cut or I/O error can leave is a T0-T4 state (design §3.2) that every
// reader accepts, and the next prune resumes it (D1's midpoint rule).
func (f *PersistentFleet) pruneTenantNetworkHistoryLocked(ctx context.Context) (tenantNetworkPruneResult, error) {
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
	if present, e := tenantNetworkPoolPresent(f.p.Workspace); e != nil || !present {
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
	// SEC-90 slice 5d: the pool is read and edited below one descriptor,
	// opened and checked beneath the pinned network workspace.
	pool, e := openQualificationHistoryPool(f.p.Workspace)
	if e != nil {
		return result, e
	}
	defer pool.Close()
	entries, present, raws, e := readPoolRecordBytesAt(pool)
	if e != nil {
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
		if pending, e = tenantNetworkSnapshotsPending(f.p.Workspace); e != nil {
			return result, e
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
	owners := map[string]*tenantNetworkOwner{}
	defer func() {
		for _, o := range owners {
			for _, d := range []*os.File{o.journal, o.tdir, o.ws} {
				if d != nil {
					d.Close()
				}
			}
		}
	}()
	for _, id := range ownerIDs {
		o := &tenantNetworkOwner{id: id, wsPath: filepath.Join(f.dir, id)}
		owners[id] = o
		route, ok := routes[id]
		if !ok || route.Owner != id {
			o.err = ErrRecoveryRequired
			continue
		}
		o.route = route
		unlock, err := f.holdTenantNetworkOwner(o, pending[id])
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
			if !o.usable() {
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
				if reason := tenantNetworkKeep(o, entry, id, raws[id], routes[id].CommandSHA256, unreleasedLinks); reason != "" {
					kept[reason]++
					continue
				}
				c.Midpoint = true
				candidates = append(candidates, c)
				continue
			}
			c.Kept = tenantNetworkKeep(o, entry, id, raws[id], routes[id].CommandSHA256, unreleasedLinks)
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
	// stop only the page cache knows must never authorize a removal. The
	// records are read below the lifecycle journal opened beneath the owner
	// workspace the prune pinned (SEC-90 slice 5d).
	synced := map[string]bool{}
	for _, id := range victims {
		o := owners[routes[id].Owner]
		if o.journal == nil {
			return result, ErrRecoveryRequired
		}
		if _, err := readJournalAt(o.journal, id+".stopped.json", true); err != nil {
			return result, err
		}
		if !synced[o.id] {
			if err := syncJournalDir(o.journal); err != nil {
				return result, err
			}
			synced[o.id] = true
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
			if e = o.ensureTombstoneDirectory(); e != nil {
				return result, e
			}
			if e = writeTenantNetworkTombstone(o.tdir, id+".json", raws[id][".released.json"]); e != nil {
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
		if o := owners[id]; victimOwners[id] && o.tdir != nil {
			if e = durableSyncDirFile(o.tdir, "tenant-network-tombstone"); e != nil {
				return result, e
			}
			if e = durableSyncDirFile(o.ws, "tenant-network-tombstone-dir"); e != nil {
				return result, e
			}
		}
	}
	step := func(label string, names []string) error {
		if len(names) == 0 {
			return nil
		}
		for _, name := range names {
			if err := durableNamespace("unlink", label+":"+name, func() error { return unlinkJournalAt(pool, name) }); err != nil {
				return err
			}
			result.Unlinked++
		}
		return durableSyncDirFile(pool, label)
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

// tenantNetworkPoolComplete reports whether an allocation's pool set is
// complete for its shape (a midpoint otherwise).
func tenantNetworkPoolComplete(entry poolEntry, present []string) bool {
	want := []string{".intent.json", ".active.json", ".released.json"}
	if !entry.Active {
		want = []string{".intent.json", ".released.json"}
	}
	have := map[string]bool{}
	for _, kind := range present {
		have[kind] = true
	}
	for _, kind := range want {
		if !have[kind] {
			return false
		}
	}
	return true
}

// tenantNetworkKeep returns why a released tenant allocation of a usable
// owner is not dead (D1, D3, D5), or "".
func tenantNetworkKeep(o *tenantNetworkOwner, entry poolEntry, id string, raw map[string][]byte, command string, unreleasedLinks map[string]int) string {
	if !entry.Active {
		return tenantKeptBaseShaped
	}
	if other, ok := raw[".active.json"]; ok && !bytes.Equal(other, raw[".released.json"]) {
		return tenantKeptByteMismatch
	}
	stopped, ok := o.stopped[id]
	if !ok || stopped.State != "stopped" || !stopped.ValidObservation() || !stopped.Evidence.CleanupVerified || stopped.StoppedAt == nil || stopped.CommandSHA256 != command {
		return tenantKeptNoTerminal
	}
	if o.recovering[id] {
		return tenantKeptRecoveryOpen
	}
	if id == o.live || unreleasedLinks[id[:10]] != 0 {
		return tenantKeptLinkReuse
	}
	return ""
}

// holdTenantNetworkOwner applies D4 to one owner and takes its locks: its
// manager mutex (TryLock) and workspace lock (LOCK_NB through
// persistentProfileLock, or the live session's). It then reads the owner's
// stopped history, open stopped recoveries and tombstones. The returned
// function releases what was taken.
//
// SEC-90 slice 5d: after the D4 checks that need no owner journal, the owner
// workspace is pinned once from the lock held (pinPersistentWorkspace), and
// the restart and recovery journals, the history and the tombstones are
// read below that pin; o.ws keeps it for the tombstone writes and o.journal
// the lifecycle journal for the stopped records' durable read.
func (f *PersistentFleet) holdTenantNetworkOwner(o *tenantNetworkOwner, snapshotPending bool) (func(), error) {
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
	var held *os.File
	if m != nil && m.session != nil {
		// The live session holds the workspace lock in this process, and
		// every owner mutation runs under m.mu, which is held here.
		if m.lock == nil {
			return unlock, ErrRecoveryRequired
		}
		held = m.lock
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
		held = lock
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
	ws, err := pinPersistentWorkspace(held, o.wsPath)
	if err != nil {
		return unlock, err
	}
	o.ws = ws
	if empty, err := tenantOwnerDirEmpty(ws, tenantNetworkRestartsName); err != nil {
		return unlock, err
	} else if !empty {
		o.kept = tenantKeptOwnerFenced
		return unlock, nil
	}
	// The history is read below the lifecycle journal opened here, which
	// the prune keeps: the stopped records that authorize a removal are
	// read again, durably, below the journal they were judged in.
	if o.journal, err = openPersistentJournalIfExists(ws, persistentJournalName); err != nil {
		return unlock, err
	}
	stopped, err := reader.historyAt(o.journal, "")
	if err != nil {
		return unlock, err
	}
	o.stopped = stopped
	if o.recovering, err = tenantNetworkOpenRecoveries(ws); err != nil {
		return unlock, err
	}
	o.tombstones, err = o.readTombstones()
	return unlock, err
}

// ownerProfile is the owner runtime profile f.manager would build for route
// v, without creating a manager.
func (f *PersistentFleet) ownerProfile(v fleetEntry) Profile {
	p := f.p
	p.RuntimeProfile = cloneRuntimeProfile(v.RuntimeProfile)
	p.RuntimeProfileSHA256 = v.RuntimeProfileSHA256
	p.Workspace = filepath.Join(f.dir, v.Owner)
	p.UID = v.RuntimeUID
	p.GID = v.RuntimeGID
	p.PersistentNetworkMode = v.NetworkMode
	p.networkWorkspace = f.p.Workspace
	return p
}

// tenantNetworkOpenRecoveries lists the operations with an ordinary stopped
// recovery intent and no receipt (persistent-recovery). recoverStopped runs
// cleanup in that state without checking for a stopped record, so those
// operations are never victims (design §3.6: a caller that cannot be pinned
// keeps its operations out of the victim set). The journal is listed below
// the pinned owner workspace ws (SEC-90 slice 5d).
func tenantNetworkOpenRecoveries(ws *os.File) (map[string]bool, error) {
	out := map[string]bool{}
	dir, err := openTenantOwnerDir(ws, tenantNetworkRecoveryName)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := listJournalAt(dir, -1)
	if err != nil {
		return nil, err
	}
	receipts := map[string]bool{}
	for _, name := range names {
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

// readTombstones reads every tombstone of the owner durably: each record's
// data is fsynced, then one directory barrier. Each must be a canonical
// active- or stage-shaped claim of a route of this owner. The tombstone
// directory is opened below the pinned owner workspace and kept for the
// prune's writes; it must still be the directory at its name when the read
// ends (SEC-90 slice 5d).
func (o *tenantNetworkOwner) readTombstones() (map[string][]byte, error) {
	out := map[string][]byte{}
	dir, err := openTenantTombstones(o.ws)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	o.tdir = dir
	names, err := listJournalAt(dir, persistentNetworkRecords+1)
	if err != nil {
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
		raw, err := readJournalAt(dir, name, true)
		if err != nil {
			return nil, err
		}
		if _, err = tenantNetworkTombstoneClaim(id, raw); err != nil {
			return nil, err
		}
		out[id] = raw
	}
	if len(out) != 0 {
		if err = syncJournalDir(dir); err != nil {
			return nil, err
		}
	}
	if err = sameJournalEntry(o.ws, tenantNetworkReleasedFamily, dir); err != nil {
		return nil, err
	}
	return out, nil
}

// ensureTombstoneDirectory creates the owner's tombstone directory (0700)
// if absent and makes its name durable in the owner workspace, both below
// the pinned owner workspace, and opens it below it.
func (o *tenantNetworkOwner) ensureTombstoneDirectory() error {
	if o.tdir != nil {
		return nil
	}
	err := durableNamespace("mkdir", "tenant-network-tombstone-dir", func() error { return mkdirJournalAt(o.ws, tenantNetworkReleasedFamily) })
	if err != nil && !os.IsExist(err) {
		return err
	}
	if err = durableSyncDirFile(o.ws, "tenant-network-tombstone-dir"); err != nil {
		return err
	}
	dir, err := openTenantTombstones(o.ws)
	if err != nil {
		return err
	}
	o.tdir = dir
	return nil
}

// tenantNetworkPoolPresent reports whether the network workspace has a pool
// directory: an existence check only, before the prune takes any lock. The
// pool is opened below the pinned network workspace after the pool lock
// (openQualificationHistoryPool).
func tenantNetworkPoolPresent(network string) (bool, error) {
	_, e := os.Lstat(filepath.Join(network, "persistent-network"))
	if os.IsNotExist(e) {
		return false, nil
	}
	return e == nil, e
}

// tenantNetworkSnapshotsPending is the same rule as snapshotOwnerPending,
// read once for every owner: the owners with a paired snapshot neither
// ready nor deleted (the paired snapshot family, read as before).
func tenantNetworkSnapshotsPending(network string) (map[string]bool, error) {
	states, e := readSnapshots(filepath.Join(network, "paired-snapshots"))
	if e != nil {
		return nil, e
	}
	pending := map[string]bool{}
	for _, s := range states {
		if !s.Ready && !s.Deleted {
			pending[s.Intent.Command.DiskOwnerOperationID] = true
		}
	}
	return pending, nil
}
