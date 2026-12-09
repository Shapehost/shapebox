//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// openQualificationHistoryDir opens a protected journal directory without
// following a final symlink.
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
// fd was opened on, so the removals act on the directory that was scanned.
func sameQualificationHistoryDir(fd int, path string) error {
	var a, b unix.Stat_t
	if unix.Fstat(fd, &a) != nil || unix.Lstat(path, &b) != nil || a.Dev != b.Dev || a.Ino != b.Ino {
		return ErrRecoveryRequired
	}
	return nil
}

// qualificationHistoryDir requires an opened journal or pool directory to
// have exactly mode 0700 (no setuid, setgid or sticky bit), beyond the
// private journal checks it was opened with, as the prune always did. It
// closes d when it refuses.
func qualificationHistoryDir(d *os.File) (*os.File, error) {
	st, err := journalStat(d)
	if err != nil || st.Mode&07777 != 0700 {
		d.Close()
		return nil, ErrRecoveryRequired
	}
	return d, nil
}

// openQualificationHistoryPool pins the network workspace and opens its pool
// directory below it, both checked on their descriptors as readPoolRecords
// checks them (openPoolJournal), and the pool also as qualificationHistoryDir
// does. A missing
// pool directory is returned as is (os.IsNotExist).
func openQualificationHistoryPool(network string) (*os.File, error) {
	root, err := openJournalRoot(network)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer root.Close()
	if operationsJournalOpenedHook != nil {
		operationsJournalOpenedHook(root)
	}
	if st, err := journalStat(root); err != nil || !journalPrivateDirectory(st) {
		return nil, ErrRecoveryRequired
	}
	d, err := openJournalBeneath(root, "persistent-network")
	if journalLinkRefused(err) {
		return nil, ErrRecoveryRequired
	}
	if err != nil {
		return nil, err
	}
	if operationsJournalOpenedHook != nil {
		operationsJournalOpenedHook(d)
	}
	if st, err := journalStat(d); err != nil || !journalPrivateDirectory(st) {
		d.Close()
		return nil, ErrRecoveryRequired
	}
	return qualificationHistoryDir(d)
}

// qualificationHistoryLockedHook is test-only: when set, the qualification
// history prune calls it after it locked the lane workspace and before it
// pins the workspace it locked, so a test can move the locked workspace away
// inside the call (TestSEC90Slice5PruneActsBelowLockedWorkspace). It is nil
// in production and never configured from the environment.
var qualificationHistoryLockedHook func()

// pruneQualificationHistory removes the settled, unreferenced lane operations
// (qualificationHistoryVictims) from the lane journal and their released
// qualification allocations from the shared network pool.
//
// It takes the lane workspace's exclusion lock without waiting (as Run,
// Lookup and Fence do; a held lane returns ErrBusy), then the shared pool
// lock, waiting at most qualificationHistoryPoolWait
// (errQualificationHistoryBusy), and holds both to the end: lock order
// lane -> pool. Every journal record, capture-directory record and pool
// record is read durably (data fsync each, one directory
// barrier each) before anything is removed; any unreadable or unexpected
// record fails the prune with every file in place. Removal runs in four
// steps, each made durable with one directory fsync before the next begins:
//
//  1. each victim's journal intent (its receipt is now a lone receipt);
//  2. each victim's pool intent and active records;
//  3. each victim's pool released record;
//  4. each victim's lone receipt.
//
// Every unlink and fsync goes through the durable seam. Cancellation is
// honoured only before the first unlink; from then on the four steps run to
// the end or to the first I/O error. A death, power cut or I/O error at any
// point leaves a state every reader accepts, and the next prune (which
// selects the same victims: none of their properties can change) finishes it.
// root may be nil when the root workspace has no capture directory. Like
// every ordinary writer of the lane workspace, the prune refuses while a
// reboot recovery fence holds the root (recoveryAdmissionFence): the
// recovery inventory reads this history.
func pruneQualificationHistory(ctx context.Context, lane Profile, root *qualificationWorkspacePin, network string, running string, now time.Time) (int, error) {
	fd, err := unix.Open(lane.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return 0, ErrBusy
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	if err = recoveryAdmissionFence(lane); err != nil {
		return 0, err
	}
	if qualificationHistoryLockedHook != nil {
		qualificationHistoryLockedHook()
	}
	// SEC-90: the lane journal is read and edited, and the pool read and
	// edited, below the directories this prune opened once
	// (operations_journal.go).
	lroot, err := pinOperationsWorkspace(fd, lane.Workspace)
	if err != nil {
		return 0, err
	}
	defer lroot.Close()
	journalDir, err := openOperationsJournal(lroot)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if journalDir, err = qualificationHistoryDir(journalDir); err != nil {
		return 0, err
	}
	defer journalDir.Close()
	journal, err := scanJournalAt(ctx, journalDir, false, true, laneJournal)
	if err != nil {
		return 0, err
	}
	captured := map[string]bool{}
	if root != nil {
		scan, err := scanQualificationCaptures(ctx, root)
		if err != nil {
			return 0, err
		}
		for _, r := range scan.records {
			captured[r.ID] = true
		}
		for _, id := range scan.orphans {
			captured[id] = true
		}
	}
	// Lock order lane -> pool. Only this wait is bounded: a pool held by a
	// tenant network transaction defers the prune (errQualificationHistoryBusy)
	// rather than holding f.mu behind it. The durable scans before and after
	// it run under the caller's context alone, so a slow disk makes the prune
	// slow, never silently skipped.
	lock, err := qualificationHistoryPoolLock(ctx)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	poolDir, err := openQualificationHistoryPool(network)
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	entries := map[string]poolEntry{}
	present := map[string][]string{}
	if poolDir != nil {
		defer poolDir.Close()
		if entries, present, _, err = readPoolRecordBytesAt(poolDir); err != nil {
			return 0, err
		}
	}
	pool := map[string]qualificationHistoryPool{}
	for id, e := range entries {
		pool[id] = qualificationHistoryPool{Namespace: e.Claim.Namespace, Released: e.Released}
	}
	victims := qualificationHistoryVictims(journal.Receipts, captured, pool, running, now)
	if len(victims) == 0 {
		return 0, nil
	}
	// The last cancellation point. Once the first unlink runs, the removal
	// finishes every step and its barrier, or stops at the first I/O error:
	// a cancelled caller never leaves a step half applied and un-fsynced, nor
	// a durable midpoint (lone receipts, released-only pool sets) that an
	// older helper refuses. Only a process death, a power cut or an I/O error
	// can leave one. The work is bounded by the victims (at most five unlinks
	// each, and four directory fsyncs).
	if err = ctx.Err(); err != nil {
		return 0, err
	}
	removed := 0
	step := func(dir *os.File, label string, names []string) error {
		if len(names) == 0 {
			return nil
		}
		for _, name := range names {
			if err := durableNamespace("unlink", label+":"+name, func() error { return unix.Unlinkat(int(dir.Fd()), name, 0) }); err != nil {
				return err
			}
			removed++
		}
		return durableSyncDir(int(dir.Fd()), label)
	}
	var intents, poolEarly, poolReleased, receipts []string
	for _, id := range victims {
		if !journal.Retiring[id] {
			intents = append(intents, id+".intent.json")
		}
		for _, kind := range present[id] {
			if kind == ".released.json" {
				poolReleased = append(poolReleased, id+kind)
			} else {
				poolEarly = append(poolEarly, id+kind)
			}
		}
		receipts = append(receipts, id+".receipt.json")
	}
	if err = step(journalDir, "qualification-history-intent", intents); err != nil {
		return removed, err
	}
	if err = step(poolDir, "qualification-history-pool", poolEarly); err != nil {
		return removed, err
	}
	if err = step(poolDir, "qualification-history-released", poolReleased); err != nil {
		return removed, err
	}
	if err = step(journalDir, "qualification-history-receipt", receipts); err != nil {
		return removed, err
	}
	return removed, nil
}

// qualificationHistoryClock is the prune's notion of now (tests replay long
// runs on a synthetic clock).
var qualificationHistoryClock = func() time.Time { return time.Now().UTC() }

// qualificationHistoryPoolWait bounds the prune's wait for the shared pool
// lock, like the lane's other pool-lock wait under f.mu
// (qualificationResourceCapacity). A variable only so tests can shorten it.
var qualificationHistoryPoolWait = 5 * time.Second

// qualificationHistoryPoolLock takes the shared pool lock, waiting at most
// qualificationHistoryPoolWait. Only the wait's own deadline becomes
// errQualificationHistoryBusy; the caller's cancellation is returned as is.
func qualificationHistoryPoolLock(ctx context.Context) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, qualificationHistoryPoolWait)
	defer cancel()
	lock, err := poolLock(wait)
	if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return nil, errQualificationHistoryBusy
	}
	return lock, err
}

// pruneQualificationHistoryLocked is called with f.mu held and no
// qualification run in progress, after the capture prune succeeded (so the
// capture directory holds exactly what retention keeps).
func (f *PersistentFleet) pruneQualificationHistoryLocked(ctx context.Context, running string) error {
	if f.closed || f.qualification == nil {
		return ErrInvalid
	}
	lane := f.qualification.profile
	if _, err := os.Lstat(filepath.Join(lane.Workspace, "operations")); os.IsNotExist(err) {
		return nil
	}
	if len(f.checkpointActivities) != 0 || len(f.transitionResumeSessions) != 0 || len(f.resumeRetirementSessions) != 0 || len(f.ordinaryRecoverySessions) != 0 {
		return errQualificationPruneDeferred
	}
	var root *qualificationWorkspacePin
	if _, err := os.Lstat(filepath.Join(f.p.Workspace, "qualification-provenance")); err == nil {
		if root, err = pinQualificationWorkspace(f.p.Workspace); err != nil {
			return err
		}
		defer root.Close()
	} else if !os.IsNotExist(err) {
		return err
	}
	// Only the pool-lock wait inside is bounded (qualificationHistoryPoolWait).
	_, err := pruneQualificationHistory(ctx, lane, root, f.p.Workspace, running, qualificationHistoryClock())
	return err
}
