//go:build linux

package hostruntime

// SEC-90 slice 5a: the base's path forms of the smoke operations journal's
// operations (journal.go, fence.go, lookup.go, qualification_lane.go and
// qualification_history_retention_linux.go before the slice), kept only to
// compare durable traces (TestSEC90Slice5BarriersMatchPathForms) and as the
// mutation baseline. Only the names changed.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func sec90PathRun(ctx context.Context, p Profile, id string, runner Runner, observe func(context.Context, Profile) (HostGeneration, error)) (Receipt, error) {
	var empty Receipt
	if !operationPattern.MatchString(id) {
		return empty, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	fd, e := syscall.Open(p.Workspace, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return empty, e
	}
	defer syscall.Close(fd)
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return empty, ErrBusy
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	if e := recoveryAdmissionFence(p); e != nil {
		return empty, e
	}
	hash := profileHash(p)
	generation, e := observe(ctx, p)
	if e != nil {
		return empty, e
	}
	if !generation.valid() || generation.ProfileSHA256 != hash || !sameRuntimeProfile(generation.RuntimeProfile, p.RuntimeProfile) || generation.RuntimeProfileSHA256 != p.RuntimeProfileSHA256 {
		return empty, ErrInvalid
	}
	generationHash := generation.hash()
	dir := filepath.Join(p.Workspace, "operations")
	created := false
	if e = os.Mkdir(dir, 0700); e == nil {
		created = true
		if e = syncDir(p.Workspace); e != nil {
			return empty, e
		}
	} else if !os.IsExist(e) {
		return empty, e
	}
	journal, e := sec90PathScanJournal(ctx, dir, created, true, journalScopeOf(p))
	if e != nil {
		return empty, e
	}

	if _, ok := journal.Fences[id]; ok {
		return empty, ErrFenced
	}
	if r, ok := journal.Receipts[id]; ok {
		if r.ProfileSHA256 != hash {
			return empty, ErrProfileConflict
		}
		if r.Version != 2 || r.GenerationSHA256 != generationHash {
			return empty, ErrGenerationConflict
		}
		if e = syncDir(dir); e != nil {
			return empty, e
		}
		return r, nil
	}
	i := intent{OperationID: id, ProfileSHA256: hash, StartedAt: time.Now().UTC(), GenerationSHA256: generationHash}
	if e = writeExclusive(dir, id+".intent.json", i); e != nil {
		return empty, e
	}
	runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	evidence, runErr := runner.Run(runCtx, p, id)
	after, generationErr := observe(ctx, p)
	if generationErr != nil || !after.valid() || after.hash() != generationHash {
		runErr = errors.Join(runErr, ErrGenerationConflict)
	}
	r := Receipt{Version: 2, HostGeneration: &generation, GenerationSHA256: generationHash, Scope: "linux_smoke_only", OperationID: id, ProfileSHA256: hash, StartedAt: i.StartedAt, CompletedAt: time.Now().UTC(), Evidence: evidence}
	limits := runtimeCgroupLimits(generation.EffectiveRuntimeProfile())
	r.Success = evidence.Storage.Passed() && evidence.CgroupLimits["memory.max"] == limits["memory.max"] && evidence.CgroupLimits["cpu.max"] == limits["cpu.max"] && evidence.CgroupLimits["pids.max"] == limits["pids.max"] && (!p.RestrictedNetwork || evidence.Network.Passed()) && evidence.VMState == "Running" && evidence.GuestBootID != "" && runErr == nil && evidence.GuestReady && evidence.BlockProbeVerified && evidence.CleanupVerified && evidence.CgroupVerified && evidence.NetworkNamespaceVerified && evidence.ChrootVerified && evidence.RuntimeUID == p.UID && evidence.SeccompMode == 2
	if !r.Success {
		r.ErrorCode = "smoke_failed"
	}
	if !evidence.CleanupVerified {
		return r, ErrRecoveryRequired
	}
	if e = writeExclusive(dir, id+".receipt.json", r); e != nil {
		return r, e
	}
	return r, nil
}

func sec90PathScanJournal(ctx context.Context, dir string, allowEmpty, durable bool, scope journalScope) (*journalRecords, error) {
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return nil, ErrRecoveryRequired
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	if (!allowEmpty && len(entries) == 0) || len(entries) > 2048 {
		return nil, ErrRecoveryRequired
	}
	receipts := map[string]Receipt{}
	fences := map[string]FenceReceipt{}
	intents := map[string]intent{}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		name := entry.Name()
		var key string
		if strings.HasSuffix(name, ".fence.json") {
			key = strings.TrimSuffix(name, ".fence.json")
			var f FenceReceipt
			b, e := readJournalFile(filepath.Join(dir, name), durable)
			if e != nil || decode(b, &f) != nil || !f.Valid() || f.OperationID != key {
				return nil, ErrRecoveryRequired
			}
			fences[key] = f
		} else if strings.HasSuffix(name, ".intent.json") {
			key = strings.TrimSuffix(name, ".intent.json")
			var i intent
			b, e := readJournalFile(filepath.Join(dir, name), durable)
			if e != nil || decode(b, &i) != nil || i.OperationID != key || !operationPattern.MatchString(key) || !digestPattern.MatchString(i.ProfileSHA256) || i.StartedAt.IsZero() {
				return nil, ErrRecoveryRequired
			}
			intents[key] = i
		} else if strings.HasSuffix(name, ".receipt.json") {
			key = strings.TrimSuffix(name, ".receipt.json")
			var r Receipt
			b, e := readJournalFile(filepath.Join(dir, name), durable)
			if e != nil || decode(b, &r) != nil || r.OperationID != key || !operationPattern.MatchString(key) || (r.Version != 1 && r.Version != 2) || r.Scope != "linux_smoke_only" || r.Ready || !r.Evidence.CleanupVerified || !digestPattern.MatchString(r.ProfileSHA256) || r.StartedAt.IsZero() || !r.CompletedAt.After(r.StartedAt) {
				return nil, ErrRecoveryRequired
			}
			if r.Version == 2 && (r.HostGeneration == nil || !r.HostGeneration.valid() || r.GenerationSHA256 != r.HostGeneration.hash() || r.ProfileSHA256 != r.HostGeneration.ProfileSHA256) {
				return nil, ErrRecoveryRequired
			}
			if r.Version == 1 && (r.HostGeneration != nil || r.GenerationSHA256 != "") {
				return nil, ErrRecoveryRequired
			}
			receipts[key] = r
		} else {
			return nil, ErrRecoveryRequired
		}
	}
	// A durable scan fsyncs each record as it reads it and then the directory
	// once, after every name it vouches for was read: the same guarantee as
	// readJournalMode per record, without one directory fsync per record (on
	// ext4 every directory fsync forces a full journal commit).
	if durable && len(entries) > 0 {
		if e := syncDir(dir); e != nil {
			return nil, e
		}
	}
	for key, i := range intents {
		r, ok := receipts[key]
		if !ok || r.ProfileSHA256 != i.ProfileSHA256 || !r.StartedAt.Equal(i.StartedAt) || r.GenerationSHA256 != i.GenerationSHA256 {
			return nil, ErrRecoveryRequired
		}
	}
	retiring := map[string]bool{}
	for key := range receipts {
		if _, ok := intents[key]; !ok {
			if scope != laneJournal {
				return nil, ErrRecoveryRequired
			}
			retiring[key] = true
		}
	}

	for key := range fences {
		if _, ok := intents[key]; ok {
			return nil, ErrRecoveryRequired
		}
		if _, ok := receipts[key]; ok {
			return nil, ErrRecoveryRequired
		}
	}
	return &journalRecords{receipts, fences, retiring}, nil
}

func sec90PathFence(ctx context.Context, p Profile, id string, residue func(Profile) error) (FenceReceipt, error) {
	var empty FenceReceipt
	if !operationPattern.MatchString(id) {
		return empty, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	fd, e := syscall.Open(p.Workspace, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return empty, e
	}
	defer syscall.Close(fd)
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return empty, ErrBusy
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	if e := recoveryAdmissionFence(p); e != nil {
		return empty, e
	}
	dir := filepath.Join(p.Workspace, "operations")
	_, e = os.Lstat(dir)
	missing := os.IsNotExist(e)
	if e != nil && !missing {
		return empty, ErrRecoveryRequired
	}
	if !missing {
		journal, e := sec90PathScanJournal(ctx, dir, false, true, journalScopeOf(p))
		if e != nil {
			return empty, e
		}
		if f, ok := journal.Fences[id]; ok {
			if e = syncDir(dir); e != nil {
				return empty, e
			}
			return f, nil
		}
		if _, ok := journal.Receipts[id]; ok {
			return empty, ErrOperationConflict
		}
	}
	if e = residue(p); e != nil {
		return empty, e
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	if missing {
		if e = os.Mkdir(dir, 0700); e != nil {
			return empty, e
		}
		if e = syncDir(p.Workspace); e != nil {
			return empty, e
		}
	}
	f := FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: id, ProfileSHA256: profileHash(p), CreatedAt: time.Now().UTC()}
	if e = writeExclusive(dir, id+".fence.json", f); e != nil {
		return empty, e
	}
	return f, nil
}

func sec90PathLookup(ctx context.Context, p Profile, id string) (Receipt, error) {
	if !operationPattern.MatchString(id) {
		return Receipt{}, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return Receipt{}, e
	}
	fd, e := syscall.Open(p.Workspace, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return Receipt{}, e
	}
	defer syscall.Close(fd)
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return Receipt{}, ErrBusy
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	dir := filepath.Join(p.Workspace, "operations")
	if _, e = os.Lstat(dir); os.IsNotExist(e) {
		return Receipt{}, ErrNotFound
	} else if e != nil {
		return Receipt{}, ErrRecoveryRequired
	}
	journal, e := sec90PathScanJournal(ctx, dir, false, false, journalScopeOf(p))
	if e != nil {
		return Receipt{}, e
	}
	if _, ok := journal.Fences[id]; ok {
		return Receipt{}, ErrFenced
	}
	r, ok := journal.Receipts[id]
	if !ok {
		return Receipt{}, ErrNotFound
	}
	return r, nil
}

func sec90PathLaneJournalClean(ctx context.Context, p Profile) error {
	runs := filepath.Join(p.Workspace, "runs")
	if st, e := os.Lstat(runs); e == nil {
		if !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
			return ErrRecoveryRequired
		}
		entries, e := os.ReadDir(runs)
		if e != nil || len(entries) != 0 {
			return ErrRecoveryRequired
		}
	} else if !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	dir := filepath.Join(p.Workspace, "operations")
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return ErrRecoveryRequired
	}
	_, e := sec90PathScanJournal(ctx, dir, false, true, journalScopeOf(p))
	return e
}

func sec90PathLegacyQualification(f *PersistentFleet, id string) (*Receipt, error) {
	dir := filepath.Join(f.p.Workspace, "operations")
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	journal, e := sec90PathScanJournal(f.ctx, dir, false, true, smokeJournal)
	if e != nil {
		return nil, e
	}
	if _, ok := journal.Fences[id]; ok {
		return nil, ErrFenced
	}
	if receipt, ok := journal.Receipts[id]; ok {
		return &receipt, nil
	}
	return nil, nil
}

func sec90PathPruneQualificationHistory(ctx context.Context, lane Profile, root *qualificationWorkspacePin, network string, running string, now time.Time) (int, error) {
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
	journalDir := filepath.Join(lane.Workspace, "operations")
	jfd, err := openQualificationHistoryDir(journalDir)
	if err == unix.ENOENT {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer unix.Close(jfd)
	journal, err := sec90PathScanJournal(ctx, journalDir, false, true, laneJournal)
	if err != nil {
		return 0, err
	}
	if err = sameQualificationHistoryDir(jfd, journalDir); err != nil {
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
	poolDir := filepath.Join(network, "persistent-network")
	pfd, err := openQualificationHistoryDir(poolDir)
	if err != nil && err != unix.ENOENT {
		return 0, err
	}
	if pfd >= 0 {
		defer unix.Close(pfd)
	}
	entries, present, err := readPoolRecords(network)
	if err != nil {
		return 0, err
	}
	if pfd >= 0 {
		if err = sameQualificationHistoryDir(pfd, poolDir); err != nil {
			return 0, err
		}
	} else if len(entries) != 0 {
		return 0, ErrRecoveryRequired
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
	step := func(dir int, label string, names []string) error {
		if len(names) == 0 {
			return nil
		}
		for _, name := range names {
			if err := durableNamespace("unlink", label+":"+name, func() error { return unix.Unlinkat(dir, name, 0) }); err != nil {
				return err
			}
			removed++
		}
		return durableSyncDir(dir, label)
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
	if err = step(jfd, "qualification-history-intent", intents); err != nil {
		return removed, err
	}
	if err = step(pfd, "qualification-history-pool", poolEarly); err != nil {
		return removed, err
	}
	if err = step(pfd, "qualification-history-released", poolReleased); err != nil {
		return removed, err
	}
	if err = step(jfd, "qualification-history-receipt", receipts); err != nil {
		return removed, err
	}
	return removed, nil
}
