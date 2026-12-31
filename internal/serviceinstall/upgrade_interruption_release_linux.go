package serviceinstall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// The caller independently pins and protects /opt and continuously holds
// the DATA lock. A complete target before staged.json is evidence of a
// possible interrupted write, never permission to reuse or remove a release.
func (w upgradeIssuerWitness) reviewInterruptedReleasesLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string) (upgradeDisposition, bool, error) {
	releases := &interruptedReleases{opt: opt}
	result, _, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, nil, releases, false)
	if err != nil {
		return upgradeRetainUnknown, false, ErrRecoveryRequired
	}
	return result, releases.present, nil
}

// This diagnostic requires independent pins for the intent-time helper
// and the installed roots. The caller holds DATA and excludes service
// transitions throughout. A match never authorizes a service change.
func (w upgradeIssuerWitness) reviewStoppedInterruptionLocked(ctx context.Context, data, opt, cgroups, units, config *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, original upgradeHelperProcess) error {
	if data == nil || !original.pinned() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Match rollback's lock order before the first issuer challenge.
	roots, err := lockUpgradeServiceRoots(data, units, config, TeardownUnitDir, configRoot)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer roots.close()
	intact := func(step context.Context) bool {
		return rollbackRootMatches(opt, "/opt") && stoppedUpgradeRoot(cgroups) && roots.intact() && !upgradeReviewExpired(step)
	}
	if !intact(ctx) {
		return ErrRecoveryRequired
	}
	releases := &interruptedReleases{opt: opt, intentAgent: original.executable, stopped: func(ctx context.Context, history upgradeReplayHistory, tail upgradeInterruptedTail) error {
		if !intact(ctx) || reviewStoppedUpgradeLocked(ctx, cgroups, history, tail, original) != nil || !intact(ctx) {
			return ErrRecoveryRequired
		}
		return nil
	}}
	_, _, err = w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, nil, releases, false)
	if err != nil || !releases.present || !intact(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

type interruptedReleases struct {
	retained        *retainedReceiptReview
	confirmRollback func(context.Context) error
	confirmIntent   func(context.Context) error
	intentAgent     upgradeJournalStamp
	stopped         func(context.Context, upgradeReplayHistory, upgradeInterruptedTail) error
	opt             *os.File
	present         bool
}

type interruptedReleaseStamps struct {
	parents           [3]upgradeJournalStamp
	installed, target [2]upgradeJournalStamp
	targetPresent     bool
}

func interruptedStamp(st unix.Stat_t) upgradeJournalStamp {
	return upgradeJournalStamp{uint64(st.Dev), st.Ino, st.Ctim, st.Size}
}

func interruptedOpen(parent int, name string, flags int) (int, error) {
	return unix.Openat2(parent, name, &unix.OpenHow{
		Flags:   uint64(flags | unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_NOCTTY),
		Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
	})
}

func (r *interruptedReleases) scan(ctx context.Context, tail upgradeInterruptedTail, verify bool) (interruptedReleaseStamps, error) {
	return r.scanRecords(ctx, tail.Proof.Installed.Agent.SHA256, tail.Reviewed, tail.Records, verify)
}

func (r *interruptedReleases) scanRecords(ctx context.Context, old, reviewed string, records map[string]string, verify bool) (interruptedReleaseStamps, error) {
	var out interruptedReleaseStamps
	var plan upgradeJournalPlan
	if r.opt == nil || upgradeReviewExpired(ctx) || !canonicalUpgradeRecord(records["plan.json"], &plan) ||
		hash([]byte(records["plan.json"])) != reviewed {
		return out, ErrRecoveryRequired
	}
	target := plan.Binding.TargetAgentSHA256
	if !validHash(target) || old == target {
		return out, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(r.opt)
	parent := int(r.opt.Fd())
	var st, named unix.Stat_t
	if unix.Fstat(parent, &st) != nil || unix.Lstat(r.opt.Name(), &named) != nil ||
		st.Dev != named.Dev || st.Ino != named.Ino || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
		return out, ErrRecoveryRequired
	}
	out.parents[0] = interruptedStamp(st)
	for i, name := range [...]string{filepath.Base(releaseRoot), "releases"} {
		fd, err := interruptedOpen(parent, name, unix.O_DIRECTORY)
		if err != nil {
			return out, ErrRecoveryRequired
		}
		defer unix.Close(fd)
		if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0755 || st.Uid != 0 || st.Gid != 0 {
			return out, ErrRecoveryRequired
		}
		out.parents[i+1] = interruptedStamp(st)
		parent = fd
	}
	// A durable staged record requires both releases. Observe both digests
	// with separate opens, then compare their names again after the join.
	// Keep the pre-stage absence decision after the installed read below.
	if _, staged := records["staged.json"]; staged && verify {
		read := func(digest string) func(context.Context) ([2]upgradeJournalStamp, error) {
			return func(step context.Context) ([2]upgradeJournalStamp, error) {
				return interruptedAgent(step, parent, digest, true)
			}
		}
		installed, stagedAgent, err := pairedUpgradeReads(ctx, read(old), read(target))
		pair := [2][2]upgradeJournalStamp{installed, stagedAgent}
		if err != nil || pair[1][1].Size != plan.Binding.TargetAgentSize {
			return out, ErrRecoveryRequired
		}
		for i, digest := range []string{old, target} {
			named, err := interruptedAgent(ctx, parent, digest, false)
			if err != nil || named != pair[i] {
				return out, ErrRecoveryRequired
			}
		}
		if unix.Fstat(parent, &st) != nil || interruptedStamp(st) != out.parents[2] || upgradeReviewExpired(ctx) {
			return out, ErrRecoveryRequired
		}
		out.installed, out.target, out.targetPresent = pair[0], pair[1], true
		return out, nil
	}
	var err error
	out.installed, err = interruptedAgent(ctx, parent, old, verify)
	if err != nil {
		return out, ErrRecoveryRequired
	}
	// Only absence of the digest directory itself can represent a target
	// that has not been staged. An empty directory is always ambiguous.
	if _, staged := records["staged.json"]; !staged && unix.Fstatat(parent, target, &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT {
		return out, nil
	}
	out.target, err = interruptedAgent(ctx, parent, target, verify)
	if err != nil || out.target[1].Size != plan.Binding.TargetAgentSize {
		return out, ErrRecoveryRequired
	}
	out.targetPresent = true
	return out, nil
}

func interruptedAgent(ctx context.Context, parent int, digest string, verify bool) ([2]upgradeJournalStamp, error) {
	var out [2]upgradeJournalStamp
	if !validHash(digest) || upgradeReviewExpired(ctx) {
		return out, ErrRecoveryRequired
	}
	fd, err := interruptedOpen(parent, digest, unix.O_DIRECTORY)
	if err != nil {
		return out, ErrRecoveryRequired
	}
	dir := os.NewFile(uintptr(fd), digest)
	defer dir.Close()
	var st, listed unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0755 || st.Uid != 0 || st.Gid != 0 {
		return out, ErrRecoveryRequired
	}
	out[0] = interruptedStamp(st)
	names, err := journalNames(dir, 1)
	if err != nil || len(names) != 1 || names[0] != "node-agent" ||
		unix.Fstatat(fd, "node-agent", &listed, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		listed.Mode != unix.S_IFREG|0555 || listed.Uid != 0 || listed.Gid != 0 || listed.Nlink != 1 ||
		listed.Size <= 0 || listed.Size > 512<<20 {
		return out, ErrRecoveryRequired
	}
	out[1] = interruptedStamp(listed)
	if !verify {
		return out, nil
	}
	agent, err := interruptedOpen(fd, "node-agent", 0)
	if err != nil {
		return out, ErrRecoveryRequired
	}
	f := os.NewFile(uintptr(agent), "node-agent")
	defer f.Close()
	if unix.Fstat(agent, &st) != nil || interruptedStamp(st) != out[1] || st.Mode != listed.Mode ||
		st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
		return out, ErrRecoveryRequired
	}
	h := sha256.New()
	b := make([]byte, 128<<10)
	for remaining := st.Size; remaining > 0; {
		if upgradeReviewExpired(ctx) {
			return out, ErrRecoveryRequired
		}
		n, err := io.ReadFull(f, b[:min(int64(len(b)), remaining)])
		if err != nil {
			return out, ErrRecoveryRequired
		}
		h.Write(b[:n])
		remaining -= int64(n)
	}
	if hex.EncodeToString(h.Sum(nil)) != digest || unix.Fstat(agent, &st) != nil || interruptedStamp(st) != out[1] ||
		unix.Fstat(fd, &st) != nil || interruptedStamp(st) != out[0] {
		return out, ErrRecoveryRequired
	}
	return out, nil
}
