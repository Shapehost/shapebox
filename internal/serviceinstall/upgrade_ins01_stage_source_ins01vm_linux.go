//go:build linux && integration && ins01vm && ins01cycle && ((ins01writer && ins01stage) || (ins01eligible && ins01launch))

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"reflect"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

const ins01StageScratch = "/root/ins01vm"
const ins01StageAgent = "stage-r2/bin/node-agent"

// Private disposable guest only. Prepare before the short writer window,
// under the same protected pair and namespace as the installation review.
// Only the exclusive extraction may write, never under /opt or DATA.
type ins01StageInput struct {
	root, source        *os.File
	stamp, installed    upgradeJournalStamp
	from, old, manifest string
	candidate           ins01VerifiedRelease
	used                *atomic.Bool
}

func prepareINS01StageInput(ctx context.Context, first ins01VMFirst, a upgradeReleaseArchive) (*ins01StageInput, error) {
	r := first.review
	base := ins01PairDir + "/" + ins01PairBase(ins01R2)
	if upgradeReviewExpired(ctx) || os.Geteuid() != 0 || !first.cycleApproved() || !first.live.process.pinned() ||
		first.live.process.executable != first.live.nodeProcess.executable || !validHash(first.plan.Digest) ||
		len(a.Key) != ed25519.PublicKeySize || release.KeyID(a.Key) != r.Publisher ||
		a.Manifest != base+".manifest.json" || a.Signature != base+".manifest.sig" || a.Archive != base+".tar.gz" {
		return nil, ErrRecoveryRequired
	}
	if _, ok := ctx.Deadline(); !ok || rootPath(ins01StageScratch, true) != nil ||
		rootPath(a.Manifest, false) != nil || rootPath(a.Signature, false) != nil || rootPath(a.Archive, false) != nil {
		return nil, ErrRecoveryRequired
	}
	root, err := os.Open(ins01StageScratch)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	keep := false
	defer func() {
		if !keep {
			root.Close()
		}
	}()
	var st unix.Stat_t
	if _, ok := ownerDirectoryStamp(root); !ok ||
		unix.Fstatat(int(root.Fd()), "stage-r2", &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return nil, ErrRecoveryRequired
	}
	a.Key = bytes.Clone(a.Key)
	r2, ok := r.verify(ctx, a.Key, ins01R2, r.R2)
	if !ok || r2.compat.Record.NodeRollbackFloor != ins01R1 || upgradeReviewExpired(ctx) || !rollbackRootMatches(root, ins01StageScratch) {
		return nil, ErrRecoveryRequired
	}
	want := release.Expectation{
		Version: ins01R2, OS: "linux", Arch: "amd64", MinSecurityEpoch: r.MinSecurityEpoch,
		ExpectedSourceCommit: r.R2.Source, ExpectedArchiveSHA256: r.R2.Archive,
	}
	m, c, err := release.ExtractWithCompat(ctx, a.Manifest, a.Signature, a.Archive, a.Key, want, ins01StageScratch+"/stage-r2")
	if err != nil || !reflect.DeepEqual(m, r2.manifest) || !reflect.DeepEqual(c, r2.compat) ||
		rootPath(ins01StageScratch+"/"+ins01StageAgent, false) != nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	fd, err := interruptedOpen(int(root.Fd()), ins01StageAgent, 0)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	in := &ins01StageInput{
		root: root, source: os.NewFile(uintptr(fd), ins01StageScratch+"/"+ins01StageAgent),
		installed: first.live.process.executable, from: first.plan.Digest, old: first.plan.Agent.SHA256,
		manifest: r.R2.Manifest, candidate: r2, used: new(atomic.Bool),
	}
	if unix.Fstat(fd, &st) == nil {
		in.stamp = interruptedStamp(st)
	}
	if !in.intact(ctx) || streamUpgradeAgent(ctx, in.source, io.Discard, r2.agent.SHA256, r2.agent.Size) != nil || !in.intact(ctx) {
		in.source.Close()
		return nil, ErrRecoveryRequired
	}
	keep = true
	return in, nil
}

func (in *ins01StageInput) close() error {
	a, b := in.source.Close(), in.root.Close()
	if a != nil || b != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// Reopen beneath the same private directory without following links or
// crossing mounts. A renamed replacement with identical bytes still fails.
func (in *ins01StageInput) sameSource() bool {
	var held, named unix.Stat_t
	if in.source == nil || in.root == nil || in.stamp.Ino == 0 || in.stamp.Size != in.candidate.agent.Size ||
		unix.Fstat(int(in.source.Fd()), &held) != nil || held.Mode != unix.S_IFREG|0755 ||
		held.Uid != 0 || held.Gid != 0 || held.Nlink != 1 || interruptedStamp(held) != in.stamp {
		return false
	}
	fd, err := openOwnerFile(in.root, ins01StageAgent, unix.O_PATH)
	if err != nil {
		return false
	}
	err = unix.Fstat(fd, &named)
	return unix.Close(fd) == nil && err == nil && interruptedStamp(named) == in.stamp
}

func (in *ins01StageInput) intact(ctx context.Context) bool {
	if in == nil || upgradeReviewExpired(ctx) || in.root == nil || in.root.Name() != ins01StageScratch {
		return false
	}
	_, ok := ownerDirectoryStamp(in.root)
	return ok && in.sameSource() && !upgradeReviewExpired(ctx)
}
