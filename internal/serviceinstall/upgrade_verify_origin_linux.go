package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// These are the original files, read in place. In particular a copied
// intent cannot substitute for the file committed to by the operator.
type rebootOrigin struct {
	checkpoint      rebootCheckpoint
	proof           upgradeHistoricalProof
	owner           ownerAttemptRecord
	decision        rebootDecision
	planStamp       upgradeJournalStamp
	checkpointStamp retirementStamp
}

func openVerificationDirectory(path string) (*os.File, error) {
	if rootPath(path, true) != nil {
		return nil, ErrRecoveryRequired
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	dir := os.NewFile(uintptr(fd), path)
	if !rollbackRootMatches(dir, path) {
		dir.Close()
		return nil, ErrRecoveryRequired
	}
	return dir, nil
}

func readVerificationPlan(parent *os.File, name, expected string) (upgradeJournalStamp, error) {
	if parent == nil || !safePathText(name) || filepath.Dir(name) != parent.Name() || !rollbackRootMatches(parent, parent.Name()) {
		return upgradeJournalStamp{}, ErrRecoveryRequired
	}
	file, stamp, err := readUpgradeForm(int(parent.Fd()), filepath.Base(name), 0600)
	if err != nil || file.body != expected || !rollbackRootMatches(parent, parent.Name()) {
		return upgradeJournalStamp{}, ErrRecoveryRequired
	}
	return stamp, nil
}

// The only independent records available before restoration. The receipt
// and qualification are outputs of the restart, never inputs to it.
type rebootOriginPins struct{ CheckpointSHA256, OperatorIntentSHA256 string }

func (p rebootOriginPins) valid() bool {
	return independentRebootPins(p.CheckpointSHA256, p.OperatorIntentSHA256)
}

// Authenticate the complete checkpoint before using any embedded path.
// Its signed historical grant is then replayed against the original intent
// time. Neither that grant nor the digest creates a new approval.
func decodeRebootOrigin(raw []byte, want rebootOriginPins, boot string, at time.Time) (*rebootOrigin, error) {
	var c rebootCheckpoint
	var proof upgradeHistoricalProof
	var owner ownerAttemptRecord
	if !want.valid() || len(raw) > rebootLimit || hash(raw) != want.CheckpointSHA256 ||
		!canonicalRebootDocument(raw, rebootLimit, &c) || !canonicalRebootDocument([]byte(c.Historical), 128<<10, &proof) ||
		!canonicalUpgradeRecord(c.Owner, &owner) || !c.Baseline.within(proof.CertificateExpires) ||
		c.Baseline.CapturedAt.Before(c.Times[6]) || c.Baseline.CapturedAt.After(at) ||
		c.Baseline.CapabilitiesSHA256 == strings.Repeat("0", 64) || c.Baseline.BindingSHA256 == strings.Repeat("0", 64) ||
		c.Baseline.CapabilitiesSHA256 == c.Baseline.BindingSHA256 {
		return nil, ErrRecoveryRequired
	}
	q := rebootDecision{Checkpoint: want.CheckpointSHA256, OperatorIntent: want.OperatorIntentSHA256, Plan: c.Stop.Plan, PreviousBootID: proof.Generation.BootID, BootID: boot}
	q.Decision = q.digest()
	p := proof.Installed
	plan, err := PlanFileBytes(p)
	if err != nil || string(plan) != c.InitialPlan || p.Config.Runtime == nil || p.RuntimeTrust == nil || p.Snapshot.Architecture != "amd64" ||
		p.Config.Installer.EnableService || p.Config.ResourceEnvelope || p.Forwarding != nil || !safePathText(p.Config.Installer.DataDir) ||
		!q.valid() || !c.matchesOrigin(q, proof, owner, at) || proof.Consumed == nil || proof.Interrupted ||
		p.Snapshot.FilesystemUUID != owner.Data.FilesystemUUID || p.Snapshot.DataDevice != owner.Data.DataDevice || p.Snapshot.DataInode != owner.Data.DataInode ||
		len(c.Preflight) == 0 || len(c.Preflight) > maxJSON || hash([]byte(c.Preflight)) != p.HelperPreflight.SHA256 {
		return nil, ErrRecoveryRequired
	}
	return &rebootOrigin{checkpoint: c, proof: proof, owner: owner, decision: q}, nil
}

func readRebootOrigin(ctx context.Context, planParent, checkpoints *os.File, path string, want rebootOriginPins) (*rebootOrigin, error) {
	if upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	raw, stamp, err := readRebootEntry(checkpoints, rebootFile, rebootLimit)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	origin, err := decodeRebootOrigin(raw, want, boot, time.Now())
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	origin.checkpointStamp = stamp
	origin.planStamp, err = readVerificationPlan(planParent, path, origin.checkpoint.InitialPlan)
	if err != nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	return origin, nil
}

func (r *rebootOrigin) unchanged(parent, checkpoints, owner, archive *os.File, path string, lock int) bool {
	c, a := r.checkpoint, r.owner
	if !ownerSlotIntact(owner, lock, a.Directory, a.Lock, ownerAttempt{stamp: c.OwnerStamp, raw: c.Owner}) || !c.matchesIntent(archive, r.decision) {
		return false
	}
	stamp, err := readVerificationPlan(parent, path, c.InitialPlan)
	if err != nil || stamp != r.planStamp {
		return false
	}
	raw, observed, err := readRebootEntry(checkpoints, rebootFile, rebootLimit)
	return err == nil && observed == r.checkpointStamp && hash(raw) == r.decision.Checkpoint
}
