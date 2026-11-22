//go:build linux

package hostruntime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const ordinaryAuditedE6HelperSHA256 = "db7d114c610465525c597ca1a9a5f72e77ad095fa36d73bdfc07485ead180580"

type ordinaryRecoverySource struct {
	root, lane           *qualificationWorkspacePin
	binary               *resumeRetirementTree
	executable           *os.File
	executableStat       unix.Stat_t
	capture              QualificationProvenance
	accepted             AcceptedQualificationProvenance
	executor             OrdinaryResumeRecoveryExecutor
	sourceEvidenceSHA256 string
	helperPath           string
}

func (p *ordinaryRecoverySource) Close() {
	if p == nil {
		return
	}
	if p.root != nil {
		p.root.Close()
	}
	if p.lane != nil {
		p.lane.Close()
	}
	if p.binary != nil {
		p.binary.Close()
	}
	if p.executable != nil {
		p.executable.Close()
	}
}
func (f *PersistentFleet) pinOrdinaryRecoverySource(ctx context.Context, c OrdinaryResumeRecoveryCommand, policy OrdinaryResumeRecoveryPolicy, public string) (out *ordinaryRecoverySource, err error) {
	if !policy.Matches(c) || public == "" {
		return nil, ErrInvalid
	}
	stage := "executable"
	p := &ordinaryRecoverySource{helperPath: policy.HistoricalHelperPath}
	defer func() {
		if err != nil {
			p.Close()
			err = fmt.Errorf("ordinary recovery %s: %w", stage, err)
		}
	}()
	p.executable, err = os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	if unix.Fstat(int(p.executable.Fd()), &p.executableStat) != nil || p.executableStat.Mode&unix.S_IFMT != unix.S_IFREG || p.executableStat.Uid != 0 || p.executableStat.Mode&0022 != 0 || p.executableStat.Nlink != 1 || p.executableStat.Size < 1 || p.executableStat.Size > 128<<20 {
		return nil, ErrRecoveryRequired
	}
	h, err := hashRetained(ctx, p.executable, retainedDiskSeal{Bytes: p.executableStat.Size})
	if err != nil || h.SHA256 != policy.RecoveryHelperSHA256 {
		return nil, ErrRecoveryRequired
	}
	// The retained historical writer is explicitly audited e6, or this exact
	// implementation's binary for later same-revision owner-loss recovery.
	if policy.HistoricalHelperSHA256 != ordinaryAuditedE6HelperSHA256 && policy.HistoricalHelperSHA256 != h.SHA256 {
		return nil, ErrRecoveryRequired
	}
	if err = trusted(filepath.Dir(policy.HistoricalHelperPath), true); err != nil {
		return nil, err
	}
	parent, err := unix.Open(filepath.Dir(policy.HistoricalHelperPath), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	stage = "source binary"
	p.binary, err = retirementTree(ctx, parent, filepath.Base(policy.HistoricalHelperPath), 0)
	unix.Close(parent)
	if err != nil {
		return nil, err
	}
	if len(p.binary.objects) != 1 || p.binary.objects[0].object.Mode&0022 != 0 || p.binary.objects[0].object.SHA256 != policy.HistoricalHelperSHA256 {
		return nil, ErrRecoveryRequired
	}
	p.root, err = pinQualificationWorkspace(f.p.Workspace)
	if err != nil {
		return nil, err
	}
	// Reconstruct only the immutable historical lane profile. In particular do
	// not call laneWorkspace/EnableQualificationLane or recreate missing cgroups.
	lane := f.p
	lane.Workspace = filepath.Join(f.p.Workspace, "qualification")
	lane.PersistentNetworkMode = "restricted_ipv4_egress"
	lane.networkWorkspace = f.p.Workspace
	lane.qualificationNetwork = true
	if f.qualification != nil {
		lane = f.qualification.profile
	}
	if lane.Workspace != filepath.Join(f.p.Workspace, "qualification") {
		return nil, ErrRecoveryRequired
	}
	p.lane, err = pinQualificationWorkspace(lane.Workspace)
	if err != nil {
		return nil, err
	}
	history := &PersistentFleet{p: f.p, qualification: &qualificationLane{profile: lane}}
	stage = "historical capture"
	p.capture, p.accepted, err = history.currentRetirementCapture(ctx, p.root, c.HistoricalProvenanceSHA256, c.Resume.Manifest.Source.NodeID, public)
	if err != nil {
		return nil, err
	}
	stage = "capture binding"
	if !p.root.matches(p.capture.Root) || !p.lane.matches(p.capture.Lane) || p.capture.Root.HelperSHA256 != c.HistoricalHelperSHA256 || p.capture.Lane.HelperSHA256 != c.HistoricalHelperSHA256 || p.capture.Lane.hash() != c.Resume.Identity.NodeGenerationSHA256 || p.capture.Lane.hash() != c.Resume.Manifest.Source.NodeGenerationSHA256 || p.capture.CompletedAt.After(c.Resume.Manifest.CreatedAt) || p.accepted.Acceptance.AcceptedAt.After(c.Resume.Manifest.CreatedAt.Add(5*time.Second)) {
		return nil, ErrRecoveryRequired
	}
	if _, err = p.capture.EnvironmentForCompatibility(c.Resume.CurrentCompatibility); err != nil {
		return nil, err
	}
	stage = "source window"
	if err = requireQualificationSourceWindow(ctx, p.root, c.Resume.Manifest, p.capture); err != nil {
		return nil, err
	}
	stage = "current executor"
	process, err := ownershipProcess(os.Getpid())
	if err != nil {
		return nil, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	p.executor = OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: strings.TrimSpace(string(boot)), Process: process, Executable: ObjectIdentity{Device: uint64(p.executableStat.Dev), Inode: p.executableStat.Ino}, HelperSHA256: h.SHA256, ObservedAt: time.Now().UTC()}
	if !p.executor.ValidFor(c) {
		return nil, ErrRecoveryRequired
	}
	p.sourceEvidenceSHA256 = snapshotHash(struct {
		Capture, Acceptance string
		Binary              resumeRetirementObject
	}{p.capture.SHA256(), p.accepted.Acceptance.SHA256(), p.binary.objects[0].object})
	stage = "pin revalidation"
	if err = p.Revalidate(ctx, c); err != nil {
		return nil, err
	}
	return p, nil
}
func (p *ordinaryRecoverySource) Revalidate(ctx context.Context, c OrdinaryResumeRecoveryCommand) error {
	if p == nil || p.root == nil || p.lane == nil || p.executable == nil || !p.executor.ValidFor(c) || !p.root.matches(p.capture.Root) || !p.lane.matches(p.capture.Lane) {
		return ErrRecoveryRequired
	}
	now := time.Now().UTC()
	if now.Before(c.NotBefore) {
		return ErrRecoveryRequired
	}
	actual, err := ownershipProcess(os.Getpid())
	if err != nil || actual != p.executor.Process {
		return ErrRecoveryRequired
	}
	var st unix.Stat_t
	if unix.Fstat(int(p.executable.Fd()), &st) != nil || retirementStat(".", st) != retirementStat(".", p.executableStat) {
		return ErrRecoveryRequired
	}
	if len(p.binary.objects) != 1 {
		return ErrRecoveryRequired
	}
	var binaryStat unix.Stat_t
	if unix.Fstat(p.binary.objects[0].fd, &binaryStat) != nil {
		return ErrRecoveryRequired
	}
	expected := p.binary.objects[0].object
	expected.SHA256 = ""
	if retirementStat(expected.Name, binaryStat) != expected {
		return ErrRecoveryRequired
	}
	fd, err := unix.Open(p.helperPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var held unix.Stat_t
	if unix.Fstat(fd, &st) != nil || unix.Fstat(p.binary.objects[0].fd, &held) != nil || st.Dev != held.Dev || st.Ino != held.Ino {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}
