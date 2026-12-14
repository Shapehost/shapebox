//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type currentRetirementAuthority struct {
	public  string
	observe qualificationProvenanceObserver
}

type currentRetirementProof struct {
	executable               *os.File
	executableStat           unix.Stat_t
	root, lane               *qualificationWorkspacePin
	capture                  QualificationProvenance
	accepted                 AcceptedQualificationProvenance
	rootProfile, laneProfile Profile
	observe                  qualificationProvenanceObserver
}

func (p *currentRetirementProof) Close() {
	if p.executable != nil {
		p.executable.Close()
		p.executable = nil
	}
	if p.root != nil {
		p.root.Close()
		p.root = nil
	}
	if p.lane != nil {
		p.lane.Close()
		p.lane = nil
	}
}

// The trusted helper supplies issuer, policy and resource context. A tenant can
// select a provenance digest but cannot supply observations or a binary identity.
func (f *PersistentFleet) PrepareCheckpointResumeRetirementWithProvenance(ctx context.Context, q CheckpointResumeRetirementPreparationRequest, public string, policy PolicyObserver) (CheckpointResumeRetirementPreparation, error) {
	f.mu.Lock()
	configured := f.resumeRetirementPolicy
	f.mu.Unlock()
	if configured == nil {
		return CheckpointResumeRetirementPreparation{}, ErrRecoveryRequired
	}
	if configured.Version == 1 {
		return f.PrepareCheckpointResumeRetirement(ctx, q)
	}
	if public == "" || policy == nil {
		return CheckpointResumeRetirementPreparation{}, ErrInvalid
	}
	envelope, ok := ctx.Value(resourceEnvelopeKey{}).(resourceEnvelopeConfig)
	if !ok {
		return CheckpointResumeRetirementPreparation{}, ErrRecoveryRequired
	}
	// The common retirement session is rooted in the fleet lifetime, not the
	// HTTP request lifetime. Retain only trusted configuration while observing
	// actual resource state anew at prepare and execute.
	observe := func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
		ctx = context.WithValue(ctx, resourceEnvelopeKey{}, envelope)
		g, err := policyGeneration(policy)(ctx, p)
		if err != nil {
			return g, checkpoint.Compatibility{}, err
		}
		c, err := CurrentCheckpointCompatibility(ctx, p)
		return g, c, err
	}
	return f.prepareCheckpointResumeRetirement(ctx, q, func(p CheckpointResumeRetirementPolicy) bool { return p.Version == 2 && p.Valid() }, CurrentCheckpointCompatibility, &currentRetirementAuthority{public, observe})
}

// This runs under the borrowed fleet lifecycle gate and manager lock. Retained
// source binary and workspace descriptors are already pinned by the common path.
func (f *PersistentFleet) prepareCurrentRetirementProof(ctx context.Context, s *checkpointResumeRetirementSession, policy CheckpointResumeRetirementPolicy, authority *currentRetirementAuthority) (_ *currentRetirementProof, err error) {
	if authority == nil || authority.public == "" || authority.observe == nil || f.qualification == nil || policy.Version != 2 || !policy.Valid() {
		return nil, ErrRecoveryRequired
	}
	p := &currentRetirementProof{rootProfile: f.p, laneProfile: f.qualification.profile, observe: authority.observe}
	defer func() {
		if err != nil {
			p.Close()
		}
	}()
	// /proc/self/exe is deliberately followed once: the kernel names this running
	// executable. Never resolve that symlink to a mutable pathname and reopen it.
	p.executable, err = os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	if err = unix.Fstat(int(p.executable.Fd()), &p.executableStat); err != nil {
		return nil, err
	}
	retained := s.binary.objects[0].object
	if p.executableStat.Mode&unix.S_IFMT != unix.S_IFREG || p.executableStat.Uid != 0 || p.executableStat.Mode&0022 != 0 || p.executableStat.Nlink != 1 || retained.SHA256 != policy.HistoricalHelperSHA256 {
		return nil, ErrRecoveryRequired
	}
	var st unix.Stat_t
	if unix.Fstat(s.binary.objects[0].fd, &st) != nil || st.Dev != p.executableStat.Dev || st.Ino != p.executableStat.Ino {
		return nil, ErrRecoveryRequired
	}
	p.root, err = pinQualificationWorkspace(f.p.Workspace)
	if err != nil {
		return nil, err
	}
	p.lane, err = pinQualificationWorkspace(f.qualification.profile.Workspace)
	if err != nil {
		return nil, err
	}
	p.capture, p.accepted, err = f.findRetirementCapture(ctx, p.root, s.command.HistoricalProvenanceSHA256, s.command.Resume.Manifest.Source.NodeID, authority.public, true)
	if err != nil {
		return nil, err
	}
	c := s.command.Resume
	if _, err = p.capture.EnvironmentForCompatibility(c.CurrentCompatibility); err != nil {
		return nil, err
	}
	if p.capture.Root.HelperSHA256 != policy.HistoricalHelperSHA256 || p.capture.Lane.HelperSHA256 != policy.HistoricalHelperSHA256 || p.capture.Lane.hash() != c.Identity.NodeGenerationSHA256 || p.capture.Lane.hash() != c.Manifest.Source.NodeGenerationSHA256 || p.capture.CompletedAt.After(c.Manifest.CreatedAt) || p.accepted.Acceptance.AcceptedAt.After(c.Manifest.CreatedAt.Add(5*time.Second)) {
		return nil, ErrRecoveryRequired
	}
	if err = requireQualificationSourceWindow(ctx, p.root, c.Manifest, p.capture); err != nil {
		return nil, err
	}
	if err = p.Revalidate(ctx, s); err != nil {
		return nil, err
	}
	return p, nil
}

// Only v2 retirement preparation may turn a proven no-match into a refusal.
// Ordinary recovery retains its original missing-record behavior.
func (f *PersistentFleet) currentRetirementCapture(ctx context.Context, root *qualificationWorkspacePin, hash, node, public string) (QualificationProvenance, AcceptedQualificationProvenance, error) {
	return f.findRetirementCapture(ctx, root, hash, node, public, false)
}

// Never infer this condition from ErrNotFound. Individual reads during the
// inventory and subsequent resolution can also report missing records.
var errRetirementDigestAbsent = errors.New("retirement digest absent from verified capture inventory")

func (f *PersistentFleet) findRetirementCapture(ctx context.Context, root *qualificationWorkspacePin, hash, node, public string, proveAbsence bool) (QualificationProvenance, AcceptedQualificationProvenance, error) {
	var zero QualificationProvenance
	var empty AcceptedQualificationProvenance
	fd, err := root.captureDirectory(false)
	if err != nil {
		return zero, empty, err
	}
	directory := os.NewFile(uintptr(fd), "current retirement provenance")
	defer directory.Close()
	var before unix.Stat_t
	if proveAbsence {
		if err = unix.Fstat(fd, &before); err != nil {
			return zero, empty, err
		}
	}
	entries, err := directory.ReadDir(2*qualificationProvenanceMaxRecords + 1)
	if err != nil && err != io.EOF {
		return zero, empty, err
	}
	if len(entries) > 2*qualificationProvenanceMaxRecords {
		return zero, empty, ErrRecoveryRequired
	}
	var match QualificationProvenance
	var captures []QualificationProvenance
	accepted := make(map[string]bool)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return zero, empty, err
		}
		suffix := ".capture.json"
		if strings.HasSuffix(entry.Name(), ".accepted.json") {
			suffix = ".accepted.json"
		} else if !strings.HasSuffix(entry.Name(), suffix) {
			return zero, empty, ErrRecoveryRequired
		}
		id := strings.TrimSuffix(entry.Name(), suffix)
		if !operationPattern.MatchString(id) || entry.Type()&os.ModeType != 0 {
			return zero, empty, ErrRecoveryRequired
		}
		if suffix != ".capture.json" {
			accepted[id] = true
			continue
		}
		capture, err := readQualificationProvenanceData(root, id)
		if err != nil {
			return zero, empty, err
		}
		if proveAbsence {
			captures = append(captures, capture)
		}
		if capture.SHA256() != hash {
			continue
		}
		if match.Version != 0 {
			return zero, empty, ErrRecoveryRequired
		}
		match = capture
	}
	if match.Version == 0 {
		if !proveAbsence {
			return zero, empty, ErrNotFound
		}
		return zero, empty, confirmRetirementDigestAbsent(ctx, root, fd, before, captures, accepted, node, public)
	}
	// One directory barrier for every capture read above (see scanJournal).
	if err := qualificationCaptureBarrier(root); err != nil {
		return zero, empty, err
	}
	env, err := match.EnvironmentForCompatibility(match.RootCompatibility)
	if err != nil {
		return zero, empty, err
	}
	// Reuse smoke-journal, signed acceptance, node and profile verification.
	return f.resolveTransitionCaptureLocked(ctx, root, env, node, public)
}

// An empty directory, an unfinished capture or a dangling acceptance
// cannot establish a clean no-match. Verify the signed node binding of
// every pair before deciding that only the requested digest is absent.
func confirmRetirementDigestAbsent(ctx context.Context, root *qualificationWorkspacePin, fd int, before unix.Stat_t, captures []QualificationProvenance, accepted map[string]bool, node, public string) error {
	if len(captures) == 0 || len(captures) != len(accepted) {
		return ErrRecoveryRequired
	}
	for _, capture := range captures {
		if err := ctx.Err(); err != nil {
			return err
		}
		id := capture.Receipt.OperationID
		if !accepted[id] {
			return ErrRecoveryRequired
		}
		delete(accepted, id)
		record, found, err := readQualificationAcceptance(root, capture, public)
		if err != nil {
			return err
		}
		if !found || record.Acceptance.NodeID != node {
			return ErrRecoveryRequired
		}
	}
	if err := durableSyncDir(fd, "read:qualification-provenance"); err != nil {
		return err
	}
	var after unix.Stat_t
	if err := unix.Fstatat(root.fd, "qualification-provenance", &after, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if before.Dev != after.Dev || before.Ino != after.Ino || before.Ctim != after.Ctim {
		return ErrRecoveryRequired
	}
	return errRetirementDigestAbsent
}

func (p *currentRetirementProof) Revalidate(ctx context.Context, s *checkpointResumeRetirementSession) error {
	now := time.Now().UTC()
	if p == nil || p.executable == nil || p.root == nil || p.lane == nil || p.observe == nil || now.Before(p.accepted.Acceptance.AcceptedAt) || !p.root.matches(p.capture.Root) || !p.lane.matches(p.capture.Lane) {
		return ErrRecoveryRequired
	}
	var st unix.Stat_t
	if unix.Fstat(int(p.executable.Fd()), &st) != nil || st.Dev != p.executableStat.Dev || st.Ino != p.executableStat.Ino || st.Size != p.executableStat.Size || st.Mode != p.executableStat.Mode || st.Nlink != p.executableStat.Nlink || st.Mtim != p.executableStat.Mtim || st.Ctim != p.executableStat.Ctim {
		return ErrRecoveryRequired
	}
	rg, rc, err := p.observe(ctx, p.rootProfile)
	if err != nil {
		return err
	}
	lg, lc, err := p.observe(ctx, p.laneProfile)
	if err != nil {
		return err
	}
	if rg.hash() != p.capture.Root.hash() || lg.hash() != p.capture.Lane.hash() || rc != p.capture.RootCompatibility || lc != p.capture.LaneCompatibility || !p.root.matches(rg) || !p.lane.matches(lg) {
		return ErrGenerationConflict
	}
	// The exact protected writer intent is mandatory. Do not create it as repair
	// and do not treat an administrator's requested self-hash as writer evidence.
	// SEC-90 slice 3: the journal the session holds.
	directory, err := dupJournalRoot(s.journal.fd())
	if err != nil {
		return err
	}
	defer unix.Close(directory)
	fd, err := unix.Openat(directory, s.command.Resume.Identity.OperationID+".resume-intent.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "current resume writer intent")
	defer file.Close()
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 || st.Size < 1 || st.Size > CheckpointPrelaunchMaxBytes {
		return ErrRecoveryRequired
	}
	raw, err := io.ReadAll(io.LimitReader(file, CheckpointPrelaunchMaxBytes+1))
	if err != nil {
		return err
	}
	expected, err := json.Marshal(s.command.Resume)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), expected) {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}
