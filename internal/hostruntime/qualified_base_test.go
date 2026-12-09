//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func candidateShape() runtimeprofile.Shape {
	s := runtimeprofile.Legacy()
	s.MemoryMiB = 1024
	s.DiskMiB = 3072
	s.SnapshotMiB = 3072
	return s
}
func TestCandidateGenerationBindsShapeAndSmokeLimits(t *testing.T) {
	legacy := qualificationReceipt(t)
	raw, _ := json.Marshal(legacy.HostGeneration)
	if strings.Contains(string(raw), "runtime_profile") {
		t.Fatal("legacy serialization changed")
	}
	candidate := legacy
	g := *legacy.HostGeneration
	candidate.HostGeneration = &g
	shape := candidateShape()
	g.RuntimeProfile = &shape
	g.RuntimeProfileSHA256 = shape.SHA256()
	candidate.GenerationSHA256 = g.hash()
	if candidate.GenerationSHA256 == legacy.GenerationSHA256 {
		t.Fatal("shape did not change qualified generation")
	}
	if candidate.ValidQualificationEvidence() {
		t.Fatal("legacy cgroup proof accepted for larger candidate")
	}
	candidate.Evidence.CgroupLimits = runtimeCgroupLimits(shape)
	if !candidate.ValidQualificationEvidence() {
		t.Fatal("candidate shape-bound proof rejected")
	}
	shape.MemoryMiB++
	if candidate.ValidQualificationEvidence() {
		t.Fatal("shape tampering accepted")
	}
}
func TestCandidateWorkspaceBindingCannotAdoptHistoryOrChangeTuple(t *testing.T) {
	p, _ := fixture(t)
	shape := candidateShape()
	p.RuntimeProfile = &shape
	p.RuntimeProfileSHA256 = shape.SHA256()
	if e := bindFleetWorkspace(p); e != nil {
		t.Fatal(e)
	}
	if e := bindFleetWorkspace(p); e != nil {
		t.Fatal("same base restart rejected", e)
	}
	changed := p
	changed.RootFS.SHA256 = strings.Repeat("e", 64)
	if e := bindFleetWorkspace(changed); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("artifact tuple rewrite accepted", e)
	}
	changed = p
	changed.RuntimeProfile = nil
	changed.RuntimeProfileSHA256 = ""
	if e := bindFleetWorkspace(changed); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("legacy adoption of candidate workspace accepted", e)
	}
	for _, kind := range []string{"operations", "fleet"} {
		p, _ := fixture(t)
		p.RuntimeProfile = &shape
		p.RuntimeProfileSHA256 = shape.SHA256()
		dir := filepath.Join(p.Workspace, kind)
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(dir, "history"), []byte("history"), 0600); e != nil {
			t.Fatal(e)
		}
		if e := bindFleetWorkspace(p); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("historical workspace adopted", kind, e)
		}
		if _, e := os.Stat(filepath.Join(p.Workspace, "runtime-base-profile.json")); !os.IsNotExist(e) {
			t.Fatal("failed adoption published binding", e)
		}
	}
}
func TestCandidateReserveAndNewLaunchRequireConfiguredShape(t *testing.T) {
	f := laneTestFleet(t)
	shape := candidateShape()
	f.p.RuntimeProfile = &shape
	f.p.RuntimeProfileSHA256 = shape.SHA256()
	f.p.RestrictedNetwork = true
	reserve := QualificationReserve{shape.VCPUs, shape.MemoryBudgetMiB(), shape.DiskBudgetMiB()}
	if !qualificationConfigurationFits(f.p, f.limits, reserve, 3) {
		t.Fatal("candidate reserve rejected")
	}
	if qualificationConfigurationFits(f.p, f.limits, QualificationReserve{1, 768, 768}, 3) {
		t.Fatal("legacy reserve accepted")
	}
	f.qualification.reserve = reserve
	var memorySlots, diskSlots int64
	f.qualification.capacity = func(_ string, m, d int64) error { memorySlots = m; diskSlots = d; return nil }
	if e := f.qualificationResourceCapacity(1536, 6144); e != nil || memorySlots != 4 || diskSlots != 16 {
		t.Fatal("candidate reserve not charged", memorySlots, diskSlots, e)
	}
	if f.p.supportsRuntimeProfile(nil) || f.p.supportsRuntimeProfile(ptrShape(runtimeprofile.Legacy())) || !f.p.supportsRuntimeProfile(&shape) {
		t.Fatal("base profile selection is not exact")
	}
	if _, e := f.Start(context.Background(), strings.Repeat("a", 32), strings.Repeat("b", 64)); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("nil legacy launch admitted to candidate", e)
	}
	if _, e := os.Stat(filepath.Join(f.dir, strings.Repeat("a", 32)+".json")); !os.IsNotExist(e) {
		t.Fatal("rejected legacy launch published owner", e)
	}
}
func ptrShape(s runtimeprofile.Shape) *runtimeprofile.Shape { return &s }
func TestCandidateArtifactRoleBoundsAndCombinedBudget(t *testing.T) {
	p, _ := fixture(t)
	shape := candidateShape()
	p.RuntimeProfile = &shape
	p.RuntimeProfileSHA256 = shape.SHA256()
	for i, a := range []*Artifact{&p.Firecracker, &p.Jailer, &p.Kernel, &p.RootFS, &p.DataDisk} {
		a.Path = filepath.Join(p.Workspace, string(rune('a'+i)))
		if e := os.WriteFile(a.Path, []byte("artifact"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if artifactLimit(p, p.Kernel) != 512<<20 || artifactLimit(p, p.Firecracker) != 512<<20 || artifactLimit(p, p.RootFS) != 3072<<20 {
		t.Fatal("role bounds wrong")
	}
	for _, item := range []struct {
		path string
		size int64
	}{{p.RootFS.Path, 2 << 30}, {p.DataDisk.Path, 1 << 30}} {
		if e := os.Truncate(item.path, item.size); e != nil {
			t.Fatal(e)
		}
	}
	if e := validateDiskArtifactBudget(p); e != nil {
		t.Fatal("bounded candidate disks rejected", e)
	}
	if e := os.Truncate(p.DataDisk.Path, (1<<30)+1); e != nil {
		t.Fatal(e)
	}
	if e := validateDiskArtifactBudget(p); e == nil {
		t.Fatal("combined logical budget exceeded")
	}
	// Cancellation bounds work even when a role authorizes a multi-GiB image.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := verifyArtifact(ctx, p.RootFS, artifactLimit(p, p.RootFS)); !errors.Is(e, context.Canceled) {
		t.Fatal("large image cancellation failed", e)
	}
	if e := verifyArtifact(context.Background(), p.RootFS); e == nil {
		t.Fatal("executable/default bound widened")
	}
}
func TestCandidateReflinkHonorsRoleBound(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "root.ext4")
	f, e := os.Create(source)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(513 << 20); e != nil {
		t.Fatal(e)
	}
	f.Close()
	a := Artifact{Path: source, SHA256: strings.Repeat("a", 64)}
	called := false
	sentinel := errors.New("clone reached")
	clone := func(int, int) error { called = true; return sentinel }
	if e = reflinkPinned(context.Background(), a, filepath.Join(dir, "default"), 1, 1, clone); e == nil || called {
		t.Fatal("legacy image bound widened", e)
	}
	if e = reflinkPinned(context.Background(), a, filepath.Join(dir, "candidate"), 1, 1, clone, 3072<<20); !errors.Is(e, sentinel) || !called {
		t.Fatal("candidate bound did not reach clone", e)
	}
}
func TestCandidateGenerationCaptureIncludesConfiguredShape(t *testing.T) {
	p, _ := fixture(t)
	shape := candidateShape()
	p.RuntimeProfile = &shape
	p.RuntimeProfileSHA256 = shape.SHA256()
	g, e := observeHostGenerationWithCgroups(context.Background(), p, func(context.Context, Profile) (uint64, uint64, error) { return 10, 20, nil })
	if e != nil || !g.ValidRuntimeProfile() || g.EffectiveRuntimeProfile() != shape || g.RuntimeProfileSHA256 != shape.SHA256() {
		t.Fatal(g, e)
	}
	shape.MemoryMiB++
	if !g.ValidRuntimeProfile() {
		t.Fatal("captured shape aliases mutable profile")
	}
}

func TestCandidateRunProducesQualifiedDurableReceipt(t *testing.T) {
	evidence := qualificationReceipt(t).Evidence
	for _, correct := range []bool{true, false} {
		p, f := fixture(t)
		shape := candidateShape()
		p.RuntimeProfile = &shape
		p.RuntimeProfileSHA256 = shape.SHA256()
		p.RestrictedNetwork = true
		f.e = evidence
		if correct {
			f.e.CgroupLimits = runtimeCgroupLimits(shape)
		}
		observe := func(ctx context.Context, p Profile) (HostGeneration, error) {
			g, e := artifactGeneration(ctx, p)
			g.RuntimeProfile = cloneRuntimeProfile(p.RuntimeProfile)
			g.RuntimeProfileSHA256 = p.RuntimeProfileSHA256
			return g, e
		}
		receipt, e := run(context.Background(), p, testID, f, observe)
		if e != nil || receipt.Success != correct || receipt.ValidQualificationEvidence() != correct {
			t.Fatal("candidate producer result", correct, receipt, e)
		}
		replay, e := run(context.Background(), p, testID, f, observe)
		if e != nil || replay.Success != correct || replay.GenerationSHA256 != receipt.GenerationSHA256 || f.calls != 1 {
			t.Fatal("candidate replay changed or relaunched", replay, e, f.calls)
		}
	}
	p, f := fixture(t)
	shape := candidateShape()
	p.RuntimeProfile = &shape
	p.RuntimeProfileSHA256 = shape.SHA256()
	if _, e := run(context.Background(), p, testID, f, artifactGeneration); !errors.Is(e, ErrInvalid) || f.calls != 0 {
		t.Fatal("unbound generation launched candidate", e, f.calls)
	}
}

func TestExplicitLegacyBaseRequiresExplicitIdentity(t *testing.T) {
	shape := runtimeprofile.Legacy()
	p := Profile{RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	if p.supportsRuntimeProfile(nil) || !p.supportsRuntimeProfile(&shape) {
		t.Fatal("explicit legacy base identity not enforced")
	}
	candidate := candidateShape()
	if p.supportsRuntimeProfile(&candidate) {
		t.Fatal("unqualified candidate admitted")
	}
}
