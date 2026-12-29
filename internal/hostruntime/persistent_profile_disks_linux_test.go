package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPersistentFleetArtifactReads(t *testing.T) {
	limits := FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}
	testPolicyArtifactReads(t, func(ctx context.Context, p Profile, _ PolicyObserver) (GenerationObservation, error) {
		fleet, err := NewPersistentFleet(ctx, p, limits)
		if fleet != nil {
			fleet.Close()
			t.Fatal("fleet accepted synthetic executables")
		}
		return GenerationObservation{}, err
	})
}

func TestPersistentManagerArtifactReads(t *testing.T) {
	testPolicyArtifactReads(t, func(ctx context.Context, p Profile, _ PolicyObserver) (GenerationObservation, error) {
		m, err := NewPersistentManager(ctx, p)
		if m != nil {
			m.Close()
			t.Fatal("manager accepted synthetic executables")
		}
		return GenerationObservation{}, err
	})
}

func TestPersistentStartArtifactReads(t *testing.T) {
	p, _, sizes, _ := syntheticArtifactProfile(t)
	for _, role := range []int{rootDiskRole, dataDiskRole} {
		invalid := p
		if role == rootDiskRole {
			invalid.RootFS.SHA256 = p.DataDisk.SHA256
		} else {
			invalid.DataDisk.SHA256 = p.RootFS.SHA256
		}
		metrics := new(GenerationMetrics)
		_, err := metrics.Measure(t.Context(), "observation", func(ctx context.Context) (GenerationObservation, error) {
			m := &PersistentManager{ctx: ctx, p: invalid}
			_, err := m.Start(ctx, "0123456789abcdef0123456789abcdef", generationDigest([]byte("command")))
			if m.lock != nil || m.session != nil {
				t.Fatal("failed start retained lock or session")
			}
			return GenerationObservation{}, err
		})
		if err == nil || err.Error() != "artifact digest mismatch" {
			t.Fatalf("role %d: %v", role, err)
		}
		reads := metrics.Snapshot().Artifacts[0]
		if reads[rootDiskRole].Count != 1 || reads[dataDiskRole].Count != 1 || reads[role].Bytes != uint64(sizes[role]) || reads[role].Outcomes[1] != 1 || reads[5].Count != 0 {
			t.Fatalf("role %d: incomplete disk checks or unexpected initrd read: %+v", role, reads)
		}
		if _, err := os.Lstat(filepath.Join(p.Workspace, persistentJournalName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no journal, got %v", err)
		}
	}
}
