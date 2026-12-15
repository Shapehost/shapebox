package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// Cancel during a multi-buffer disk read, after the three small inputs
// have finished. The second poll necessarily follows at least one read.
// No sleep or dependency on which disk finishes first.
type cancelGenerationRead struct {
	context.Context
	cancel  context.CancelFunc
	metrics *GenerationMetrics
	polls   atomic.Int32
}

func (c *cancelGenerationRead) Err() error {
	if c.metrics.Snapshot().Artifacts[0][2].Count == 1 && c.polls.Add(1) == 2 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestObserveGenerationPolicyArtifactReads(t *testing.T) {
	testPolicyArtifactReads(t, ObserveGenerationWithPolicy)
}

func TestRunWithPolicyArtifactReads(t *testing.T) {
	testPolicyArtifactReads(t, func(ctx context.Context, p Profile, observe PolicyObserver) (GenerationObservation, error) {
		r, err := RunWithPolicy(ctx, p, "0123456789abcdef0123456789abcdef", observe)
		if !reflect.DeepEqual(r, Receipt{}) {
			return GenerationObservation{}, errors.New("qualification returned a receipt on invalid inputs")
		}
		return GenerationObservation{}, err
	})
}

func syntheticArtifactProfile(t *testing.T) (Profile, []string, []int, []Artifact) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned protected scratch")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	if err := trusted(base, true); err != nil {
		t.Fatal(err)
	}
	files := []string{"vmm", "jailer", "kernel", "root", "data", "initrd"}
	sizes := []int{3, 5, 7, 700001, 500003, 11}
	var artifacts []Artifact
	for i, name := range files {
		b := bytes.Repeat([]byte{byte(i + 1)}, sizes[i])
		path := filepath.Join(base, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		artifacts = append(artifacts, Artifact{Path: path, SHA256: generationDigest(b)})
	}
	shape := runtimeprofile.Legacy()
	profile := Profile{Version: 1, Workspace: base, UID: 61001, GID: 61001, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(),
		Firecracker: artifacts[0], Jailer: artifacts[1], Kernel: artifacts[2], RootFS: artifacts[3], DataDisk: artifacts[4], Initrd: &artifacts[5]}
	return profile, files, sizes, artifacts
}

func testPolicyArtifactReads(t *testing.T, invoke func(context.Context, Profile, PolicyObserver) (GenerationObservation, error)) {
	profile, files, sizes, artifacts := syntheticArtifactProfile(t)
	base, shape := profile.Workspace, *profile.RuntimeProfile

	// These synthetic executables cannot pass the final release pin check.
	// Reaching exactly that refusal after hashing every input is our control.
	check := func(t *testing.T, p Profile, want string, interrupt bool) GenerationMetricsSnapshot {
		t.Helper()
		m := new(GenerationMetrics)
		ctx := t.Context()
		if interrupt {
			parent, cancel := context.WithCancel(ctx)
			defer cancel()
			ctx = &cancelGenerationRead{Context: parent, cancel: cancel, metrics: m}
		}
		got, err := m.Measure(ctx, "observation", func(ctx context.Context) (GenerationObservation, error) {
			return invoke(ctx, p, func(context.Context, string) (string, error) {
				t.Error("policy reached with unqualified inputs")
				return "", ErrInvalid
			})
		})
		if err == nil || err.Error() != want || !reflect.DeepEqual(got, GenerationObservation{}) {
			t.Fatalf("expected empty refusal %q, got %v, %v", want, got, err)
		}
		outcome := [4]uint64{0, 1}
		if interrupt {
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			outcome = [4]uint64{0, 0, 1}
		}
		s := m.Snapshot()
		if s.Active != 0 || s.MaxActive != 1 || s.Operations[0].Count != 1 || s.Operations[0].Outcomes != outcome || s.Artifacts[0][6].Count != 0 {
			t.Fatal("unexpected observation metrics", s)
		}
		return s
	}
	full := func(t *testing.T, s GenerationMetricsSnapshot, role int, failed bool) {
		t.Helper()
		m := s.Artifacts[0][role]
		want := [4]uint64{1}
		if failed {
			want = [4]uint64{0, 1}
		}
		if m.Bytes != uint64(sizes[role]) || m.Count != 1 || m.Outcomes != want {
			t.Fatalf("%s incomplete or misclassified: %+v", files[role], m)
		}
	}
	const pin = "Firecracker/jailer v1.16.0 pins required"
	for range 2 {
		s := check(t, profile, pin, false)
		for role := range files {
			full(t, s, role, false)
		}
	}
	for _, role := range []int{3, 4, 5} {
		t.Run(files[role]+" changed tail", func(t *testing.T) {
			// Change the final byte without changing size, inode or mtime.
			path := artifacts[role].Path
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			replace := func(value byte) {
				f, err := os.OpenFile(path, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = f.WriteAt([]byte{value}, before.Size()-1)
				if closeErr := f.Close(); err != nil || closeErr != nil {
					t.Fatal(err, closeErr)
				}
				if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
					t.Fatal(err)
				}
				after, err := os.Stat(path)
				if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
					t.Fatal("metadata precondition failed", err)
				}
			}
			replace(0xff)
			defer replace(byte(role + 1))
			s := check(t, profile, "artifact digest mismatch", false)
			for i := 0; i <= role; i++ {
				full(t, s, i, i == role)
			}
			// Even a root failure must join the data worker. That worker can
			// finish or observe cancellation before reading its first byte.
			if role == rootDiskRole && s.Artifacts[0][dataDiskRole].Count != 1 {
				t.Fatal("data verification did not finish")
			}
			if role < 5 && s.Artifacts[0][5].Count != 0 {
				t.Fatal("processed initrd after disk failure")
			}
		})
	}
	t.Run("no initrd", func(t *testing.T) {
		p := profile
		p.Initrd = nil
		s := check(t, p, pin, false)
		for role := range 5 {
			full(t, s, role, false)
		}
		if s.Artifacts[0][5].Count != 0 {
			t.Fatal("read absent initrd")
		}
	})
	t.Run("workspace mode", func(t *testing.T) {
		if err := os.Chmod(base, 0750); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.Chmod(base, 0700); err != nil {
				t.Error(err)
			}
		}()
		s := check(t, profile, errWorkspaceMode.Error(), false)
		if s.Artifacts[0] != ([7]GenerationMetric{}) {
			t.Fatal("read an artifact before workspace validation")
		}
	})
	t.Run("duplicate path", func(t *testing.T) {
		p := profile
		p.DataDisk = p.RootFS
		s := check(t, p, "distinct pinned artifact paths required", false)
		if s.Artifacts[0][3].Count != 0 || s.Artifacts[0][4].Count != 0 {
			t.Fatal("read a disk before checking both paths")
		}
	})
	for _, role := range []int{3, 4} {
		t.Run(files[role]+" untrusted", func(t *testing.T) {
			p := profile
			path := artifacts[role].Path
			if err := os.Chmod(path, 0620); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.Chmod(path, 0600); err != nil {
					t.Error(err)
				}
			}()
			s := check(t, p, errUntrustedNamespace.Error(), false)
			if s.Artifacts[0][3].Count != 0 || s.Artifacts[0][4].Count != 0 {
				t.Fatal("read a disk before checking both namespaces")
			}
		})
	}
	t.Run("combined disk budget", func(t *testing.T) {
		p := profile
		small := shape
		small.DiskMiB = 1
		p.RuntimeProfile, p.RuntimeProfileSHA256 = &small, small.SHA256()
		s := check(t, p, ErrInvalid.Error(), false)
		for role := range files {
			full(t, s, role, false)
		}
	})
	t.Run("interrupted read", func(t *testing.T) {
		s := check(t, profile, context.Canceled.Error(), true)
		for i := range 3 {
			full(t, s, i, false)
		}
		root := s.Artifacts[0][3]
		if root.Count != 1 || root.Outcomes[2] != 1 || root.Bytes == 0 || root.Bytes >= uint64(sizes[3]) || s.Artifacts[0][5].Count != 0 {
			t.Fatal("expected partial canceled root read", s)
		}
	})
	if entries, err := os.ReadDir(base); err != nil || len(entries) != len(files) {
		t.Fatal("unexpected workspace changes after refusal", entries, err)
	}
}
