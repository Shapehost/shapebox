package checkpoint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func collectFixture(t *testing.T) (*Store, string, Manifest) {
	t.Helper()
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, m.SHA256(), sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Retire(ctx, m.CheckpointID, m.SHA256()); e != nil {
		t.Fatal(e)
	}
	return s, root, m
}
func TestCollectionAllBoundariesReplay(t *testing.T) {
	boundaries := []string{"intent-durable", "before-rmdir", "directory-absent"}
	for _, n := range collectionNames {
		boundaries = append(boundaries, "before-unlink-"+n, "after-unlink-"+n)
	}
	for _, boundary := range boundaries {
		t.Run(boundary, func(t *testing.T) {
			s, root, m := collectFixture(t)
			ctx := context.Background()
			stop := errors.New("interruption")
			if _, e := s.collect(ctx, m.CheckpointID, m.SHA256(), func(b string) error {
				if b == boundary {
					return stop
				}
				return nil
			}); !errors.Is(e, stop) {
				t.Fatal(e)
			}
			if _, done, e := s.ReadCollectionMetadata(ctx, m.CheckpointID, m.SHA256()); e != nil || done {
				t.Fatal("premature completion", e)
			}
			mm, o, e := s.ReadOwnershipMetadata(ctx, m.CheckpointID, m.SHA256())
			if e != nil || mm.SHA256() != m.SHA256() || o.Phase != "retired" {
				t.Fatal("lost holds metadata", e)
			}
			s.Close()
			s, e = Open(root, testOwner())
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			r, e := s.Collect(ctx, m.CheckpointID, m.SHA256())
			if e != nil || !r.Valid() {
				t.Fatal(e)
			}
			replay, e := s.Collect(ctx, m.CheckpointID, m.SHA256())
			if e != nil || replay.CollectedAt != r.CollectedAt {
				t.Fatal("receipt changed", e)
			}
			if _, e = os.Lstat(filepath.Join(root, m.CheckpointID)); !os.IsNotExist(e) {
				t.Fatal("payload directory retained")
			}
			if _, e = s.Verify(ctx, m.CheckpointID, m.SHA256()); e == nil {
				t.Fatal("collected ready")
			}
			if _, _, e = s.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility); e == nil {
				t.Fatal("collected claim")
			}
			if _, e = s.Publish(ctx, m, Sources{}); e == nil {
				t.Fatal("republished ID")
			}
		})
	}
}
func TestCollectionRejectsChangedEvidence(t *testing.T) {
	for _, kind := range []string{"replacement", "symlink", "hardlink", "unknown", "malformed", "directory", "mode", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m := collectFixture(t)
			ctx := context.Background()
			stop := errors.New("stop")
			if _, e := s.collect(ctx, m.CheckpointID, m.SHA256(), func(string) error { return stop }); !errors.Is(e, stop) {
				t.Fatal(e)
			}
			dir := filepath.Join(root, m.CheckpointID)
			path := filepath.Join(dir, RootFileName)
			switch kind {
			case "replacement":
				if e := os.Rename(path, path+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(path, make([]byte, m.Artifacts.Root.Bytes), 0600); e != nil {
					t.Fatal(e)
				}
				os.Remove(path + ".old")
			case "symlink":
				if e := os.Rename(path, filepath.Join(root, "original")); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(filepath.Join(root, "original"), path); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(path, filepath.Join(root, "other")); e != nil {
					t.Fatal(e)
				}
			case "unknown":
				if e := os.WriteFile(filepath.Join(dir, "foreign"), nil, 0600); e != nil {
					t.Fatal(e)
				}
			case "malformed":
				if e := os.WriteFile(filepath.Join(root, m.CheckpointID+".collection-intent.json"), []byte("{}\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "directory":
				if e := os.Rename(dir, dir+"-old"); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(dir, 0700); e != nil {
					t.Fatal(e)
				}
			case "mode":
				if e := os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, e := s.Collect(ctx, m.CheckpointID, m.SHA256()); e == nil {
				t.Fatal("unsafe collection accepted")
			}
			if _, e := os.Lstat(dir); e != nil {
				t.Fatal("unsafe directory removed")
			}
		})
	}
}
func TestCollectionRejectsLiveClaim(t *testing.T) {
	s, _, m, src := storeFixture(t)
	ctx := context.Background()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Collect(ctx, m.CheckpointID, m.SHA256()); e == nil {
		t.Fatal("source live")
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, m.SHA256(), sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Collect(ctx, m.CheckpointID, m.SHA256()); e == nil {
		t.Fatal("claim collected")
	}
	identity := resumeIdentity(m)
	runtime := sourceProof(m).Runtime
	runtime.OperationID, runtime.CommandSHA256 = identity.OperationID, identity.CommandSHA256
	if _, e := s.RecordResumeRunning(ctx, m.CheckpointID, m.SHA256(), identity, runtime); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Collect(ctx, m.CheckpointID, m.SHA256()); e == nil {
		t.Fatal("running collected")
	}

}
