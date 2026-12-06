package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Republish the synthetic fixture through the production publisher so this test
// has real publication-time inode evidence, never a backfilled provenance file.
func integrityManagerFixture(t *testing.T) (*PersistentManager, CheckpointAbortCommand) {
	t.Helper()
	m, c := prelaunchManagerFixture(t)
	root := filepath.Join(m.p.Workspace, "checkpoint-artifacts")
	id := c.Resume.Manifest.CheckpointID
	old := filepath.Join(m.p.Workspace, "fixture-original-artifacts")
	if e := os.Rename(root, old); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	names := []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName}
	files := make([]*os.File, 4)
	for i, n := range names {
		f, e := os.Open(filepath.Join(old, id, n))
		if e != nil {
			t.Fatal(e)
		}
		files[i] = f
		defer f.Close()
	}
	store, e := m.openTestOwnedCheckpointStore() // the fixture manager holds the owner lock
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.Publish(context.Background(), c.Resume.Manifest, checkpoint.Sources{Root: files[0], Data: files[1], Memory: files[2], State: files[3]}); e != nil {
		t.Fatal(e)
	}
	// Establish the source-exited phase through the real Store transition.
	// The prior synthetic ownership journal is never adopted by publication.
	_, e = store.RecordSourceExit(context.Background(), id, c.Resume.ManifestSHA256, c.Refusal.SourceExit)
	store.Close()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.RemoveAll(old); e != nil {
		t.Fatal(e)
	}
	return m, c
}
func changeIntegrityByte(t *testing.T, p string) {
	t.Helper()
	if e := os.Chmod(p, 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.OpenFile(p, os.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	var b [1]byte
	if _, e = f.ReadAt(b[:], 0); e != nil {
		t.Fatal(e)
	}
	b[0] ^= 0xff
	if _, e = f.WriteAt(b[:], 0); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if e = os.Chmod(p, 0600); e != nil {
		t.Fatal(e)
	}
}
func TestCheckpointIntegrityRefusalAbortAndFreshRevalidation(t *testing.T) {
	for _, name := range []string{checkpoint.MemoryFileName, checkpoint.StateFileName} {
		t.Run(name, func(t *testing.T) {
			m, c := integrityManagerFixture(t)
			ctx := context.Background()
			path := filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Resume.Manifest.CheckpointID, name)
			changeIntegrityByte(t, path)
			observe := func(context.Context, Profile) (checkpoint.Compatibility, error) {
				return c.Resume.CurrentCompatibility, nil
			}
			q := c.Refusal.Probe
			q.IssuedAt = time.Now().UTC()
			q.ExpiresAt = q.IssuedAt.Add(30 * time.Second)
			r, e := m.probeCheckpointResumeRefusal(ctx, q, observe)
			if e != nil || r.Integrity == nil || !r.ValidFor(q) {
				t.Fatal("integrity refusal", e)
			}
			c.Refusal = r
			c.IssuedAt = time.Now().UTC()
			// Further damage after observation cannot reuse stale evidence to fence.
			changeIntegrityByte(t, path)
			if _, e = m.abortCheckpoint(ctx, c, observe); e == nil {
				t.Fatal("stale evidence accepted")
			}
			if _, e = os.Lstat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".abort-intent.json")); !os.IsNotExist(e) {
				t.Fatal("failed evidence wrote fence", e)
			}
			changeIntegrityByte(t, path)
			result, e := m.abortCheckpoint(ctx, c, observe)
			if e != nil || !result.ValidFor(c) {
				t.Fatal("fenced integrity abort", e)
			}
			if _, e = m.Resume(ctx, c.Resume); e == nil {
				t.Fatal("stale warm resume accepted")
			}
		})
	}
}

func TestCheckpointIntegrityRefusesDiskDamageAndLegacyAdoption(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "disk-damage", true: "legacy-no-provenance"}[legacy], func(t *testing.T) {
			var m *PersistentManager
			var c CheckpointAbortCommand
			if legacy {
				m, c = prelaunchManagerFixture(t)
			} else {
				m, c = integrityManagerFixture(t)
			}
			root := filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Resume.Manifest.CheckpointID)
			if legacy {
				// A checkpoint published before provenance existed has no
				// record; the fixture models a published one, so drop it.
				if e := os.Remove(root + ".provenance.json"); e != nil {
					t.Fatal(e)
				}
			}
			changeIntegrityByte(t, filepath.Join(root, checkpoint.MemoryFileName))
			if !legacy {
				changeIntegrityByte(t, filepath.Join(root, checkpoint.RootFileName))
			}
			observe := func(context.Context, Profile) (checkpoint.Compatibility, error) {
				return c.Resume.CurrentCompatibility, nil
			}
			if _, e := m.probeCheckpointResumeRefusal(context.Background(), c.Refusal.Probe, observe); e == nil {
				t.Fatal("unverified disk or legacy provenance accepted")
			}
			if _, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".abort-intent.json")); !os.IsNotExist(e) {
				t.Fatal("probe mutated authority", e)
			}
		})
	}
}
