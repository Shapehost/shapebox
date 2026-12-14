package checkpoint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func traceOf(t *testing.T, root, id string) PublicationTrace {
	t.Helper()
	r, err := OpenReader(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := r.PublicationTrace(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The publication trace after a process death at every Publish boundary
// (store.go:537, 561, 565, 577, 582 and the provenance link steps), after a
// Publish failure past provenance, after a full publish and after the source
// exit (CKP-105 follow-up S0, residue classes R2/R3). Every boundary leaves a
// trace; mutants that drop the stage or the provenance check are killed by
// the stage-only and provenance-only rows.
func TestPublicationTraceAtEveryPublishBoundary(t *testing.T) {
	if os.Getenv(faultChildEnv) != "" {
		t.Skip("parent only")
	}
	sample := fixtureManifest()
	prov := sample.CheckpointID + ".provenance.json"
	for _, c := range []struct {
		boundary string
		want     PublicationTrace
	}{
		{"publish-artifacts-synced", PublicationTrace{Stage: true}},
		{"publish-manifest-synced", PublicationTrace{Stage: true}},
		{"publish-stage-synced", PublicationTrace{Stage: true}},
		{"metadata-temp-synced:" + prov, PublicationTrace{Stage: true}},
		{"metadata-linked:" + prov, PublicationTrace{Stage: true, Provenance: true}},
		{"metadata-temp-unlinked:" + prov, PublicationTrace{Stage: true, Provenance: true}},
		{"publish-provenance-durable", PublicationTrace{Stage: true, Provenance: true}},
		{"publish-renamed", PublicationTrace{Provenance: true, Directory: true, Verified: true}},
	} {
		t.Run(c.boundary, func(t *testing.T) {
			s, root, m, _ := storeFixture(t)
			if got := traceOf(t, root, m.CheckpointID); got != (PublicationTrace{}) || got.Any() {
				t.Fatalf("trace before publish: %+v", got)
			}
			runFaultChild(t, faultChildSpec{Root: root, Manifest: m, Step: "publish", Boundary: c.boundary})
			got := traceOf(t, root, m.CheckpointID)
			if got != c.want || !got.Any() {
				t.Fatalf("trace %+v, want %+v", got, c.want)
			}
			// Another checkpoint ID sees only the shared stage.
			other := traceOf(t, root, strings.Repeat("9", 32))
			if other != (PublicationTrace{Stage: c.want.Stage}) {
				t.Fatalf("other ID trace %+v", other)
			}
			// A random stage has no reliable owner. It must block even a
			// fresh generation, without reading that generation's inputs.
			if c.want.Stage {
				next := m
				next.CheckpointID = strings.Repeat("9", 32)
				next.Source.Generation++
				blocked := forbiddenReader{t}
				if _, err := s.Publish(t.Context(), next, Sources{blocked, blocked, blocked, blocked}); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("new generation with uncertain stage: %v", err)
				}
				if got := traceOf(t, root, m.CheckpointID); got != c.want {
					t.Fatalf("new generation changed original trace: %+v", got)
				}
			}
		})
	}
}

// A Publish that fails after its provenance is durable removes its stage
// (the deferred cleanup) but keeps the provenance: a provenance-only trace.
// Then a complete publish, and the source exit (R3).
func TestPublicationTraceProvenanceOnlyAndSourceExit(t *testing.T) {
	ctx := context.Background()
	s, root, m, _ := storeFixture(t)
	cctx, cancel := context.WithCancel(ctx)
	faultBoundary = func(name string) {
		if name == "metadata-temp-unlinked:"+m.CheckpointID+".provenance.json" {
			cancel()
		}
	}
	t.Cleanup(func() { faultBoundary = nil })
	if _, err := s.Publish(cctx, m, faultSources()); !errors.Is(err, context.Canceled) {
		t.Fatalf("publish after provenance: %v", err)
	}
	faultBoundary = nil
	if got := traceOf(t, root, m.CheckpointID); got != (PublicationTrace{Provenance: true}) {
		t.Fatalf("provenance-only trace %+v", got)
	}

	// Provenance alone fences its ID, unlike the shared stage above.
	// An unrelated generation can publish and replay in the same store.
	blocked := forbiddenReader{t}
	deny := Sources{blocked, blocked, blocked, blocked}
	if _, err := s.Publish(ctx, m, deny); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("provenance-only replay: %v", err)
	}
	next := m
	next.CheckpointID = strings.Repeat("9", 32)
	next.Source.Generation++
	for _, src := range []Sources{faultSources(), deny} {
		if got, err := s.Publish(ctx, next, src); err != nil || got != next.Canonical() {
			t.Fatalf("independent publication: %v", err)
		}
	}
	if got := traceOf(t, root, m.CheckpointID); got != (PublicationTrace{Provenance: true}) {
		t.Fatalf("independent publication changed original trace: %+v", got)
	}
	if _, _, err := s.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility); err == nil {
		t.Fatal("claimed the unpublished checkpoint")
	}

	s2, root, m, _ := storeFixture(t)
	var err error
	if _, err = s2.Publish(ctx, m, faultSources()); err != nil {
		t.Fatal(err)
	}
	if got := traceOf(t, root, m.CheckpointID); got != (PublicationTrace{Provenance: true, Directory: true, Verified: true}) {
		t.Fatalf("published trace %+v", got)
	}
	if _, err = s2.RecordSourceExit(ctx, m.CheckpointID, m.SHA256(), sourceProof(m)); err != nil {
		t.Fatal(err)
	}
	if got := traceOf(t, root, m.CheckpointID); got != (PublicationTrace{Provenance: true, Directory: true, Verified: true, Ownership: true, SourceExit: true}) {
		t.Fatalf("source-exited trace %+v", got)
	}
	// A damaged directory is still a trace, never verified.
	if err = os.Remove(filepath.Join(root, m.CheckpointID, StateFileName)); err != nil {
		t.Fatal(err)
	}
	if got := traceOf(t, root, m.CheckpointID); got != (PublicationTrace{Provenance: true, Directory: true, Ownership: true}) {
		t.Fatalf("damaged trace %+v", got)
	}
}

// A foreign object under a trace name is an error, never "no trace", and the
// reader changes nothing (no sweep of orphan temporaries).
func TestPublicationTraceRefusesForeignObjectsAndChangesNothing(t *testing.T) {
	_, root, m, _ := storeFixture(t)
	if err := os.Mkdir(filepath.Join(root, m.CheckpointID+".provenance.json"), 0700); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReader(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err = r.PublicationTrace(context.Background(), m.CheckpointID); err == nil {
		t.Fatal("directory under the provenance name accepted")
	}
	if _, err = r.PublicationTrace(context.Background(), "../x"); err == nil {
		t.Fatal("invalid ID accepted")
	}
	_, root, m, _ = storeFixture(t)
	orphan := filepath.Join(root, ".checkpoint-owner-"+strings.Repeat("a", 32))
	if err = os.WriteFile(orphan, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := traceOf(t, root, m.CheckpointID); got.Any() {
		t.Fatalf("orphan temporary is a trace: %+v", got)
	}
	if _, err = os.Lstat(orphan); err != nil {
		t.Fatal("the trace reader swept an orphan temporary", err)
	}
}
