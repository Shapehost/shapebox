package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
)

// SEC-11: project B must never read, reference, learn about or remove a
// project A object, whatever publication ID, pin, manifest or plan it supplies.
// Ownership of a project is a control-plane decision; these tests prove the
// engine only ever derives keys under the project its caller was bound to.

const (
	projectA = "tenant-a"
	projectB = "tenant-b"
)

// traceBackend records every backend call so a test can assert that no key
// under a foreign prefix was touched and compare call sequences.
type traceBackend struct {
	*memoryBackend
	tmu   sync.Mutex
	calls []string
}

func newTraceBackend() *traceBackend { return &traceBackend{memoryBackend: newMemoryBackend()} }
func (b *traceBackend) record(call string) {
	b.tmu.Lock()
	b.calls = append(b.calls, call)
	b.tmu.Unlock()
}
func (b *traceBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	err := b.memoryBackend.PutIfAbsent(ctx, key, body, size)
	b.record(fmt.Sprintf("put %s %d -> %v", key, size, err))
	return err
}
func (b *traceBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	r, err := b.memoryBackend.Open(ctx, key)
	b.record(fmt.Sprintf("open %s -> %v", key, err))
	return r, err
}
func (b *traceBackend) reset() []string {
	b.tmu.Lock()
	defer b.tmu.Unlock()
	out := b.calls
	b.calls = nil
	return out
}
func (b *traceBackend) Delete(ctx context.Context, key string) error {
	b.record("delete " + key)
	b.mu.Lock()
	delete(b.objects, key)
	b.mu.Unlock()
	return nil
}
func (b *traceBackend) List(ctx context.Context, prefix, after string, limit int) ([]string, bool, error) {
	b.record("list " + prefix)
	return (&listingRemover{recordingRemover: &recordingRemover{backend: b.memoryBackend}}).List(ctx, prefix, after, limit)
}
func (b *traceBackend) keys(prefix string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for k := range b.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out
}

func touchedForeign(calls []string, foreign string) []string {
	var out []string
	for _, c := range calls {
		if strings.Contains(c, " projects/"+foreign+"/") {
			out = append(out, c)
		}
	}
	return out
}

// crossFixture: identical bytes for both projects. Root is compressible (v2
// gzip chunk), data is not (v2 raw chunk) and neither has a zero extent.
func crossBytes() ([]byte, []byte) {
	root := bytes.Repeat([]byte("compressible-root"), 8192)
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i*131 + 7)
	}
	return root, data
}
func crossSource(project string, root, data []byte) snapshotexport.SourceSpec {
	return snapshotexport.SourceSpec{ProjectID: project, SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: digest(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}}
}

type crossPublished struct {
	engine     *Engine
	backend    *traceBackend
	root, data []byte
	a          snapshotexport.SourceSpec
	v1, v2     string // project A publication IDs
	v1SHA      string
	v2SHA      string
}

func publishCross(t *testing.T) crossPublished {
	t.Helper()
	b := newTraceBackend()
	e, _ := New(b)
	root, data := crossBytes()
	a := crossSource(projectA, root, data)
	p1, err := e.Publish(context.Background(), a, collectA, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	p2, err := e.PublishV2(context.Background(), a, collectB, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	b.reset()
	return crossPublished{engine: e, backend: b, root: root, data: data, a: a, v1: collectA, v2: collectB, v1SHA: p1.ManifestSHA256, v2SHA: p2.ManifestSHA256}
}

// Project B naming project A's publication IDs and pins, by every read path,
// gets the unknown answer and never opens a key under project A's prefix.
func TestCrossProjectPublicationIDNeverReadsForeignPrefix(t *testing.T) {
	f := publishCross(t)
	ctx := context.Background()
	b := crossSource(projectB, f.root, f.data)
	out := func() (memoryOutput, memoryOutput) {
		return make(memoryOutput, len(f.root)), make(memoryOutput, len(f.data))
	}
	for name, call := range map[string]func() error{
		"lookup v1":  func() error { _, err := f.engine.Lookup(ctx, b, f.v1); return err },
		"verify v1":  func() error { _, err := f.engine.Verify(ctx, b, f.v1); return err },
		"restore v1": func() error { r, d := out(); _, err := f.engine.RestoreToScratch(ctx, b, f.v1, r, d); return err },
		"pinned v1": func() error {
			r, d := out()
			_, err := f.engine.RestorePinnedToScratch(ctx, b, f.v1, f.v1SHA, r, d)
			return err
		},
		"lookup versioned": func() error { _, err := f.engine.LookupVersioned(ctx, b, f.v2, snapshotexport.VersionV2); return err },
		"verify versioned": func() error { _, err := f.engine.VerifyVersioned(ctx, b, f.v2, snapshotexport.VersionV2); return err },
		"pinned versioned v2": func() error {
			r, d := out()
			_, err := f.engine.RestoreVersionedPinnedToScratch(ctx, b, f.v2, snapshotexport.VersionV2, f.v2SHA, r, d)
			return err
		},
		"pinned versioned v1": func() error {
			r, d := out()
			_, err := f.engine.RestoreVersionedPinnedToScratch(ctx, b, f.v1, snapshotexport.Version, f.v1SHA, r, d)
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: foreign publication answered %v, want unknown", name, err)
		}
		calls := f.backend.reset()
		if bad := touchedForeign(calls, projectA); len(bad) != 0 || len(calls) != 1 {
			t.Fatalf("%s: calls %v, foreign %v", name, calls, bad)
		}
	}
	// Project A still verifies both, so the refusal was not caused by damage.
	if _, err := f.engine.Verify(ctx, f.a, f.v1); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.VerifyVersioned(ctx, f.a, f.v2, snapshotexport.VersionV2); err != nil {
		t.Fatal(err)
	}
}

// A bucket writer (or a buggy node) places manifests under project B's prefix
// that name project A: a verbatim copy of A's manifest, and a canonical
// manifest for B whose chunks exist only under A. Neither is accepted and no
// project A key is opened.
func TestCrossProjectCraftedManifestNeverReferencesForeignChunks(t *testing.T) {
	f := publishCross(t)
	ctx := context.Background()
	b := crossSource(projectB, f.root, f.data)
	for _, id := range []string{f.v1, f.v2} {
		raw := bytes.Clone(f.backend.objects[manifestKey(projectA, id)])
		f.backend.objects[manifestKey(projectB, id)] = raw
	}
	f.backend.reset()
	r, d := make(memoryOutput, len(f.root)), make(memoryOutput, len(f.data))
	if _, err := f.engine.RestoreToScratch(ctx, b, f.v1, r, d); !errors.Is(err, ErrConflict) {
		t.Fatal("copied v1 manifest accepted", err)
	}
	if _, err := f.engine.VerifyVersioned(ctx, b, f.v2, snapshotexport.VersionV2); !errors.Is(err, ErrConflict) {
		t.Fatal("copied v2 manifest accepted", err)
	}
	if !bytes.Equal(r, make(memoryOutput, len(f.root))) || !bytes.Equal(d, make(memoryOutput, len(f.data))) {
		t.Fatal("output written from a foreign manifest")
	}
	// Even trusted as the self-consistent "foreign" manifest of a sweep, it
	// must name B; a copy of A's manifest retains.
	if _, err := f.engine.decodeForeignManifest(ctx, projectB, f.v1); !errors.Is(err, ErrConflict) {
		t.Fatal("sweep decoded a manifest of another project", err)
	}
	if bad := touchedForeign(f.backend.reset(), projectA); len(bad) != 0 {
		t.Fatal("foreign keys opened", bad)
	}

	// A canonical manifest for project B, naming digests that are stored only
	// under project A: every chunk is resolved under B, so it is missing.
	for _, id := range []string{f.v1, f.v2} {
		raw := f.backend.objects[manifestKey(projectA, id)]
		forged := bytes.Replace(raw, []byte(`"project_id":"`+projectA+`"`), []byte(`"project_id":"`+projectB+`"`), 1)
		if bytes.Equal(forged, raw) {
			t.Fatal("fixture: project id not found in canonical manifest")
		}
		f.backend.objects[manifestKey(projectB, id)] = forged
	}
	f.backend.reset()
	if _, err := f.engine.Lookup(ctx, b, f.v1); err != nil {
		t.Fatal("forged B manifest is canonical for B", err)
	}
	r, d = make(memoryOutput, len(f.root)), make(memoryOutput, len(f.data))
	if _, err := f.engine.RestoreToScratch(ctx, b, f.v1, r, d); !errors.Is(err, ErrNotFound) {
		t.Fatal("v1 manifest resolved a foreign chunk", err)
	}
	if _, err := f.engine.VerifyVersioned(ctx, b, f.v2, snapshotexport.VersionV2); !errors.Is(err, ErrNotFound) {
		t.Fatal("v2 manifest resolved a foreign chunk", err)
	}
	if bytes.Contains(r, f.root[:64]) || bytes.Contains(d, f.data[:64]) {
		t.Fatal("foreign bytes reached the output")
	}
	if bad := touchedForeign(f.backend.reset(), projectA); len(bad) != 0 {
		t.Fatal("foreign keys opened", bad)
	}
}

// Content-addressed dedupe is per project: identical bytes are stored twice,
// and project B's publish sees exactly the same backend calls, keys and sizes
// whether or not project A already holds those chunks. B can therefore not
// learn from call results, object sizes or call counts whether A has a chunk.
// (Wall-clock timing of a shared bucket is outside this model; with distinct
// keys the provider has no cross-project object to make B's PUT faster.)
func TestCrossProjectDedupeIsPerProjectAndNoOracle(t *testing.T) {
	root, data := crossBytes()
	b := crossSource(projectB, root, data)
	publishB := func(backend *traceBackend) []string {
		e, _ := New(backend)
		if _, err := e.Publish(context.Background(), b, collectC, bytes.NewReader(root), bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.PublishV2(context.Background(), b, collectD, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		return backend.reset()
	}
	alone := publishB(newTraceBackend())
	f := publishCross(t)
	shared := publishB(f.backend)
	if strings.Join(alone, "\n") != strings.Join(shared, "\n") {
		t.Fatalf("project B observes project A:\nalone %v\nshared %v", alone, shared)
	}
	if bad := touchedForeign(shared, projectA); len(bad) != 0 {
		t.Fatal("project B publish touched project A", bad)
	}
	aChunks, bChunks := f.backend.keys("projects/"+projectA+"/chunks/"), f.backend.keys("projects/"+projectB+"/chunks/")
	if len(aChunks) == 0 || len(aChunks) != len(bChunks) {
		t.Fatal("identical content not stored once per project", aChunks, bChunks)
	}
	for _, k := range aChunks {
		twin := "projects/" + projectB + strings.TrimPrefix(k, "projects/"+projectA)
		if !bytes.Equal(f.backend.objects[k], f.backend.objects[twin]) {
			t.Fatal("missing per-project twin", k)
		}
	}
}

// Collecting or sweeping project B's publications of identical content deletes
// only project B keys; project A still verifies byte for byte.
func TestCrossProjectCollectionNeverRemovesForeignObjects(t *testing.T) {
	ctx := context.Background()
	for _, sweep := range []bool{false, true} {
		f := publishCross(t)
		b := crossSource(projectB, f.root, f.data)
		p1, err := f.engine.Publish(ctx, b, collectC, bytes.NewReader(f.root), bytes.NewReader(f.data))
		if err != nil {
			t.Fatal(err)
		}
		p2, err := f.engine.PublishV2(ctx, b, collectD, snapshotexport.EncoderProfileV2, bytes.NewReader(f.root), bytes.NewReader(f.data))
		if err != nil {
			t.Fatal(err)
		}
		before := len(f.backend.keys("projects/" + projectA + "/"))
		f.backend.reset()
		first, second := ManifestRef{ID: collectC, Version: 1, Source: b, ManifestSHA256: p1.ManifestSHA256}, ManifestRef{ID: collectD, Version: 2, Source: b, ManifestSHA256: p2.ManifestSHA256}
		if sweep {
			first.ManifestSHA256, second.ManifestSHA256 = "", ""
		}
		if _, err = f.engine.Collect(ctx, f.backend, CollectionPlan{Target: first, Protectors: []ManifestRef{second}, Sweep: sweep}); err != nil {
			t.Fatal("collect first", sweep, err)
		}
		if _, err = f.engine.Collect(ctx, f.backend, CollectionPlan{Target: second, Sweep: sweep}); err != nil {
			t.Fatal("collect second", sweep, err)
		}
		calls := f.backend.reset()
		if bad := touchedForeign(calls, projectA); len(bad) != 0 {
			t.Fatal("collection touched project A", sweep, bad)
		}
		if left := f.backend.keys("projects/" + projectB + "/"); len(left) != 0 {
			t.Fatal("project B not collected", sweep, left)
		}
		if after := len(f.backend.keys("projects/" + projectA + "/")); after != before {
			t.Fatal("project A objects removed", sweep, before, after)
		}
		r, d := make(memoryOutput, len(f.root)), make(memoryOutput, len(f.data))
		if _, err = f.engine.RestorePinnedToScratch(ctx, f.a, f.v1, f.v1SHA, r, d); err != nil || !bytes.Equal(r, f.root) || !bytes.Equal(d, f.data) {
			t.Fatal("project A v1 damaged", sweep, err)
		}
		if _, err = f.engine.VerifyVersioned(ctx, f.a, f.v2, snapshotexport.VersionV2); err != nil {
			t.Fatal("project A v2 damaged", sweep, err)
		}
	}
}

// A collection plan that mixes projects (a foreign target pin, or a foreign
// protector that could make a target "protected" or be read) is invalid before
// any backend call.
func TestCrossProjectCollectionPlanRefusedBeforeIO(t *testing.T) {
	f := publishCross(t)
	b := crossSource(projectB, f.root, f.data)
	foreign := ManifestRef{ID: f.v1, Version: 1, Source: f.a, ManifestSHA256: f.v1SHA}
	own := ManifestRef{ID: collectC, Version: 1, Source: b, ManifestSHA256: f.v1SHA}
	mislabeled := own
	mislabeled.ID = f.v1
	mislabeled.Source.ProjectID = projectA
	for name, plan := range map[string]CollectionPlan{
		"foreign protector":           {Target: own, Protectors: []ManifestRef{foreign}},
		"foreign protector in sweep":  {Target: ManifestRef{ID: own.ID, Version: 1, Source: b}, Protectors: []ManifestRef{foreign}, Sweep: true},
		"own target, mislabeled pair": {Target: own, Protectors: []ManifestRef{mislabeled}},
	} {
		if plan.Valid() {
			t.Fatal(name, "valid")
		}
		if _, err := f.engine.Collect(context.Background(), f.backend, plan); !errors.Is(err, ErrInvalid) {
			t.Fatal(name, err)
		}
		if calls := f.backend.reset(); len(calls) != 0 {
			t.Fatal(name, "backend calls", calls)
		}
	}
}

// The project is the one key segment a caller supplies. Every engine entry
// refuses a project ID that could leave its prefix or alias another project
// (separators, dot segments, encoded or look-alike characters, invisible
// characters, overlong) before any backend call.
func TestCrossProjectHostileProjectIDRefusedBeforeIO(t *testing.T) {
	f := publishCross(t)
	ctx := context.Background()
	for _, project := range []string{
		"", "/", "..", ".", "tenant-a/", "/tenant-a", "../tenant-a", "tenant-b/../tenant-a", "tenant-b/chunks",
		"tenant-a%2F", "tenant-a\\x", "tenant-a\x00", "tenant-a\n", " tenant-a", "tenant-a ",
		"t\u0435nant-a", "tenant\u200b-a", "tenant\uff0fa", "tenant-a\u0301", strings.Repeat("p", 129),
	} {
		s := crossSource(projectB, f.root, f.data)
		s.ProjectID = project
		r, d := make(memoryOutput, len(f.root)), make(memoryOutput, len(f.data))
		ref := ManifestRef{ID: collectC, Version: 1, Source: s}
		for name, call := range map[string]func() error{
			"publish": func() error {
				_, e := f.engine.Publish(ctx, s, collectC, bytes.NewReader(f.root), bytes.NewReader(f.data))
				return e
			},
			"publishv2": func() error {
				_, e := f.engine.PublishV2(ctx, s, collectD, snapshotexport.EncoderProfileV2, bytes.NewReader(f.root), bytes.NewReader(f.data))
				return e
			},
			"lookup":  func() error { _, e := f.engine.Lookup(ctx, s, f.v1); return e },
			"verify":  func() error { _, e := f.engine.VerifyVersioned(ctx, s, f.v2, snapshotexport.VersionV2); return e },
			"restore": func() error { _, e := f.engine.RestorePinnedToScratch(ctx, s, f.v1, f.v1SHA, r, d); return e },
			"sweep": func() error {
				_, e := f.engine.Collect(ctx, f.backend, CollectionPlan{Target: ref, Sweep: true})
				return e
			},
		} {
			if err := call(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s %q: %v, want invalid", name, project, err)
			}
			if calls := f.backend.reset(); len(calls) != 0 {
				t.Fatalf("%s %q: backend calls %v", name, project, calls)
			}
		}
	}
}
