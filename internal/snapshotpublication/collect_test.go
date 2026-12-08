package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

const (
	collectA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	collectB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	collectC = "cccccccccccccccccccccccccccccccc"
)

type recordingRemover struct {
	backend *memoryBackend
	deleted []string
	fail    func(key string, n int) error
}

func (r *recordingRemover) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.fail != nil {
		if err := r.fail(key, len(r.deleted)); err != nil {
			return err
		}
	}
	r.backend.mu.Lock()
	delete(r.backend.objects, key)
	r.backend.mu.Unlock()
	r.deleted = append(r.deleted, key)
	return nil
}

func collectSource(snapshot string, root, data []byte) snapshotexport.SourceSpec {
	return snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: snapshot, SourceManifestSHA256: strings.Repeat("2", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: digest(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}}
}

type collectFixture struct {
	engine  *Engine
	backend *memoryBackend
	a, b    ManifestRef
	shared  string
	onlyA   string
	onlyB   string
}

// A and B share their root chunk; each data chunk is unique. Both include a
// zero extent nowhere: zero extents are never stored and never deleted.
func newCollectFixture(t *testing.T) collectFixture {
	t.Helper()
	backend := newMemoryBackend()
	engine, _ := New(backend)
	shared, dataA, dataB := []byte{1, 2, 3}, []byte{4, 5}, []byte{6, 7}
	sa, sb := collectSource(strings.Repeat("1", 32), shared, dataA), collectSource(strings.Repeat("4", 32), shared, dataB)
	pa, err := engine.Publish(context.Background(), sa, collectA, bytes.NewReader(shared), bytes.NewReader(dataA))
	if err != nil {
		t.Fatal(err)
	}
	pb, err := engine.Publish(context.Background(), sb, collectB, bytes.NewReader(shared), bytes.NewReader(dataB))
	if err != nil {
		t.Fatal(err)
	}
	return collectFixture{engine: engine, backend: backend,
		a:      ManifestRef{ID: collectA, Version: 1, Source: sa, ManifestSHA256: pa.ManifestSHA256},
		b:      ManifestRef{ID: collectB, Version: 1, Source: sb, ManifestSHA256: pb.ManifestSHA256},
		shared: chunkKey("project", digest(shared)), onlyA: chunkKey("project", digest(dataA)), onlyB: chunkKey("project", digest(dataB))}
}
func (f collectFixture) has(key string) bool {
	f.backend.mu.Lock()
	defer f.backend.mu.Unlock()
	_, ok := f.backend.objects[key]
	return ok
}

func TestCollectRetainsSharedChunksAndDeletesManifestLast(t *testing.T) {
	f := newCollectFixture(t)
	remover := &recordingRemover{backend: f.backend}
	report, err := f.engine.Collect(context.Background(), remover, CollectionPlan{Target: f.a, Protectors: []ManifestRef{f.b}})
	if err != nil {
		t.Fatal(err)
	}
	if len(remover.deleted) != 2 || remover.deleted[0] != f.onlyA || remover.deleted[1] != manifestKey("project", collectA) {
		t.Fatalf("unexpected deletion order %v", remover.deleted)
	}
	if !f.has(f.shared) || !f.has(f.onlyB) || f.has(f.onlyA) {
		t.Fatal("shared or protector chunk was deleted")
	}
	if report.TargetChunks != 2 || report.DeletedChunks != 1 || report.RetainedSharedChunks != 1 || report.ProtectorsRead != 1 || !report.ManifestDeleted || !report.ManifestAbsenceChecked || report.ManifestAbsentBefore {
		t.Fatalf("unexpected report %+v", report)
	}
	if _, err = f.engine.Verify(context.Background(), f.b.Source, collectB); err != nil {
		t.Fatalf("protector no longer verifies: %v", err)
	}
	if _, err = f.engine.Lookup(context.Background(), f.a.Source, collectA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("target manifest remains: %v", err)
	}
	// Replay after completion is a no-op success that deletes nothing.
	again := &recordingRemover{backend: f.backend}
	report, err = f.engine.Collect(context.Background(), again, CollectionPlan{Target: f.a, Protectors: []ManifestRef{f.b}})
	if err != nil || !report.ManifestAbsentBefore || len(again.deleted) != 0 {
		t.Fatalf("replay deleted or failed: %+v %v %v", report, again.deleted, err)
	}
	// Collecting the last publication now removes the formerly shared chunk.
	last := &recordingRemover{backend: f.backend}
	if _, err = f.engine.Collect(context.Background(), last, CollectionPlan{Target: f.b}); err != nil {
		t.Fatal(err)
	}
	if f.has(f.shared) || f.has(f.onlyB) || len(f.backend.objects) != 0 {
		t.Fatalf("objects remain after final collection: %v", f.backend.objects)
	}
}

func TestCollectInterruptedDeletionReplaysSamePlan(t *testing.T) {
	f := newCollectFixture(t)
	failing := &recordingRemover{backend: f.backend, fail: func(key string, n int) error {
		if strings.HasSuffix(key, "manifest-v1.json") {
			return errInjected
		}
		return nil
	}}
	plan := CollectionPlan{Target: f.a, Protectors: []ManifestRef{f.b}}
	if _, err := f.engine.Collect(context.Background(), failing, plan); !errors.Is(err, errInjected) {
		t.Fatal(err)
	}
	if !f.has(manifestKey("project", collectA)) || f.has(f.onlyA) {
		t.Fatal("manifest must outlive chunk deletion")
	}
	report, err := f.engine.Collect(context.Background(), &recordingRemover{backend: f.backend}, plan)
	if err != nil || report.ManifestAbsentBefore || report.DeletedChunks != 1 || !report.ManifestDeleted {
		t.Fatalf("replay %+v %v", report, err)
	}
	if !f.has(f.shared) || !f.has(f.onlyB) {
		t.Fatal("replay deleted protector data")
	}
}

func TestCollectFailsClosedOnUncertainReferences(t *testing.T) {
	for _, kind := range []string{"protector-unavailable", "pinned-protector-absent", "protector-pin", "target-pin", "target-unavailable", "protector-version"} {
		t.Run(kind, func(t *testing.T) {
			f := newCollectFixture(t)
			plan := CollectionPlan{Target: f.a, Protectors: []ManifestRef{f.b}}
			switch kind {
			case "protector-unavailable":
				f.backend.openHook = func(key string) (io.ReadCloser, error) {
					if strings.Contains(key, collectB) {
						return nil, errInjected
					}
					return io.NopCloser(bytes.NewReader(bytes.Clone(f.backend.objects[key]))), nil
				}
			case "pinned-protector-absent":
				delete(f.backend.objects, manifestKey("project", collectB))
			case "protector-pin":
				plan.Protectors[0].ManifestSHA256 = strings.Repeat("e", 64)
			case "target-pin":
				plan.Target.ManifestSHA256 = strings.Repeat("e", 64)
			case "target-unavailable":
				f.backend.openHook = func(string) (io.ReadCloser, error) { return nil, errInjected }
			case "protector-version":
				plan.Protectors[0].Version = snapshotexport.VersionV2
			}
			before := len(f.backend.objects)
			remover := &recordingRemover{backend: f.backend}
			_, err := f.engine.Collect(context.Background(), remover, plan)
			if !errors.Is(err, ErrRetained) {
				t.Fatalf("expected retained, got %v", err)
			}
			if len(remover.deleted) != 0 || len(f.backend.objects) != before {
				t.Fatalf("deleted under uncertainty: %v", remover.deleted)
			}
		})
	}
}

func TestCollectUnpinnedAbsentProtectorDoesNotBlock(t *testing.T) {
	f := newCollectFixture(t)
	ghost := ManifestRef{ID: collectC, Version: 1, Source: collectSource(strings.Repeat("5", 32), []byte{9}, []byte{9})}
	report, err := f.engine.Collect(context.Background(), &recordingRemover{backend: f.backend}, CollectionPlan{Target: f.a, Protectors: []ManifestRef{f.b, ghost}})
	if err != nil || report.ProtectorsAbsent != 1 || report.ProtectorsRead != 1 || report.DeletedChunks != 1 {
		t.Fatalf("%+v %v", report, err)
	}
	// An unpinned protector that DOES exist still protects its chunks.
	g := newCollectFixture(t)
	unpinned := g.b
	unpinned.ManifestSHA256 = ""
	if _, err = g.engine.Collect(context.Background(), &recordingRemover{backend: g.backend}, CollectionPlan{Target: g.a, Protectors: []ManifestRef{unpinned}}); err != nil || !g.has(g.shared) {
		t.Fatalf("unpinned existing protector did not protect: %v", err)
	}
}

func TestCollectRejectsInvalidPlansBeforeIO(t *testing.T) {
	f := newCollectFixture(t)
	foreign := f.b
	foreign.Source.ProjectID = "other"
	unpinnedTarget := f.a
	unpinnedTarget.ManifestSHA256 = ""
	many := make([]ManifestRef, MaxCollectionProtectors+1)
	for i := range many {
		many[i] = f.b
	}
	f.backend.openHook = func(string) (io.ReadCloser, error) { t.Fatal("backend reached"); return nil, nil }
	for name, plan := range map[string]CollectionPlan{
		"foreign-project":  {Target: f.a, Protectors: []ManifestRef{foreign}},
		"duplicate":        {Target: f.a, Protectors: []ManifestRef{f.b, f.b}},
		"target-protector": {Target: f.a, Protectors: []ManifestRef{f.a}},
		"unpinned-target":  {Target: unpinnedTarget},
		"too-many":         {Target: f.a, Protectors: many},
	} {
		if _, err := f.engine.Collect(context.Background(), &recordingRemover{backend: f.backend}, plan); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := f.engine.Collect(context.Background(), nil, CollectionPlan{Target: f.a}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestCollectV2TargetSharesRawChunkWithV1Protector(t *testing.T) {
	backend := newMemoryBackend()
	engine, _ := New(backend)
	// Incompressible small data is stored raw under the same key in v1 and v2.
	shared := []byte{1, 2, 3}
	compressible := bytes.Repeat([]byte("compressible-data"), 8192)
	s1 := collectSource(strings.Repeat("1", 32), shared, []byte{4, 5})
	s2 := collectSource(strings.Repeat("4", 32), shared, compressible)
	p1, err := engine.Publish(context.Background(), s1, collectA, bytes.NewReader(shared), bytes.NewReader([]byte{4, 5}))
	if err != nil {
		t.Fatal(err)
	}
	p2, err := engine.PublishV2(context.Background(), s2, collectB, snapshotexport.EncoderProfileV2, bytes.NewReader(shared), bytes.NewReader(compressible))
	if err != nil {
		t.Fatal(err)
	}
	remover := &recordingRemover{backend: backend}
	report, err := engine.Collect(context.Background(), remover, CollectionPlan{Target: ManifestRef{ID: collectB, Version: 2, Source: s2, ManifestSHA256: p2.ManifestSHA256}, Protectors: []ManifestRef{{ID: collectA, Version: 1, Source: s1, ManifestSHA256: p1.ManifestSHA256}}})
	if err != nil || report.RetainedSharedChunks != 1 || report.DeletedChunks != 1 {
		t.Fatalf("%+v %v", report, err)
	}
	for _, key := range remover.deleted {
		if !strings.Contains(key, "/chunks/gzip/") && !strings.HasSuffix(key, "manifest-v1.json") {
			t.Fatalf("deleted unexpected key %s", key)
		}
	}
	if _, err = engine.Verify(context.Background(), s1, collectA); err != nil {
		t.Fatalf("v1 protector broken: %v", err)
	}
}
