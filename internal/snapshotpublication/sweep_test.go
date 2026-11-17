package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"testing"
)

const (
	collectD = "dddddddddddddddddddddddddddddddd"
	collectE = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

// listingRemover is a remover that can also list, like the S3 adapter.
type listingRemover struct {
	*recordingRemover
	lists int
}

func (r *listingRemover) List(ctx context.Context, prefix, after string, limit int) ([]string, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	r.lists++
	r.backend.mu.Lock()
	defer r.backend.mu.Unlock()
	var keys []string
	for key := range r.backend.objects {
		if strings.HasPrefix(key, prefix) && key > after {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) > limit {
		return keys[:limit], true, nil
	}
	return keys, false, nil
}

func newSweeper(f collectFixture) *listingRemover {
	return &listingRemover{recordingRemover: &recordingRemover{backend: f.backend}}
}

func (f collectFixture) put(t *testing.T, key string, raw []byte) {
	t.Helper()
	f.backend.mu.Lock()
	defer f.backend.mu.Unlock()
	f.backend.objects[key] = raw
}

// partialUpload simulates a dispatched upload of collectC that was canceled
// after writing its unique data chunk and one chunk it shares with A, but
// before its manifest. It returns the unpinned sweep target and the unique key.
func partialUpload(t *testing.T, f collectFixture) (ManifestRef, string) {
	t.Helper()
	shared, data := []byte{1, 2, 3}, []byte{9, 9, 9, 9}
	source := collectSource(strings.Repeat("5", 32), shared, data)
	unique := chunkKey("project", digest(data))
	f.put(t, unique, data)
	f.put(t, f.shared, shared)
	return ManifestRef{ID: collectC, Version: 1, Source: source}, unique
}

func TestSweepCollectsPartialUploadWithoutTouchingReferencedOrForeignKeys(t *testing.T) {
	f := newCollectFixture(t)
	target, unique := partialUpload(t, f)
	// Objects a sweep must never delete: an unknown key shape under the chunk
	// prefix, another project's chunk, and a key outside every project prefix.
	odd := "projects/project/chunks/raw/not-a-digest"
	other := chunkKey("project2", strings.Repeat("a", 64))
	stray := "projects/project/notes.txt"
	for _, key := range []string{odd, other, stray} {
		f.put(t, key, []byte("x"))
	}
	plan := CollectionPlan{Target: target, Protectors: []ManifestRef{f.a, f.b}, Sweep: true}
	if !plan.Valid() {
		t.Fatal("sweep plan invalid")
	}
	remover := newSweeper(f)
	report, err := f.engine.Collect(context.Background(), remover, plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(remover.deleted) != 1 || remover.deleted[0] != unique {
		t.Fatalf("deleted %v", remover.deleted)
	}
	for _, key := range []string{f.shared, f.onlyA, f.onlyB, odd, other, stray, manifestKey("project", collectA), manifestKey("project", collectB)} {
		if !f.has(key) {
			t.Fatalf("sweep deleted %s", key)
		}
	}
	if !report.Sweep || !report.ManifestAbsentBefore || report.ManifestDeleted || !report.ManifestAbsenceChecked || report.ManifestSHA256 != "" || report.TargetChunks != 4 || report.DeletedChunks != 1 || report.RetainedSharedChunks != 3 || report.ProtectorsRead != 2 || report.ForeignManifests != 0 {
		t.Fatalf("report %+v", report)
	}
	for _, p := range []ManifestRef{f.a, f.b} {
		if _, err = f.engine.Verify(context.Background(), p.Source, p.ID); err != nil {
			t.Fatalf("protector %s no longer verifies: %v", p.ID, err)
		}
	}
	// Replay is idempotent and deletes nothing more.
	again := newSweeper(f)
	if report, err = f.engine.Collect(context.Background(), again, plan); err != nil || len(again.deleted) != 0 || report.DeletedChunks != 0 {
		t.Fatalf("replay %+v %v %v", report, again.deleted, err)
	}
}

func TestSweepDeletesAPresentTargetManifestLast(t *testing.T) {
	f := newCollectFixture(t)
	// The canceled upload raced to completion: its manifest exists but the
	// control plane never recorded verification, so the target is unpinned.
	shared, data := []byte{1, 2, 3}, []byte{8, 8}
	source := collectSource(strings.Repeat("6", 32), shared, data)
	published, err := f.engine.Publish(context.Background(), source, collectC, bytes.NewReader(shared), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	plan := CollectionPlan{Target: ManifestRef{ID: collectC, Version: 1, Source: source}, Protectors: []ManifestRef{f.a, f.b}, Sweep: true}
	remover := newSweeper(f)
	report, err := f.engine.Collect(context.Background(), remover, plan)
	if err != nil {
		t.Fatal(err)
	}
	unique := chunkKey("project", digest(data))
	if len(remover.deleted) != 2 || remover.deleted[0] != unique || remover.deleted[1] != manifestKey("project", collectC) {
		t.Fatalf("deletion order %v", remover.deleted)
	}
	if report.ManifestAbsentBefore || !report.ManifestDeleted || report.ManifestSHA256 != published.ManifestSHA256 || !f.has(f.shared) {
		t.Fatalf("report %+v", report)
	}
}

func TestSweepHonorsManifestsTheControlPlaneDidNotName(t *testing.T) {
	f := newCollectFixture(t)
	target, unique := partialUpload(t, f)
	// D was published by an installation this control plane does not know
	// (for example after restoring an older control-plane backup). Its chunks
	// must survive even though no plan names it.
	dataD := []byte{7, 7, 7}
	sd := collectSource(strings.Repeat("7", 32), []byte{1, 2, 3}, dataD)
	if _, err := f.engine.Publish(context.Background(), sd, collectD, bytes.NewReader([]byte{1, 2, 3}), bytes.NewReader(dataD)); err != nil {
		t.Fatal(err)
	}
	remover := newSweeper(f)
	report, err := f.engine.Collect(context.Background(), remover, CollectionPlan{Target: target, Protectors: []ManifestRef{f.a, f.b}, Sweep: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(remover.deleted) != 1 || remover.deleted[0] != unique || !f.has(chunkKey("project", digest(dataD))) || report.ForeignManifests != 1 {
		t.Fatalf("foreign manifest not honored: %v %+v", remover.deleted, report)
	}
	// An undecodable foreign manifest is uncertainty: nothing is deleted.
	f.put(t, manifestKey("project", collectE), []byte(`{"not":"a manifest"}`))
	f.put(t, unique, []byte{9, 9, 9, 9})
	blocked := newSweeper(f)
	if _, err = f.engine.Collect(context.Background(), blocked, CollectionPlan{Target: target, Protectors: []ManifestRef{f.a, f.b}, Sweep: true}); !errors.Is(err, ErrRetained) || len(blocked.deleted) != 0 {
		t.Fatalf("corrupt foreign manifest: %v %v", blocked.deleted, err)
	}
}

func TestSweepRetainsOnUncertainty(t *testing.T) {
	cases := map[string]func(t *testing.T, f collectFixture, plan *CollectionPlan, r *listingRemover){
		"missing pinned protector": func(t *testing.T, f collectFixture, plan *CollectionPlan, r *listingRemover) {
			delete(f.backend.objects, manifestKey("project", collectB))
		},
		"pin mismatch": func(t *testing.T, f collectFixture, plan *CollectionPlan, r *listingRemover) {
			plan.Protectors[0].ManifestSHA256 = strings.Repeat("0", 64)
		},
		"unexpected key under publications": func(t *testing.T, f collectFixture, plan *CollectionPlan, r *listingRemover) {
			f.put(t, "projects/project/publications/"+collectD+"/extra.json", []byte("x"))
		},
		"listing failure": func(t *testing.T, f collectFixture, plan *CollectionPlan, r *listingRemover) {},
		"protector read failure": func(t *testing.T, f collectFixture, plan *CollectionPlan, r *listingRemover) {
			objects := f.backend.objects
			f.backend.openHook = func(key string) (io.ReadCloser, error) {
				if key == manifestKey("project", collectB) {
					return nil, errInjected
				}
				raw, ok := objects[key]
				if !ok {
					return nil, ErrNotFound
				}
				return io.NopCloser(bytes.NewReader(raw)), nil
			}
		},
		// A manifest that is listed and then reads as absent is not proof that
		// its chunks are unreferenced: a provider may return a transient 404 or
		// list inconsistently. Pinned or not, planned or foreign, it retains.
		"listed unpinned protector then absent": func(t *testing.T, f collectFixture, plan *CollectionPlan, r *listingRemover) {
			plan.Protectors[1].ManifestSHA256 = ""
			hideOnOpen(f, manifestKey("project", collectB))
		},
		"listed foreign manifest then absent": func(t *testing.T, f collectFixture, plan *CollectionPlan, r *listingRemover) {
			// D references the target's unique chunk.
			sd := collectSource(strings.Repeat("7", 32), []byte{1, 2, 3}, []byte{9, 9, 9, 9})
			if _, err := f.engine.Publish(context.Background(), sd, collectD, bytes.NewReader([]byte{1, 2, 3}), bytes.NewReader([]byte{9, 9, 9, 9})); err != nil {
				t.Fatal(err)
			}
			hideOnOpen(f, manifestKey("project", collectD))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newCollectFixture(t)
			target, unique := partialUpload(t, f)
			plan := CollectionPlan{Target: target, Protectors: []ManifestRef{f.a, f.b}, Sweep: true}
			r := newSweeper(f)
			mutate(t, f, &plan, r)
			var lister Remover = r
			if name == "listing failure" {
				lister = failingLister{r}
			}
			_, err := f.engine.Collect(context.Background(), lister, plan)
			if !errors.Is(err, ErrRetained) || len(r.deleted) != 0 || !f.has(unique) {
				t.Fatalf("deleted %v err %v", r.deleted, err)
			}
		})
	}
	// A remover that cannot list cannot sweep.
	f := newCollectFixture(t)
	target, _ := partialUpload(t, f)
	if _, err := f.engine.Collect(context.Background(), &recordingRemover{backend: f.backend}, CollectionPlan{Target: target, Sweep: true}); !errors.Is(err, ErrRetained) {
		t.Fatal(err)
	}
}

// hideOnOpen makes one listed object read as absent.
func hideOnOpen(f collectFixture, hidden string) {
	objects := f.backend.objects
	f.backend.openHook = func(key string) (io.ReadCloser, error) {
		raw, ok := objects[key]
		if !ok || key == hidden {
			return nil, ErrNotFound
		}
		return io.NopCloser(bytes.NewReader(raw)), nil
	}
}

type failingLister struct{ *listingRemover }

func (failingLister) List(context.Context, string, string, int) ([]string, bool, error) {
	return nil, false, errInjected
}

func TestSweepWindowsRereadProtectorsAndReplayAfterInterruption(t *testing.T) {
	window, page := sweepWindow, sweepPage
	sweepWindow, sweepPage = 2, 1
	defer func() { sweepWindow, sweepPage = window, page }()
	f := newCollectFixture(t)
	target, unique := partialUpload(t, f)
	extra := []string{chunkKey("project", strings.Repeat("1", 64)), chunkKey("project", strings.Repeat("f", 64)), "projects/project/chunks/gzip/" + strings.Repeat("3", 64)}
	for _, key := range extra {
		f.put(t, key, []byte("orphan"))
	}
	plan := CollectionPlan{Target: target, Protectors: []ManifestRef{f.a, f.b}, Sweep: true}
	// Fail on the second deletion; earlier windows' deletions stand.
	failing := newSweeper(f)
	failing.fail = func(key string, n int) error {
		if n == 1 {
			return errInjected
		}
		return nil
	}
	if _, err := f.engine.Collect(context.Background(), failing, plan); !errors.Is(err, errInjected) {
		t.Fatal(err)
	}
	r := newSweeper(f)
	report, err := f.engine.Collect(context.Background(), r, plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range append(extra, unique) {
		if f.has(key) {
			t.Fatalf("orphan %s survived", key)
		}
	}
	if !f.has(f.shared) || !f.has(f.onlyA) || !f.has(f.onlyB) {
		t.Fatal("referenced chunk deleted across windows")
	}
	if report.RetainedSharedChunks != 3 || report.ProtectorsRead != 2 || r.lists < 4 {
		t.Fatalf("report %+v lists %d", report, r.lists)
	}
}

func TestSweepPlanValidity(t *testing.T) {
	f := newCollectFixture(t)
	target, _ := partialUpload(t, f)
	if (CollectionPlan{Target: target}).Valid() {
		t.Fatal("unpinned non-sweep target accepted")
	}
	if (CollectionPlan{Target: f.a, Sweep: true}).Valid() {
		t.Fatal("pinned sweep target accepted")
	}
	unpinned := f.b
	unpinned.ManifestSHA256 = ""
	if !(CollectionPlan{Target: target, Protectors: []ManifestRef{unpinned}, Sweep: true}).Valid() {
		t.Fatal("unpinned protector refused")
	}
}
