package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

type collectingTestBackend struct {
	*publicationTestBackend
	deletes    []string
	multipart  atomic.Int32
	deleteHook func(string) error
}

func (b *collectingTestBackend) Delete(_ context.Context, key string) error {
	if b.deleteHook != nil {
		if e := b.deleteHook(key); e != nil {
			return e
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.objects, key)
	b.deletes = append(b.deletes, key)
	return nil
}
func (b *collectingTestBackend) AbortStaleMultipartUploads(context.Context, time.Duration) (snapshotstore.MultipartCleanup, error) {
	b.multipart.Add(1)
	return snapshotstore.MultipartCleanup{}, nil
}

// fakeCollectionCP serves the paged collection protocol for one collection and
// records progress the way the control plane does: only valid progress that
// follows the last accepted progress of the same plan and attempt.
type fakeCollectionCP struct {
	t          *testing.T
	mu         sync.Mutex
	collection *machines.PublicationCollection
	attempt    int
	progress   *snapshotpublication.CollectionProgress
	reports    int
	refuse     func(n int) bool
	pages      []machines.PublicationCollectionPage
	maxBody    int
	tamper     func(index int, page *machines.PublicationCollectionPage)
}

func (f *fakeCollectionCP) write(w http.ResponseWriter, v any) {
	raw, _ := json.Marshal(v)
	f.mu.Lock()
	if len(raw) > f.maxBody {
		f.maxBody = len(raw)
	}
	f.mu.Unlock()
	w.Write(raw)
}

// serve handles the collection hand-out, page and progress routes.
func (f *fakeCollectionCP) serve(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/v1/nodes/publications/collection-next":
		var in struct {
			Backend *machines.PublicationBackend `json:"backend"`
			Paged   bool                         `json:"paged"`
		}
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if d.Decode(&in) != nil || !in.Paged || in.Backend == nil {
			f.t.Error("node did not request a paged hand-out with its identity")
		}
		f.mu.Lock()
		if f.collection == nil {
			f.mu.Unlock()
			f.write(w, map[string]any{"collection_page": nil})
			return true
		}
		f.attempt++
		f.pages = machines.PublicationCollectionPages(*f.collection, f.attempt, f.progress)
		first := f.pages[0]
		f.mu.Unlock()
		f.write(w, map[string]any{"collection_page": first})
	case "/v1/nodes/publications/collection-page":
		var in machines.PublicationCollectionPageRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad", 400)
			return true
		}
		f.mu.Lock()
		ok := f.collection != nil && in.Attempt == f.attempt && in.PlanSHA256 == f.collection.PlanSHA256 && in.Index > 0 && in.Index < len(f.pages)
		var page machines.PublicationCollectionPage
		if ok {
			page = f.pages[in.Index]
			page.Protectors = append([]snapshotpublication.ManifestRef(nil), page.Protectors...)
			if f.tamper != nil {
				f.tamper(in.Index, &page)
			}
		}
		f.mu.Unlock()
		if !ok {
			http.Error(w, "conflict", 409)
			return true
		}
		f.write(w, map[string]any{"collection_page": page})
	case "/v1/nodes/publications/collection-progress":
		var in machines.PublicationCollectionProgressReport
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad", 400)
			return true
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.reports++
		old := snapshotpublication.CollectionProgress{Sweep: f.collection.Plan.Sweep}
		if f.progress != nil {
			old = *f.progress
		}
		if (f.refuse != nil && f.refuse(f.reports)) || in.Attempt != f.attempt || in.PlanSHA256 != f.collection.PlanSHA256 || !in.Progress.ValidFor(f.collection.Plan.Sweep, f.collection.ProjectID) || !in.Progress.Follows(old) {
			http.Error(w, "conflict", 409)
			return true
		}
		accepted := in.Progress
		f.progress = &accepted
		raw, _ := json.Marshal(map[string]any{"progress": accepted, "replayed": false})
		w.Write(raw)
	default:
		return false
	}
	return true
}

func collectionSource(snapshot string, root, data []byte) snapshotexport.SourceSpec {
	return snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: snapshot, SourceManifestSHA256: strings.Repeat("d", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: publicationHash(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: publicationHash(data)}}
}

func completedCollectionTombstone(c machines.PublicationCollection, result machines.PublicationCollectionResult) machines.PublicationTombstone {
	now := time.Now().UTC()
	return machines.PublicationTombstone{
		PublicationID: c.PublicationID, OperationID: c.TombstoneOperationID,
		ProjectID: c.ProjectID, NodeID: "original-source", CollectorNodeID: c.NodeID,
		CollectedAt: &now, Collection: &result,
	}
}

func TestPublicationCollectionAcknowledgement(t *testing.T) {
	target := snapshotpublication.ManifestRef{
		ID: strings.Repeat("a", 32), Version: 1, ManifestSHA256: strings.Repeat("d", 64),
		Source: collectionSource(strings.Repeat("1", 32), []byte("root"), []byte("data")),
	}
	c := scaleCollection(target, nil, false)
	result := machines.PublicationCollectionResult{
		PublicationID: c.PublicationID, TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: c.PlanSHA256,
		Report: snapshotpublication.CollectionReport{
			PublicationID: c.PublicationID, ManifestSHA256: target.ManifestSHA256,
			TargetChunks: 2, DeletedChunks: 2, ManifestDeleted: true, ManifestAbsenceChecked: true,
		},
	}
	if !result.ValidFor(c) {
		t.Fatal("invalid fixture result")
	}
	for name, change := range map[string]func(*machines.PublicationTombstone){
		"exact":                nil,
		"publication":          func(v *machines.PublicationTombstone) { v.PublicationID = strings.Repeat("b", 32) },
		"operation":            func(v *machines.PublicationTombstone) { v.OperationID = strings.Repeat("b", 32) },
		"project":              func(v *machines.PublicationTombstone) { v.ProjectID = "another" },
		"collector":            func(v *machines.PublicationTombstone) { v.NodeID, v.CollectorNodeID = v.CollectorNodeID, v.NodeID },
		"revoked":              func(v *machines.PublicationTombstone) { v.RevokedAt = v.CollectedAt },
		"revocation operation": func(v *machines.PublicationTombstone) { v.RevokeOperationID = strings.Repeat("b", 32) },
		"uncollected":          func(v *machines.PublicationTombstone) { v.CollectedAt = nil },
		"zero timestamp":       func(v *machines.PublicationTombstone) { v.CollectedAt = &time.Time{} },
		"missing result":       func(v *machines.PublicationTombstone) { v.Collection = nil },
		"plan":                 func(v *machines.PublicationTombstone) { v.Collection.PlanSHA256 = strings.Repeat("e", 64) },
		"different accounting": func(v *machines.PublicationTombstone) {
			v.Collection.Report.DeletedChunks--
			v.Collection.Report.RetainedSharedChunks++
		},
	} {
		t.Run(name, func(t *testing.T) {
			ack := collectionAcknowledgement{Tombstone: completedCollectionTombstone(c, result)}
			if change != nil {
				change(&ack.Tombstone)
			}
			for _, replayed := range []bool{false, true} {
				ack.Replayed = replayed
				if ack.matches(c, result) != (change == nil) {
					t.Fatalf("unexpected acknowledgement verdict, replayed=%t", replayed)
				}
			}
		})
	}
}

func TestPublicationCollectionWorkerReplaysLostAcknowledgement(t *testing.T) {
	t.Run("before_commit", func(t *testing.T) { testLostCollectionAcknowledgement(t, false) })
	t.Run("after_commit", func(t *testing.T) { testLostCollectionAcknowledgement(t, true) })
}

func testLostCollectionAcknowledgement(t *testing.T, committed bool) {
	backend := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}}
	engine, _ := snapshotpublication.New(backend)
	shared := []byte("shared")
	sa, sb := collectionSource(strings.Repeat("1", 32), shared, []byte("only-a")), collectionSource(strings.Repeat("2", 32), shared, []byte("only-b"))
	idA, idB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	pa, e := engine.Publish(context.Background(), sa, idA, bytes.NewReader(shared), bytes.NewReader([]byte("only-a")))
	if e != nil {
		t.Fatal(e)
	}
	pb, e := engine.Publish(context.Background(), sb, idB, bytes.NewReader(shared), bytes.NewReader([]byte("only-b")))
	if e != nil {
		t.Fatal(e)
	}
	identity := machines.PublicationBackend{ID: "test-store", ConfigSHA256: strings.Repeat("1", 64), Scope: "local", Enabled: true}
	plan := snapshotpublication.CollectionPlan{Target: snapshotpublication.ManifestRef{ID: idA, Version: 1, Source: sa, ManifestSHA256: pa.ManifestSHA256}, Protectors: []snapshotpublication.ManifestRef{{ID: idB, Version: 1, Source: sb, ManifestSHA256: pb.ManifestSHA256}}}
	raw, _ := json.Marshal(plan)
	collection := machines.PublicationCollection{PublicationID: idA, TombstoneOperationID: strings.Repeat("c", 32), ProjectID: "project", NodeID: commandTestNode, Backend: identity, Plan: plan, PlanSHA256: publicationHash(raw)}
	if !collection.Valid() {
		t.Fatal("fixture collection invalid")
	}
	var mu sync.Mutex
	var results []machines.PublicationCollectionResult
	cp := &fakeCollectionCP{t: t, collection: &collection}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
		case "/v1/nodes/publications/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/publications/collection-complete":
			var in machines.PublicationCollectionResult
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(collection) {
				t.Error("invalid collection result")
				http.Error(w, "bad", 400)
				return
			}
			mu.Lock()
			results = append(results, in)
			first := len(results) == 1
			mu.Unlock()
			if first {
				if committed {
					cp.mu.Lock()
					cp.collection = nil
					cp.mu.Unlock()
				}
				http.Error(w, "completion unavailable", 503)
				return
			}
			json.NewEncoder(w).Encode(collectionAcknowledgement{Tombstone: completedCollectionTombstone(collection, in)})
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	c := open()
	defer c.Close()
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.mu.Unlock()
	if e = c.SetPublicationBackend(identity, func(context.Context) (snapshotpublication.Backend, func(), error) { return backend, func() {}, nil }); e != nil {
		t.Fatal(e)
	}
	if e = c.ReconcilePublications(context.Background()); e == nil {
		t.Fatal("lost acknowledgement ignored")
	}
	if e = c.ReconcilePublications(context.Background()); e != nil {
		t.Fatal("replay", e)
	}
	mu.Lock()
	defer mu.Unlock()
	want := 2
	if committed {
		want = 1
	}
	if len(results) != want || !results[0].Report.ManifestDeleted || results[0].Report.RetainedSharedChunks != 1 ||
		(!committed && !results[1].Report.ManifestAbsentBefore) {
		t.Fatalf("results %+v", results)
	}
	backend.mu.Lock()
	remaining := len(backend.objects)
	deletes := append([]string(nil), backend.deletes...)
	backend.mu.Unlock()
	// Remaining: shared chunk, B's chunk and B's manifest.
	if remaining != 3 || len(deletes) != 2 || !strings.HasSuffix(deletes[1], idA+"/manifest-v1.json") {
		t.Fatalf("remaining=%d deletes=%v", remaining, deletes)
	}
	if _, e = engine.Verify(context.Background(), sb, idB); e != nil {
		t.Fatal("protector damaged", e)
	}
	// Idle: the multipart sweep runs at most once per interval.
	cp.mu.Lock()
	cp.collection = nil
	cp.mu.Unlock()
	for i := 0; i < 2; i++ {
		if e = c.ReconcilePublications(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	if backend.multipart.Load() != 1 {
		t.Fatal("multipart sweep cadence", backend.multipart.Load())
	}
}

func TestPublicationCollectionStopsFetchingAtFirstGap(t *testing.T) {
	inner := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}, deleteHook: func(string) error {
		t.Error("deleted from a discontinuous plan")
		return nil
	}}
	var fetched atomic.Int32
	cp := &fakeCollectionCP{t: t, tamper: func(i int, p *machines.PublicationCollectionPage) {
		fetched.Add(1)
		if i == 1 {
			p.Offset++
		}
	}}
	c, a, b := collectionScaleFixture(t, cp, inner, inner, func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected path", r.URL.Path)
		http.Error(w, "missing", 404)
	})
	collection := scaleCollection(a, append([]snapshotpublication.ManifestRef{b}, absentProtectors(300)...), false)
	if len(machines.PublicationCollectionPages(collection, 1, nil)) < 3 {
		t.Fatal("fixture too small")
	}
	cp.collection = &collection
	if err := c.ReconcilePublications(t.Context()); err == nil || !strings.Contains(err.Error(), "binding mismatch") || fetched.Load() != 1 {
		t.Fatal("expected refusal after a single continuation request", fetched.Load(), err)
	}
}

func TestPublicationCollectionWorkerRejectsForeignBinding(t *testing.T) {
	backend := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}, deleteHook: func(string) error { t.Error("deleted under foreign binding"); return nil }}
	source := collectionSource(strings.Repeat("1", 32), []byte("r"), []byte("d"))
	identity := machines.PublicationBackend{ID: "test-store", ConfigSHA256: strings.Repeat("1", 64), Scope: "local", Enabled: true}
	plan := snapshotpublication.CollectionPlan{Target: snapshotpublication.ManifestRef{ID: strings.Repeat("a", 32), Version: 1, Source: source, ManifestSHA256: strings.Repeat("e", 64)}}
	raw, _ := json.Marshal(plan)
	for name, mutate := range map[string]func(*machines.PublicationCollection){
		"node":    func(c *machines.PublicationCollection) { c.NodeID = "other-node" },
		"backend": func(c *machines.PublicationCollection) { c.Backend.ConfigSHA256 = strings.Repeat("2", 64) },
		"digest":  func(c *machines.PublicationCollection) { c.PlanSHA256 = strings.Repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			collection := machines.PublicationCollection{PublicationID: plan.Target.ID, TombstoneOperationID: strings.Repeat("c", 32), ProjectID: "project", NodeID: commandTestNode, Backend: identity, Plan: plan, PlanSHA256: publicationHash(raw)}
			mutate(&collection)
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/publications/cancellation-next":
					json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
				case "/v1/nodes/publications/next":
					json.NewEncoder(w).Encode(map[string]any{"command": nil})
				case "/v1/nodes/publications/collection-next":
					json.NewEncoder(w).Encode(map[string]any{"collection_page": machines.PublicationCollectionPages(collection, 1, nil)[0]})
				default:
					t.Error("unexpected path", r.URL.Path)
					http.Error(w, "missing", 404)
				}
			}))
			c := open()
			defer c.Close()
			c.mu.Lock()
			c.cfg.PublicationReconciliation = true
			c.mu.Unlock()
			if e := c.SetPublicationBackend(identity, func(context.Context) (snapshotpublication.Backend, func(), error) { return backend, func() {}, nil }); e != nil {
				t.Fatal(e)
			}
			if e := c.ReconcilePublications(context.Background()); e == nil || !strings.Contains(e.Error(), "binding mismatch") {
				t.Fatal("foreign collection accepted", e)
			}
		})
	}
}

// listingCollectingBackend also lists, as the S3 adapter does; sweeps need it.
type listingCollectingBackend struct{ *collectingTestBackend }

func (b listingCollectingBackend) List(_ context.Context, prefix, after string, limit int) ([]string, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var keys []string
	for key := range b.objects {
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

func TestPublicationCollectionWorkerSweepsCanceledUploadDebtAndReportsIdentity(t *testing.T) {
	for _, lister := range []bool{true, false} {
		t.Run(map[bool]string{true: "lister", false: "no-lister"}[lister], func(t *testing.T) {
			inner := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}}
			var backend snapshotpublication.Backend = inner
			if lister {
				backend = listingCollectingBackend{inner}
			}
			engine, _ := snapshotpublication.New(inner)
			shared := []byte("shared")
			sb := collectionSource(strings.Repeat("2", 32), shared, []byte("only-b"))
			idB, idC := strings.Repeat("b", 32), strings.Repeat("c", 32)
			pb, e := engine.Publish(context.Background(), sb, idB, bytes.NewReader(shared), bytes.NewReader([]byte("only-b")))
			if e != nil {
				t.Fatal(e)
			}
			// The canceled upload C wrote one unique chunk and the shared one, but
			// no manifest.
			partial := []byte("only-c-partial")
			uniqueKey := "projects/project/chunks/raw/" + publicationHash(partial)
			inner.mu.Lock()
			inner.objects[uniqueKey] = partial
			inner.mu.Unlock()
			sc := collectionSource(strings.Repeat("3", 32), shared, partial)
			identity := machines.PublicationBackend{ID: "test-store", ConfigSHA256: strings.Repeat("1", 64), Scope: "local", Enabled: true}
			plan := snapshotpublication.CollectionPlan{Target: snapshotpublication.ManifestRef{ID: idC, Version: 1, Source: sc}, Protectors: []snapshotpublication.ManifestRef{{ID: idB, Version: 1, Source: sb, ManifestSHA256: pb.ManifestSHA256}}, Sweep: true}
			raw, _ := json.Marshal(plan)
			collection := machines.PublicationCollection{PublicationID: idC, TombstoneOperationID: strings.Repeat("d", 32), ProjectID: "project", NodeID: commandTestNode, Backend: identity, Plan: plan, PlanSHA256: publicationHash(raw)}
			if !collection.Valid() {
				t.Fatal("fixture collection invalid")
			}
			var completed atomic.Int32
			var reported atomic.Bool
			cp := &fakeCollectionCP{t: t, collection: &collection}
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/publications/cancellation-next":
					json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
				case "/v1/nodes/publications/next":
					json.NewEncoder(w).Encode(map[string]any{"command": nil})
				case "/v1/nodes/publications/collection-next":
					var in struct {
						Backend *machines.PublicationBackend `json:"backend"`
						Paged   bool                         `json:"paged"`
					}
					raw, _ := io.ReadAll(r.Body)
					d := json.NewDecoder(bytes.NewReader(raw))
					d.DisallowUnknownFields()
					if d.Decode(&in) != nil || in.Backend == nil || in.Backend.ID != identity.ID || in.Backend.ConfigSHA256 != identity.ConfigSHA256 || in.Backend.Scope != identity.Scope {
						t.Error("node did not report its destination identity")
					} else {
						reported.Store(true)
					}
					r.Body = io.NopCloser(bytes.NewReader(raw))
					cp.serve(w, r)
				case "/v1/nodes/publications/collection-page", "/v1/nodes/publications/collection-progress":
					cp.serve(w, r)
				case "/v1/nodes/publications/collection-complete":
					var in machines.PublicationCollectionResult
					if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(collection) || !in.Report.Sweep || !in.Report.ManifestAbsentBefore || in.Report.DeletedChunks != 1 {
						t.Errorf("invalid sweep result %+v", in.Report)
						http.Error(w, "bad", 400)
						return
					}
					completed.Add(1)
					json.NewEncoder(w).Encode(collectionAcknowledgement{Tombstone: completedCollectionTombstone(collection, in)})
				default:
					t.Error("unexpected path", r.URL.Path)
					http.Error(w, "missing", 404)
				}
			}))
			c := open()
			defer c.Close()
			c.mu.Lock()
			c.cfg.PublicationReconciliation = true
			c.mu.Unlock()
			if e = c.SetPublicationBackend(identity, func(context.Context) (snapshotpublication.Backend, func(), error) { return backend, func() {}, nil }); e != nil {
				t.Fatal(e)
			}
			e = c.ReconcilePublications(context.Background())
			inner.mu.Lock()
			_, uniqueLeft := inner.objects[uniqueKey]
			deletes := append([]string(nil), inner.deletes...)
			inner.mu.Unlock()
			if !reported.Load() {
				t.Fatal("identity not reported")
			}
			if !lister {
				if e == nil || !strings.Contains(e.Error(), "cannot list") || len(deletes) != 0 || !uniqueLeft || completed.Load() != 0 {
					t.Fatal("sweep without listing", e, deletes)
				}
				return
			}
			if e != nil || completed.Load() != 1 || uniqueLeft || len(deletes) != 1 || deletes[0] != uniqueKey {
				t.Fatal("sweep", e, deletes)
			}
			if _, e = engine.Verify(context.Background(), sb, idB); e != nil {
				t.Fatal("protector damaged", e)
			}
		})
	}
}

// A collector whose host was suspended (or whose VM was paused) resumes with
// its monotonic context deadline not yet reached. The wall-clock bound must
// still stop every further deletion, because the control plane may already
// have reassigned and completed the collection after its lease expired.
func TestPublicationCollectionRemoverStopsAtWallClockDeadline(t *testing.T) {
	inner := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{"a": nil, "b": nil}}}
	start := time.Now()
	clock := start
	now := func() time.Time { return clock }
	bounded := boundedCollectionRemover(listingCollectingBackend{inner}, start.Add(machines.PublicationCollectionRunLimit), now)
	if _, ok := bounded.(snapshotpublication.Lister); !ok {
		t.Fatal("bounded remover lost the listing a sweep needs")
	}
	if e := bounded.Delete(context.Background(), "a"); e != nil {
		t.Fatal(e)
	}
	clock = start.Add(2 * time.Hour)
	if e := bounded.Delete(context.Background(), "b"); !errors.Is(e, errCollectionRunExpired) {
		t.Fatal("deleted after the wall-clock bound", e)
	}
	if len(inner.deletes) != 1 || inner.deletes[0] != "a" {
		t.Fatal("deletes", inner.deletes)
	}
	if _, ok := boundedCollectionRemover(inner, start, now).(snapshotpublication.Lister); ok {
		t.Fatal("bounded remover invented a listing capability")
	}
}
