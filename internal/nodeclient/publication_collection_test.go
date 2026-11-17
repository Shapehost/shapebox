package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/snapshotexport"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
	"github.com/ccycv/agents-cloud/internal/snapshotstore"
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

func collectionSource(snapshot string, root, data []byte) snapshotexport.SourceSpec {
	return snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: snapshot, SourceManifestSHA256: strings.Repeat("d", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: publicationHash(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: publicationHash(data)}}
}

func TestPublicationCollectionWorkerReplaysLostAcknowledgement(t *testing.T) {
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
	var assign atomic.Value
	assign.Store(&collection)
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
		case "/v1/nodes/publications/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/publications/collection-next":
			json.NewEncoder(w).Encode(map[string]any{"collection": assign.Load().(*machines.PublicationCollection)})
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
				http.Error(w, "committed reply lost", 503)
				return
			}
			now := time.Now().UTC()
			json.NewEncoder(w).Encode(map[string]any{"tombstone": machines.PublicationTombstone{PublicationID: idA, OperationID: collection.TombstoneOperationID, CollectedAt: &now}, "replayed": true})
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
	if len(results) != 2 || !results[0].Report.ManifestDeleted || !results[1].Report.ManifestAbsentBefore || results[0].Report.RetainedSharedChunks != 1 {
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
	assign.Store((*machines.PublicationCollection)(nil))
	for i := 0; i < 2; i++ {
		if e = c.ReconcilePublications(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	if backend.multipart.Load() != 1 {
		t.Fatal("multipart sweep cadence", backend.multipart.Load())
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
					json.NewEncoder(w).Encode(map[string]any{"collection": collection})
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
