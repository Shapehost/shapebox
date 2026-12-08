package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

var errInjectedDelete = errors.New("injected: run cut short")

// collectionScaleFixture publishes A (target) and B (pinned protector) sharing
// one chunk, and returns a client wired to a fake control plane serving cp.
func collectionScaleFixture(t *testing.T, cp *fakeCollectionCP, backend snapshotpublication.Backend, inner *collectingTestBackend, extra http.HandlerFunc) (*Client, snapshotpublication.ManifestRef, snapshotpublication.ManifestRef) {
	t.Helper()
	engine, _ := snapshotpublication.New(inner)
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
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
		case "/v1/nodes/publications/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		default:
			extra(w, r)
		}
	}))
	c := open()
	t.Cleanup(func() { c.Close() })
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.mu.Unlock()
	if e = c.SetPublicationBackend(identity, func(context.Context) (snapshotpublication.Backend, func(), error) { return backend, func() {}, nil }); e != nil {
		t.Fatal(e)
	}
	return c, snapshotpublication.ManifestRef{ID: idA, Version: 1, Source: sa, ManifestSHA256: pa.ManifestSHA256}, snapshotpublication.ManifestRef{ID: idB, Version: 1, Source: sb, ManifestSHA256: pb.ManifestSHA256}
}

func scaleCollection(target snapshotpublication.ManifestRef, protectors []snapshotpublication.ManifestRef, sweep bool) machines.PublicationCollection {
	plan := snapshotpublication.CollectionPlan{Target: target, Protectors: protectors, Sweep: sweep}
	raw, _ := json.Marshal(plan)
	identity := machines.PublicationBackend{ID: "test-store", ConfigSHA256: strings.Repeat("1", 64), Scope: "local"}
	return machines.PublicationCollection{PublicationID: target.ID, TombstoneOperationID: strings.Repeat("c", 32), ProjectID: "project", NodeID: commandTestNode, Backend: identity, Plan: plan, PlanSHA256: publicationHash(raw)}
}

// absentProtectors are unpinned plan protectors with no manifest in storage,
// as for canceled uploads that never wrote one. They make a plan large.
func absentProtectors(n int) []snapshotpublication.ManifestRef {
	var out []snapshotpublication.ManifestRef
	for i := 0; i < n; i++ {
		out = append(out, snapshotpublication.ManifestRef{ID: fmt.Sprintf("d%031x", i), Version: 1, Source: collectionSource(fmt.Sprintf("e%031x", i), []byte("r"), []byte("d"))})
	}
	return out
}

func TestPublicationCollectionPagedPlanExceedingOneResponseCompletes(t *testing.T) {
	inner := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}}
	cp := &fakeCollectionCP{t: t}
	var completions []machines.PublicationCollectionResult
	var mu sync.Mutex
	c, a, b := collectionScaleFixture(t, cp, inner, inner, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/publications/collection-complete" {
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
			return
		}
		var in machines.PublicationCollectionResult
		if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(*cp.collection) {
			t.Error("invalid completion")
			http.Error(w, "bad", 400)
			return
		}
		mu.Lock()
		completions = append(completions, in)
		mu.Unlock()
		now := time.Now().UTC()
		json.NewEncoder(w).Encode(map[string]any{"tombstone": machines.PublicationTombstone{PublicationID: in.PublicationID, OperationID: in.TombstoneOperationID, CollectedAt: &now}})
	})
	// The full plan of 1,024 protectors (the plan bound) is far above the
	// 64 KiB node response bound.
	collection := scaleCollection(a, append([]snapshotpublication.ManifestRef{b}, absentProtectors(snapshotpublication.MaxCollectionProtectors-1)...), false)
	whole, _ := json.Marshal(map[string]any{"collection": collection})
	if len(whole) <= 65536 {
		t.Fatalf("fixture plan fits one response: %d bytes", len(whole))
	}
	cp.collection = &collection
	if e := c.ReconcilePublications(context.Background()); e != nil {
		t.Fatal(e)
	}
	if len(cp.pages) < 8 || cp.maxBody > 48<<10 {
		t.Fatalf("pages=%d largest response=%d", len(cp.pages), cp.maxBody)
	}
	if len(completions) != 1 || completions[0].Report.ProtectorsRead != 1 || completions[0].Report.ProtectorsAbsent != snapshotpublication.MaxCollectionProtectors-1 || !completions[0].Report.ManifestDeleted || completions[0].Report.RetainedSharedChunks != 1 {
		t.Fatalf("completions %+v", completions)
	}
}

func TestPublicationCollectionRefusesDiscontinuousPages(t *testing.T) {
	cases := map[string]func(i int, p *machines.PublicationCollectionPage){
		"offset gap":         func(i int, p *machines.PublicationCollectionPage) { p.Offset++ },
		"target changed":     func(i int, p *machines.PublicationCollectionPage) { p.Target.ManifestSHA256 = strings.Repeat("0", 64) },
		"attempt changed":    func(i int, p *machines.PublicationCollectionPage) { p.Attempt++ },
		"protector replaced": func(i int, p *machines.PublicationCollectionPage) { p.Protectors[0].ID = strings.Repeat("f", 32) },
		"protector dropped":  func(i int, p *machines.PublicationCollectionPage) { p.Protectors = p.Protectors[1:] },
		"progress on page": func(i int, p *machines.PublicationCollectionPage) {
			p.Progress = &snapshotpublication.CollectionProgress{}
		},
		"page reordered": func(i int, p *machines.PublicationCollectionPage) { p.Index = 2 },
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			inner := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}, deleteHook: func(string) error { t.Error("deleted from a tampered plan"); return nil }}
			cp := &fakeCollectionCP{t: t, tamper: func(i int, p *machines.PublicationCollectionPage) {
				if i == 1 {
					tamper(i, p)
				}
			}}
			c, a, b := collectionScaleFixture(t, cp, inner, inner, func(w http.ResponseWriter, r *http.Request) {
				t.Error("unexpected path", r.URL.Path)
				http.Error(w, "missing", 404)
			})
			collection := scaleCollection(a, append([]snapshotpublication.ManifestRef{b}, absentProtectors(300)...), false)
			cp.collection = &collection
			if e := c.ReconcilePublications(context.Background()); e == nil || !strings.Contains(e.Error(), "binding mismatch") {
				t.Fatal("tampered plan accepted", e)
			}
		})
	}
}

// A sweep larger than one run continues from durable progress across runs:
// every run is cut short, records how far it got, and the next hand-out
// resumes there. No key is deleted twice and no key is skipped.
func TestPublicationCollectionResumesAcrossRunsFromRecordedProgress(t *testing.T) {
	inner := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}}
	perRun := 0
	inner.deleteHook = func(string) error {
		if perRun == 0 {
			return errInjectedDelete
		}
		perRun--
		return nil
	}
	backend := listingCollectingBackend{inner}
	cp := &fakeCollectionCP{t: t}
	completed := 0
	c, a, b := collectionScaleFixture(t, cp, backend, inner, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/publications/collection-complete" {
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
			return
		}
		var in machines.PublicationCollectionResult
		if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(*cp.collection) || in.Report.DeletedChunks != 40 || in.Report.TargetChunks != 42 {
			t.Errorf("invalid completion %+v", in.Report)
			http.Error(w, "bad", 400)
			return
		}
		completed++
		now := time.Now().UTC()
		json.NewEncoder(w).Encode(map[string]any{"tombstone": machines.PublicationTombstone{PublicationID: in.PublicationID, OperationID: in.TombstoneOperationID, CollectedAt: &now}})
	})
	// A is the canceled upload's partial manifest-less debt here: sweep it.
	inner.mu.Lock()
	delete(inner.objects, "projects/project/publications/"+a.ID+"/manifest-v1.json")
	var orphans []string
	for i := 0; i < 39; i++ {
		key := fmt.Sprintf("projects/project/chunks/raw/%064x", i+1)
		inner.objects[key] = []byte("o")
		orphans = append(orphans, key)
	}
	inner.mu.Unlock()
	target := a
	target.ManifestSHA256 = ""
	collection := scaleCollection(target, []snapshotpublication.ManifestRef{b}, true)
	cp.collection = &collection
	runs := 0
	for completed == 0 {
		if runs++; runs > 20 {
			t.Fatal("never completed")
		}
		perRun = 7
		c.ReconcilePublications(context.Background())
	}
	if runs < 6 || cp.attempt != runs || cp.progress == nil {
		t.Fatalf("runs=%d attempts=%d progress=%+v", runs, cp.attempt, cp.progress)
	}
	seen := map[string]int{}
	for _, key := range inner.deletes {
		seen[key]++
	}
	for _, key := range append(orphans, "projects/project/chunks/raw/"+publicationHash([]byte("only-a"))) {
		if seen[key] != 1 {
			t.Fatalf("%s deleted %d times", key, seen[key])
		}
	}
	if len(seen) != 40 {
		t.Fatalf("deleted %d distinct keys", len(seen))
	}
}

// A refused progress report means the run is no longer authoritative (its
// attempt was superseded, its lease expired, or the plan changed): the node
// stops before deleting anything further, including the target manifest.
func TestPublicationCollectionStopsWhenProgressRefused(t *testing.T) {
	inner := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}}
	cp := &fakeCollectionCP{t: t, refuse: func(int) bool { return true }}
	c, a, b := collectionScaleFixture(t, cp, inner, inner, func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected path", r.URL.Path)
		http.Error(w, "missing", 404)
	})
	collection := scaleCollection(a, []snapshotpublication.ManifestRef{b}, false)
	cp.collection = &collection
	e := c.ReconcilePublications(context.Background())
	inner.mu.Lock()
	_, manifest := inner.objects["projects/project/publications/"+a.ID+"/manifest-v1.json"]
	deletes := len(inner.deletes)
	inner.mu.Unlock()
	if e == nil || !strings.Contains(e.Error(), "progress refused") || !manifest || deletes != 1 {
		t.Fatal("run continued after refused progress", e, manifest, deletes)
	}
}
