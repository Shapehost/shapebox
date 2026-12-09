//go:build integration

package snapshotstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Large synthetic inventories, bounded to fit a shared test VM: thousands of
// small objects, never 8 MiB chunk bodies. Collection reads manifests and
// lists and deletes keys; it never reads chunk bodies.

// putAll writes objects concurrently under this run's prefix.
func (c contractEnv) putAll(t *testing.T, objects map[string][]byte) {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failure error
	work := make(chan string)
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for key := range work {
				if _, e := c.raw.PutObject(context.Background(), &s3.PutObjectInput{Bucket: aws.String(c.bucket), Key: aws.String(c.root + key), Body: bytes.NewReader(objects[key])}); e != nil {
					mu.Lock()
					failure = e
					mu.Unlock()
				}
			}
		}()
	}
	for key := range objects {
		work <- key
	}
	close(work)
	wg.Wait()
	if failure != nil {
		t.Fatal(failure)
	}
}

// syntheticManifest returns a canonical v1 manifest whose root disk is one raw
// extent per digest (the last one byte long) and whose data disk is one
// one-byte raw extent.
func syntheticManifest(t *testing.T, id, snapshot string, root []string, data string) (string, []byte, snapshotpublication.ManifestRef) {
	t.Helper()
	rootBytes := int64(len(root)-1)*snapshotexport.ChunkBytes + 1
	spec := snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: snapshot, SourceManifestSHA256: strings.Repeat("2", 64), Root: snapshotexport.DiskSpec{Bytes: rootBytes, SHA256: strings.Repeat("3", 64)}, Data: snapshotexport.DiskSpec{Bytes: 1, SHA256: strings.Repeat("4", 64)}}
	m := snapshotexport.Manifest{Version: snapshotexport.Version, Format: snapshotexport.Format, ChunkBytes: snapshotexport.ChunkBytes, ProjectID: "project", SnapshotID: snapshot, SourceManifestSHA256: spec.SourceManifestSHA256}
	m.Root = snapshotexport.Disk{Bytes: rootBytes, SHA256: spec.Root.SHA256}
	for i, d := range root {
		length := snapshotexport.ChunkBytes
		if i == len(root)-1 {
			length = 1
		}
		m.Root.Extents = append(m.Root.Extents, snapshotexport.Extent{Role: "root", Offset: int64(i) * snapshotexport.ChunkBytes, Length: length, Encoding: "raw", SHA256: d})
	}
	m.Data = snapshotexport.Disk{Bytes: 1, SHA256: spec.Data.SHA256, Extents: []snapshotexport.Extent{{Role: "data", Length: 1, Encoding: "raw", SHA256: data}}}
	raw, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return "projects/project/publications/" + id + "/manifest-v1.json", raw, snapshotpublication.ManifestRef{ID: id, Version: 1, Source: spec, ManifestSHA256: hash(raw)}
}

func chunk(d string) string { return "projects/project/chunks/raw/" + d }

// progressStore imitates the control plane's durable progress for one plan.
type progressStore struct {
	t        *testing.T
	sweep    bool
	accepted snapshotpublication.CollectionProgress
	reports  int
}

func (p *progressStore) checkpoint(next snapshotpublication.CollectionProgress) error {
	p.reports++
	old := p.accepted
	if old == (snapshotpublication.CollectionProgress{}) {
		old.Sweep = p.sweep
	}
	if !next.ValidFor(p.sweep, "project") || !next.Follows(old) {
		p.t.Fatalf("control plane would refuse %+v after %+v", next, old)
	}
	p.accepted = next
	return nil
}

// countingStore counts deletions and cuts a run short after a budget.
type countingStore struct {
	*Store
	mu      sync.Mutex
	deleted map[string]int
	budget  int
	cancel  context.CancelFunc
}

func (c *countingStore) Delete(ctx context.Context, key string) error {
	c.mu.Lock()
	if c.budget == 0 {
		c.mu.Unlock()
		c.cancel()
		return context.Canceled
	}
	c.budget--
	c.mu.Unlock()
	if e := c.Store.Delete(ctx, key); e != nil {
		return e
	}
	c.mu.Lock()
	c.deleted[key]++
	c.mu.Unlock()
	return nil
}

// An ordinary collection of a large target spans many bounded runs; each run
// resumes from recorded progress and no key is deleted twice or skipped.
func TestContractResumableCollectionOfLargeTargetOnRealS3(t *testing.T) {
	env := contract(t)
	engine, e := snapshotpublication.New(env.store)
	if e != nil {
		t.Fatal(e)
	}
	objects := map[string][]byte{}
	var root, shared []string
	for i := 0; i < 1500; i++ {
		d := fmt.Sprintf("a%063x", i)
		root = append(root, d)
		objects[chunk(d)] = []byte("c")
		if i%15 == 0 {
			shared = append(shared, d)
		}
	}
	targetKey, targetRaw, target := syntheticManifest(t, strings.Repeat("a", 32), strings.Repeat("5", 32), root, fmt.Sprintf("b%063x", 1))
	protectorKey, protectorRaw, protector := syntheticManifest(t, strings.Repeat("b", 32), strings.Repeat("6", 32), shared, fmt.Sprintf("b%063x", 2))
	objects[targetKey], objects[protectorKey] = targetRaw, protectorRaw
	objects[chunk(fmt.Sprintf("b%063x", 1))], objects[chunk(fmt.Sprintf("b%063x", 2))] = []byte("c"), []byte("c")
	env.putAll(t, objects)
	plan := snapshotpublication.CollectionPlan{Target: target, Protectors: []snapshotpublication.ManifestRef{protector}}
	cp := &progressStore{t: t}
	store := &countingStore{Store: env.store, deleted: map[string]int{}}
	var report snapshotpublication.CollectionReport
	runs := 0
	for {
		if runs++; runs > 40 {
			t.Fatal("never converged")
		}
		ctx, cancel := context.WithCancel(context.Background())
		store.budget, store.cancel = 97, cancel
		report, e = engine.CollectRun(ctx, store, plan, snapshotpublication.CollectionRun{From: cp.accepted, Checkpoint: cp.checkpoint, CheckpointEvery: 40})
		cancel()
		if e == nil {
			break
		}
		if errors.Is(e, snapshotpublication.ErrRetained) {
			t.Fatal(e)
		}
	}
	if runs < 10 || report.TargetChunks != 1501 || report.RetainedSharedChunks != 100 || report.DeletedChunks != 1401 || !report.ManifestDeleted || !report.ManifestAbsenceChecked {
		t.Fatalf("runs=%d report=%+v", runs, report)
	}
	for key, n := range store.deleted {
		if n != 1 {
			t.Fatalf("%s deleted %d times", key, n)
		}
	}
	left := map[string]bool{}
	for _, key := range env.list(t, env.root) {
		left[key] = true
	}
	if len(left) != 102 || !left[protectorKey] || left[targetKey] {
		t.Fatalf("%d keys left", len(left))
	}
	for _, d := range shared {
		if !left[chunk(d)] {
			t.Fatal("shared chunk deleted", d)
		}
	}
}

// A sweep of a project with more manifests than the former 2,048 bound and
// more chunk keys than one listing page completes over several cut-short runs
// and still honors every manifest present.
func TestContractResumableSweepBeyondFormerBoundsOnRealS3(t *testing.T) {
	env := contract(t)
	engine, e := snapshotpublication.New(env.store)
	if e != nil {
		t.Fatal(e)
	}
	const manifests, orphans = 2100, 1400
	objects := map[string][]byte{}
	protected := map[string]bool{}
	for i := 0; i < manifests; i++ {
		d := fmt.Sprintf("c%063x", i)
		key, raw, _ := syntheticManifest(t, fmt.Sprintf("e%031x", i), strings.Repeat("7", 32), []string{d}, d)
		objects[key], objects[chunk(d)] = raw, []byte("c")
		protected[chunk(d)] = true
	}
	deletable := map[string]bool{}
	for i := 0; i < orphans; i++ {
		// Orphans interleave with protected keys in listing order.
		key := chunk(fmt.Sprintf("c%063x", manifests+i))
		if i%4 == 0 {
			key = "projects/project/chunks/gzip/" + fmt.Sprintf("c%063x", manifests+i)
		}
		objects[key] = []byte("o")
		deletable[key] = true
	}
	// Never deleted: an unknown key shape under the chunk prefix.
	objects["projects/project/chunks/raw/notes"] = []byte("x")
	env.putAll(t, objects)
	target := snapshotpublication.ManifestRef{ID: strings.Repeat("d", 32), Version: 1, Source: contractSource(strings.Repeat("8", 32), []byte("r"), []byte("d"))}
	plan := snapshotpublication.CollectionPlan{Target: target, Sweep: true}
	cp := &progressStore{t: t, sweep: true}
	store := &countingStore{Store: env.store, deleted: map[string]int{}}
	var report snapshotpublication.CollectionReport
	runs := 0
	for {
		if runs++; runs > 60 {
			t.Fatal("never converged")
		}
		ctx, cancel := context.WithCancel(context.Background())
		store.budget, store.cancel = 211, cancel
		// Runs are also cut short while marking: no run reads every manifest.
		marking := 0
		checkpoint := func(p snapshotpublication.CollectionProgress) error {
			err := cp.checkpoint(p)
			if p.Window != nil && !p.Window.MarksComplete {
				if marking++; marking == 20 {
					cancel()
				}
			}
			return err
		}
		report, e = engine.CollectRun(ctx, store, plan, snapshotpublication.CollectionRun{From: cp.accepted, Checkpoint: checkpoint, CheckpointEvery: 400, SweepWindow: 2500})
		cancel()
		if e == nil {
			break
		}
		if errors.Is(e, snapshotpublication.ErrRetained) {
			t.Fatal(e)
		}
	}
	if runs < 5 || report.ForeignManifests != manifests || report.DeletedChunks != orphans || report.TargetChunks != manifests+orphans || !report.ManifestAbsentBefore {
		t.Fatalf("runs=%d report=%+v", runs, report)
	}
	for key, n := range store.deleted {
		if n != 1 || !deletable[key] {
			t.Fatalf("%s deleted %d times (deletable %v)", key, n, deletable[key])
		}
	}
	left := map[string]bool{}
	for _, key := range env.list(t, env.root+"projects/project/chunks/") {
		left[key] = true
	}
	for key := range protected {
		if !left[key] {
			t.Fatal("protected chunk deleted", key)
		}
	}
	if len(left) != manifests+1 || !left["projects/project/chunks/raw/notes"] {
		t.Fatalf("%d chunk keys left", len(left))
	}
}
