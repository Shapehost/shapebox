package cprecovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// countingMemory counts object opens per key and can delay or fail chosen keys.
type countingMemory struct {
	*memoryBackend
	mu    sync.Mutex
	opens map[string]int
	total atomic.Int64
	delay map[string]time.Duration
}

func (c *countingMemory) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	c.mu.Lock()
	if c.opens == nil {
		c.opens = map[string]int{}
	}
	c.opens[key]++
	d := c.delay[key]
	c.mu.Unlock()
	c.total.Add(1)
	if d > 0 {
		time.Sleep(d)
	}
	return c.memoryBackend.Open(ctx, key)
}

const verifyTestBackend = "lab-store"

var verifyTestKey = BackendKey{verifyTestBackend, strings.Repeat("a", 64)}

// publishSet publishes n publications. Every root disk is the same two chunks
// (shared, content-addressed), every data disk is unique to its publication.
// Even publications use the v2 format, odd ones v1.
func publishSet(t *testing.T, b snapshotpublication.Backend, n int) []ArtifactReference {
	t.Helper()
	return publishSetIn(t, b, n, "project", 0x1000)
}

// publishSetIn is publishSet in another project, with publication IDs from
// idBase.
func publishSetIn(t *testing.T, b snapshotpublication.Backend, n int, project string, idBase int) []ArtifactReference {
	t.Helper()
	root := append(bytes.Repeat([]byte("shared-root "), int(snapshotexport.ChunkBytes)/12+1)[:snapshotexport.ChunkBytes], []byte("shared tail")...)
	engine, err := snapshotpublication.New(b)
	if err != nil {
		t.Fatal(err)
	}
	refs := make([]ArtifactReference, n)
	for i := range refs {
		data := []byte(fmt.Sprintf("data disk of publication %d\n", i))
		spec := snapshotexport.SourceSpec{ProjectID: project, SnapshotID: fmt.Sprintf("%032x", i+1), SourceManifestSHA256: strings.Repeat("2", 64),
			Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: digest(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}}
		id := fmt.Sprintf("%032x", idBase+i)
		ref := ArtifactReference{PublicationID: id, ProjectID: project, SnapshotID: spec.SnapshotID, State: "released", BackendID: verifyTestBackend, BackendConfigSHA256: strings.Repeat("a", 64), BackendScope: "local", Source: spec}
		if i%2 == 0 {
			p, err := engine.PublishV2(context.Background(), spec, id, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			ref.ManifestVersion, ref.ManifestFormat, ref.ManifestSHA256 = snapshotexport.VersionV2, snapshotexport.FormatV2, p.ManifestSHA256
		} else {
			p, err := engine.Publish(context.Background(), spec, id, bytes.NewReader(root), bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			ref.ManifestVersion, ref.ManifestFormat, ref.ManifestSHA256 = snapshotexport.Version, snapshotexport.Format, p.ManifestSHA256
		}
		refs[i] = ref
	}
	return refs
}

func verifyOptions(t *testing.T, n int) ArtifactVerifyOptions {
	t.Helper()
	o, err := ArtifactVerifyConcurrency(n)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// Failures are reported in reference order whatever order the concurrent
// verifications finish in, with the same reasons as serial verification.
func TestVerifyArtifactsReportsInReferenceOrder(t *testing.T) {
	ctx := context.Background()
	mem := &memoryBackend{objects: map[string][]byte{}}
	refs := publishSet(t, mem, 9)
	// 1: missing manifest; 3: no backend; 4: pinned digest mismatch; 6: corrupt
	// data chunk; 7: missing data chunk. Early failures are made slow so later
	// ones finish first.
	backend := &countingMemory{memoryBackend: mem, delay: map[string]time.Duration{}}
	manifest := func(i int) string {
		return "projects/project/publications/" + refs[i].PublicationID + "/manifest-v1.json"
	}
	delete(mem.objects, manifest(1))
	refs[3].BackendID = "other-store"
	refs[4].ManifestSHA256 = strings.Repeat("f", 64)
	for k, v := range mem.objects {
		if strings.Contains(k, "/chunks/") && bytes.Contains(v, []byte("publication 6\n")) {
			mem.objects[k] = bytes.Replace(v, []byte("publication 6"), []byte("publication X"), 1)
		}
		if strings.Contains(k, "/chunks/") && bytes.Contains(v, []byte("publication 7\n")) {
			delete(mem.objects, k)
		}
	}
	backend.delay[manifest(1)] = 40 * time.Millisecond
	backend.delay[manifest(4)] = 20 * time.Millisecond
	set := ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}
	want := []ArtifactFail{{refs[1].PublicationID, "manifest or chunk missing"}, {refs[3].PublicationID, "backend identity not supplied"}, {refs[4].PublicationID, "manifest, chunk or disk digest mismatch or unavailable"},
		{refs[6].PublicationID, "manifest, chunk or disk digest mismatch or unavailable"}, {refs[7].PublicationID, "manifest or chunk missing"}}
	for _, n := range []int{1, 2, 4, 9, MaxArtifactVerifyPublications} {
		got, err := VerifyArtifactsWith(ctx, set, map[BackendKey]snapshotpublication.Backend{verifyTestKey: backend}, verifyOptions(t, n))
		if err != nil || got.References != 9 || got.Verified != 4 || fmt.Sprint(got.Failures) != fmt.Sprint(want) {
			t.Fatalf("concurrency %d: %+v %v", n, got, err)
		}
		if got.LogicalMiB != 4*((refs[0].Source.Root.Bytes+refs[0].Source.Data.Bytes)>>20) {
			t.Fatal("logical size", got.LogicalMiB)
		}
	}
}

// A shared chunk that is damaged fails every publication that references it,
// at every concurrency: a failed chunk is never cached as verified, and no
// chunk is skipped.
func TestVerifyArtifactsSharedChunkDamageFailsEveryReference(t *testing.T) {
	// v1-root: the 8 MiB raw root chunk (odd, v1 references); v2-root: its
	// gzip form (even, v2 references); tail: the short raw root chunk both
	// formats share.
	targets := map[string]struct {
		match func(key string, v []byte) bool
		fails []int
	}{
		"v1-root": {func(k string, v []byte) bool {
			return strings.Contains(k, "/chunks/raw/") && int64(len(v)) == snapshotexport.ChunkBytes
		}, []int{1, 3, 5, 7}},
		"v2-root": {func(k string, v []byte) bool { return strings.Contains(k, "/chunks/gzip/") }, []int{0, 2, 4, 6}},
		"tail": {func(k string, v []byte) bool {
			return strings.Contains(k, "/chunks/raw/") && string(v) == "shared tail"
		}, []int{0, 1, 2, 3, 4, 5, 6, 7}},
	}
	for name, target := range targets {
		for _, damage := range []string{"corrupt", "missing"} {
			for _, n := range []int{1, 2, 4, 8} {
				mem := &memoryBackend{objects: map[string][]byte{}}
				refs := publishSet(t, mem, 8)
				damaged := 0
				for k, v := range mem.objects {
					if target.match(k, v) {
						damaged++
						if damage == "missing" {
							delete(mem.objects, k)
						} else {
							v[len(v)/2] ^= 1
						}
					}
				}
				if damaged != 1 {
					t.Fatal("fixture", name, damaged)
				}
				got, err := VerifyArtifactsWith(context.Background(), ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}, map[BackendKey]snapshotpublication.Backend{verifyTestKey: mem}, verifyOptions(t, n))
				var ids []string
				for _, f := range got.Failures {
					ids = append(ids, f.PublicationID)
				}
				var want []string
				for _, i := range target.fails {
					want = append(want, refs[i].PublicationID)
				}
				if err != nil || got.Verified != 8-len(want) || fmt.Sprint(ids) != fmt.Sprint(want) {
					t.Fatalf("%s %s at %d: %+v %v", name, damage, n, got, err)
				}
			}
		}
	}
}

// Each distinct chunk is read once per run when publications share it, and
// every publication still verifies.
func TestVerifyArtifactsReadsSharedChunksOnce(t *testing.T) {
	mem := &memoryBackend{objects: map[string][]byte{}}
	refs := publishSet(t, mem, 8)
	backend := &countingMemory{memoryBackend: mem}
	got, err := VerifyArtifactsWith(context.Background(), ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}, map[BackendKey]snapshotpublication.Backend{verifyTestKey: backend}, verifyOptions(t, 4))
	if err != nil || got.Verified != 8 || len(got.Failures) != 0 {
		t.Fatal(got, err)
	}
	for key, n := range backend.opens {
		if n != 1 {
			t.Fatal("object read", n, "times:", key)
		}
	}
	if int(backend.total.Load()) != len(mem.objects) {
		t.Fatal("opens", backend.total.Load(), "objects", len(mem.objects))
	}
	// Serial verification reads every reference's chunks, as before.
	backend = &countingMemory{memoryBackend: mem}
	if got, err = VerifyArtifactsWith(context.Background(), ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}, map[BackendKey]snapshotpublication.Backend{verifyTestKey: backend}, verifyOptions(t, 1)); err != nil || got.Verified != 8 {
		t.Fatal(got, err)
	}
	if backend.total.Load() != 8*4 {
		t.Fatal("serial opens", backend.total.Load())
	}
}

// The same content on another backend identity is read and verified from
// that backend: a chunk verified on one store never stands in for another.
func TestVerifyArtifactsCacheIsPerBackend(t *testing.T) {
	good := &memoryBackend{objects: map[string][]byte{}}
	refs := publishSet(t, good, 2)
	bad := &memoryBackend{objects: map[string][]byte{}}
	for k, v := range good.objects {
		bad.objects[k] = bytes.Clone(v)
		if strings.Contains(k, "/chunks/") && !bytes.Contains(v, []byte("data disk")) {
			bad.objects[k][0] ^= 1
		}
	}
	other := BackendKey{"other-store", strings.Repeat("b", 64)}
	moved := refs[1]
	moved.PublicationID = strings.Repeat("9", 32)
	moved.BackendID, moved.BackendConfigSHA256 = other.ID, other.ConfigSHA256
	// The manifest for the moved reference lives under its new ID.
	for k, v := range good.objects {
		if strings.Contains(k, refs[1].PublicationID) {
			bad.objects[strings.Replace(k, refs[1].PublicationID, moved.PublicationID, 1)] = bytes.Clone(v)
		}
	}
	set := ArtifactSet{Version: 1, References: []ArtifactReference{refs[0], refs[1], moved}, Excluded: map[string]int{}}
	got, err := VerifyArtifactsWith(context.Background(), set, map[BackendKey]snapshotpublication.Backend{verifyTestKey: good, other: bad}, verifyOptions(t, 3))
	if err != nil || got.Verified != 2 || len(got.Failures) != 1 || got.Failures[0].PublicationID != moved.PublicationID {
		t.Fatalf("%+v %v", got, err)
	}
}

// cachedSerial verifies one reference at a time through the shared cache, so
// a later reference deterministically meets the entries of earlier ones.
var cachedSerial = ArtifactVerifyOptions{Publications: 1, CacheChunks: 16}

// A backend with the same ID but another configuration digest is another
// store: its damaged copy of a chunk verified on the first store is refused.
func TestVerifyArtifactsCacheScopeIncludesConfigDigest(t *testing.T) {
	good := &memoryBackend{objects: map[string][]byte{}}
	refs := publishSet(t, good, 2)
	bad := &memoryBackend{objects: map[string][]byte{}}
	for k, v := range good.objects {
		bad.objects[k] = bytes.Clone(v)
		if strings.Contains(k, "/chunks/") && !bytes.Contains(v, []byte("data disk")) {
			bad.objects[k][0] ^= 1
		}
	}
	other := BackendKey{verifyTestBackend, strings.Repeat("b", 64)}
	moved := refs[1]
	moved.PublicationID = strings.Repeat("9", 32)
	moved.BackendConfigSHA256 = other.ConfigSHA256
	for k, v := range good.objects {
		if strings.Contains(k, refs[1].PublicationID) {
			bad.objects[strings.Replace(k, refs[1].PublicationID, moved.PublicationID, 1)] = bytes.Clone(v)
		}
	}
	set := ArtifactSet{Version: 1, References: []ArtifactReference{refs[0], refs[1], moved}, Excluded: map[string]int{}}
	got, err := VerifyArtifactsWith(context.Background(), set, map[BackendKey]snapshotpublication.Backend{verifyTestKey: good, other: bad}, cachedSerial)
	if err != nil || got.Verified != 2 || len(got.Failures) != 1 || got.Failures[0].PublicationID != moved.PublicationID {
		t.Fatalf("%+v %v", got, err)
	}
}

// Object keys are per project: a chunk verified in one project never stands
// in for the same content missing from another project on the same backend.
func TestVerifyArtifactsCacheScopeIncludesProject(t *testing.T) {
	mem := &memoryBackend{objects: map[string][]byte{}}
	refs := append(publishSet(t, mem, 2), publishSetIn(t, mem, 2, "other", 0x2000)...)
	removed := 0
	for k, v := range mem.objects {
		if strings.HasPrefix(k, "projects/other/chunks/") && !bytes.Contains(v, []byte("data disk")) {
			delete(mem.objects, k)
			removed++
		}
	}
	if removed == 0 {
		t.Fatal("fixture has no shared chunk in the second project")
	}
	set := ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}
	got, err := VerifyArtifactsWith(context.Background(), set, map[BackendKey]snapshotpublication.Backend{verifyTestKey: mem}, cachedSerial)
	want := []ArtifactFail{{refs[2].PublicationID, "manifest or chunk missing"}, {refs[3].PublicationID, "manifest or chunk missing"}}
	if err != nil || got.Verified != 2 || fmt.Sprint(got.Failures) != fmt.Sprint(want) {
		t.Fatalf("%+v %v", got, err)
	}
}

// A deadline from the store ends the run at that reference: references after
// the one already handed to the worker are never started.
func TestVerifyArtifactsStopsAfterStoreDeadline(t *testing.T) {
	mem := &memoryBackend{objects: map[string][]byte{}}
	refs := publishSet(t, mem, 4)
	backend := &deadlineOn{countingMemory: countingMemory{memoryBackend: mem}, key: "projects/project/publications/" + refs[0].PublicationID + "/manifest-v1.json"}
	got, err := VerifyArtifactsWith(context.Background(), ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}, map[BackendKey]snapshotpublication.Backend{verifyTestKey: backend}, verifyOptions(t, 1))
	if !errors.Is(err, context.DeadlineExceeded) || got.Verified != 0 || len(got.Failures) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, r := range refs[2:] {
		if n := backend.opens["projects/project/publications/"+r.PublicationID+"/manifest-v1.json"]; n != 0 {
			t.Fatal("reference started after the deadline", r.PublicationID, n)
		}
	}
}

type deadlineOn struct {
	countingMemory
	key string
}

func (d *deadlineOn) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if key == d.key {
		return nil, context.DeadlineExceeded
	}
	return d.countingMemory.Open(ctx, key)
}

func TestVerifyArtifactsCancellation(t *testing.T) {
	mem := &memoryBackend{objects: map[string][]byte{}}
	refs := publishSet(t, mem, 6)
	ctx, cancel := context.WithCancel(context.Background())
	backend := &cancelAfter{memoryBackend: mem, cancel: cancel, after: 3}
	got, err := VerifyArtifactsWith(ctx, ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}, map[BackendKey]snapshotpublication.Backend{verifyTestKey: backend}, verifyOptions(t, 4))
	if !errors.Is(err, context.Canceled) || got.Verified == 6 {
		t.Fatalf("%+v %v", got, err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err = VerifyArtifactsWith(ctx, ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}, map[BackendKey]snapshotpublication.Backend{verifyTestKey: mem}, verifyOptions(t, 4)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// Every reference is in flight when the run is cancelled: the cancellation is
// returned as an error, never recorded as artifact failures.
func TestVerifyArtifactsCancellationWithEveryReferenceInFlight(t *testing.T) {
	mem := &memoryBackend{objects: map[string][]byte{}}
	refs := publishSet(t, mem, 4)
	ctx, cancel := context.WithCancel(context.Background())
	backend := &cancelWhenAllOpen{memoryBackend: mem, cancel: cancel, want: 4, gate: make(chan struct{})}
	got, err := VerifyArtifactsWith(ctx, ArtifactSet{Version: 1, References: refs, Excluded: map[string]int{}}, map[BackendKey]snapshotpublication.Backend{verifyTestKey: backend}, verifyOptions(t, 4))
	if !errors.Is(err, context.Canceled) || got.Verified != 0 || len(got.Failures) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

// cancelWhenAllOpen holds every Open until want of them have started, then
// cancels the run.
type cancelWhenAllOpen struct {
	*memoryBackend
	cancel func()
	want   int64
	n      atomic.Int64
	gate   chan struct{}
}

func (c *cancelWhenAllOpen) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if c.n.Add(1) == c.want {
		c.cancel()
		close(c.gate)
	}
	select {
	case <-c.gate:
	case <-time.After(10 * time.Second):
		return nil, errors.New("references were not verified concurrently")
	}
	return c.memoryBackend.Open(ctx, key)
}

type cancelAfter struct {
	*memoryBackend
	cancel func()
	after  int64
	n      atomic.Int64
}

func (c *cancelAfter) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if c.n.Add(1) == c.after {
		c.cancel()
	}
	return c.memoryBackend.Open(ctx, key)
}

func TestArtifactVerifyOptionBounds(t *testing.T) {
	for _, n := range []int{0, -1, MaxArtifactVerifyPublications + 1} {
		if _, err := ArtifactVerifyConcurrency(n); err == nil {
			t.Fatal("concurrency accepted", n)
		}
	}
	serial := verifyOptions(t, 1)
	if serial != (ArtifactVerifyOptions{Publications: 1}) || serial.StoreConnections() != 1 || serial.PayloadBoundBytes() != 16<<20 {
		t.Fatalf("serial options %+v", serial)
	}
	def := verifyOptions(t, DefaultArtifactVerifyConcurrency)
	if def.StoreConnections() != 12 || def.PayloadBoundBytes() != (4*3*3+16)*(8<<20) {
		t.Fatalf("default options %+v", def)
	}
	if max := verifyOptions(t, MaxArtifactVerifyPublications); max.StoreConnections() > 64 {
		t.Fatal("store connections above the store bound", max.StoreConnections())
	}
	set := ArtifactSet{Version: 1, References: []ArtifactReference{}, Excluded: map[string]int{}}
	for _, o := range []ArtifactVerifyOptions{{}, {Publications: 1, ReadAhead: -1}, {Publications: 1, ReadAhead: snapshotexport.MaxReadAhead + 1}, {Publications: 1, CacheChunks: snapshotexport.MaxCacheChunks + 1}} {
		if _, err := VerifyArtifactsWith(context.Background(), set, nil, o); err == nil {
			t.Fatalf("options accepted %+v", o)
		}
	}
}

// OPS-19: a successful rehearsal cannot vouch for the next restore. The
// backup files can still verify after an external shared object changes.
func TestVerifyArtifactsRechecksSharedChunkBetweenRuns(t *testing.T) {
	mem := &memoryBackend{objects: map[string][]byte{}}
	refs := publishSet(t, mem, 2) // one v2 and one v1 publication
	_, _, keys := sourceKeys(t)
	dir := sealedBackup(t, "https://original.example", keys, refs)
	backend := &countingMemory{memoryBackend: mem}
	stores := map[BackendKey]snapshotpublication.Backend{verifyTestKey: backend}
	options := verifyOptions(t, DefaultArtifactVerifyConcurrency)
	var tail string
	for key, data := range mem.objects {
		if strings.Contains(key, "/chunks/raw/") && string(data) == "shared tail" {
			tail = key
		}
	}
	if tail == "" {
		t.Fatal("shared chunk missing from fixture")
	}
	var pin string
	check := func(reason string) {
		t.Helper()
		backup, err := VerifyBackup(dir)
		if err != nil {
			t.Fatal(err)
		}
		if pin == "" {
			pin = backup.ManifestSHA256
		}
		if backup.ManifestSHA256 != pin {
			t.Fatal("backup changed between checks")
		}
		before := backend.opens[tail]
		got, err := VerifyArtifactsWith(t.Context(), backup.Artifacts, stores, options)
		if err != nil || got.References != len(refs) || backend.opens[tail] <= before {
			t.Fatalf("shared chunk recheck: opens=%d result=%+v err=%v", backend.opens[tail]-before, got, err)
		}
		if reason == "" {
			if got.Verified != len(refs) || len(got.Failures) != 0 {
				t.Fatalf("intact shared chunk: %+v", got)
			}
			return
		}
		if got.Verified != 0 || got.LogicalMiB != 0 || len(got.Failures) != len(refs) {
			t.Fatalf("damaged shared chunk: %+v", got)
		}
		for i, ref := range refs {
			if got.Failures[i] != (ArtifactFail{ref.PublicationID, reason}) {
				t.Fatalf("publication %d: %+v", i, got.Failures[i])
			}
		}
	}
	check("")
	original := mem.objects[tail]
	mem.objects[tail] = []byte("shared fail") // same length, different digest
	check("manifest, chunk or disk digest mismatch or unavailable")
	delete(mem.objects, tail)
	check("manifest or chunk missing")
	mem.objects[tail] = original
	check("")
}
