package snapshotexport

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// multiFixture builds two disks of several chunks: random (raw), text (gzip
// in v2), zero, and a short last chunk.
func multiFixture() (SourceSpec, []byte, []byte) {
	fill := func(chunks []string, tail int) []byte {
		var out []byte
		r := rand.New(rand.NewSource(int64(len(chunks)*31 + tail)))
		for i, kind := range chunks {
			b := make([]byte, ChunkBytes)
			switch kind {
			case "random":
				r.Read(b)
			case "text":
				copy(b, bytes.Repeat([]byte(fmt.Sprintf("line %d of a log-like chunk\n", i)), int(ChunkBytes)/24+1))
			}
			out = append(out, b...)
		}
		tailBytes := make([]byte, tail)
		r.Read(tailBytes)
		return append(out, tailBytes...)
	}
	root := fill([]string{"random", "text", "zero", "random", "text"}, 4099)
	data := fill([]string{"zero", "text"}, 17)
	return SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64), Root: DiskSpec{int64(len(root)), byteDigest(root)}, Data: DiskSpec{int64(len(data)), byteDigest(data)}}, root, data
}

type v1Fixture struct {
	m          Manifest
	root, data []byte
	objects    map[string][]byte
}

var fixtures struct {
	sync.Mutex
	v1 *v1Fixture
	v2 *v2Fixture
}

// newV1Fixture returns a private copy of the shared fixture (objects and
// manifest may be changed by the caller).
func newV1Fixture(t *testing.T) v1Fixture {
	t.Helper()
	fixtures.Lock()
	defer fixtures.Unlock()
	if fixtures.v1 == nil {
		f := buildV1Fixture(t)
		fixtures.v1 = &f
	}
	f := *fixtures.v1
	f.m.Root.Extents, f.m.Data.Extents = slices.Clone(f.m.Root.Extents), slices.Clone(f.m.Data.Extents)
	f.objects = cloneObjects(f.objects)
	return f
}
func cloneObjects(in map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		out[k] = bytes.Clone(v)
	}
	return out
}
func buildV1Fixture(t *testing.T) v1Fixture {
	t.Helper()
	spec, root, data := multiFixture()
	f := v1Fixture{root: root, data: data, objects: map[string][]byte{}}
	var e error
	f.m, e = Scan(context.Background(), spec, bytes.NewReader(root), bytes.NewReader(data), func(_ context.Context, c Chunk, b []byte) error {
		f.objects[c.Extent.SHA256] = bytes.Clone(b)
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return f
}

type v2Fixture struct {
	m          ManifestV2
	root, data []byte
	objects    map[string][]byte // by stored digest
}

func newV2Fixture(t *testing.T) v2Fixture {
	t.Helper()
	if runtime.Version() != "go1.27.3" {
		t.Skip("pinned encoder needs go1.27.3")
	}
	fixtures.Lock()
	defer fixtures.Unlock()
	if fixtures.v2 == nil {
		f := buildV2Fixture(t)
		fixtures.v2 = &f
	}
	f := *fixtures.v2
	f.m.Root.Extents, f.m.Data.Extents = slices.Clone(f.m.Root.Extents), slices.Clone(f.m.Data.Extents)
	f.objects = cloneObjects(f.objects)
	return f
}
func buildV2Fixture(t *testing.T) v2Fixture {
	t.Helper()
	spec, root, data := multiFixture()
	f := v2Fixture{root: root, data: data, objects: map[string][]byte{}}
	var e error
	f.m, e = ScanV2(context.Background(), EncoderProfileV2, spec, bytes.NewReader(root), bytes.NewReader(data), func(_ context.Context, c ChunkV2, b []byte) error {
		f.objects[c.Extent.StoredSHA256] = bytes.Clone(b)
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	encodings := map[string]int{}
	for _, d := range []DiskV2{f.m.Root, f.m.Data} {
		for _, x := range d.Extents {
			encodings[x.Encoding]++
		}
	}
	if encodings["raw"] == 0 || encodings["gzip"] == 0 || encodings["zero"] == 0 {
		t.Fatal("fixture must cover raw, gzip and zero extents", encodings)
	}
	return f
}

// counted wraps a fetch and counts calls per key.
type counted struct {
	mu    sync.Mutex
	calls map[string]int
	total atomic.Int64
}

func (c *counted) add(key string) {
	c.mu.Lock()
	if c.calls == nil {
		c.calls = map[string]int{}
	}
	c.calls[key]++
	c.mu.Unlock()
	c.total.Add(1)
}

func (f v1Fixture) fetch(c *counted) FetchRaw {
	return func(_ context.Context, ch Chunk) (io.ReadCloser, error) {
		if c != nil {
			c.add(ch.Extent.SHA256)
		}
		b, ok := f.objects[ch.Extent.SHA256]
		if !ok {
			return nil, errors.New("missing object")
		}
		return io.NopCloser(bytes.NewReader(b)), nil
	}
}
func (f v2Fixture) fetch(c *counted) FetchV2 {
	return func(_ context.Context, ch ChunkV2) (io.ReadCloser, error) {
		if c != nil {
			c.add(ch.Extent.StoredSHA256)
		}
		b, ok := f.objects[ch.Extent.StoredSHA256]
		if !ok {
			return nil, errors.New("missing object")
		}
		return io.NopCloser(bytes.NewReader(b)), nil
	}
}

func nonZero(m Manifest) (n int) {
	for _, d := range []Disk{m.Root, m.Data} {
		for _, x := range d.Extents {
			if x.Encoding != "zero" {
				n++
			}
		}
	}
	return n
}

func optionMatrix(t *testing.T) map[string]func() Options {
	return map[string]func() Options{
		"serial":        func() Options { return Options{} },
		"readahead-1":   func() Options { return Options{ReadAhead: 1} },
		"readahead-max": func() Options { return Options{ReadAhead: MaxReadAhead} },
		"cache": func() Options {
			c, e := NewChunkCache(4)
			if e != nil {
				t.Fatal(e)
			}
			return Options{ReadAhead: 2, Cache: c, Scope: "store-a"}
		},
	}
}

func TestReconstructWithOptionsWritesExactBytes(t *testing.T) {
	v1, v2 := newV1Fixture(t), newV2Fixture(t)
	for name, opts := range optionMatrix(t) {
		t.Run(name, func(t *testing.T) {
			for version, run := range map[string]func(root, data io.WriterAt, c *counted) error{
				"v1": func(root, data io.WriterAt, c *counted) error {
					return ReconstructWith(context.Background(), v1.m, root, data, v1.fetch(c), opts())
				},
				"v2": func(root, data io.WriterAt, c *counted) error {
					return ReconstructV2With(context.Background(), v2.m, root, data, v2.fetch(c), opts())
				},
			} {
				root, data := memoryOutput(make([]byte, len(v1.root))), memoryOutput(make([]byte, len(v1.data)))
				c := &counted{}
				if e := run(root, data, c); e != nil {
					t.Fatal(version, e)
				}
				if !bytes.Equal(root, v1.root) || !bytes.Equal(data, v1.data) {
					t.Fatal(version, "reconstructed bytes differ")
				}
				// Without a cache every non-zero chunk is fetched; zero chunks
				// never are. A cache may serve the chunk the root and data disks
				// share (whether it is still cached depends on completion order).
				got, want := int(c.total.Load()), nonZero(v1.m)
				if (opts().Cache == nil && got != want) || got < len(c.calls) || got > want {
					t.Fatal(version, "fetches", got, "want", want, "distinct", len(c.calls))
				}
			}
		})
	}
}

// Each damaged chunk in turn must be refused under every option set,
// including read-ahead, where a skipped or misordered chunk would otherwise
// go unnoticed.
func TestReconstructWithRefusesEveryDamagedChunk(t *testing.T) {
	for name, opts := range optionMatrix(t) {
		t.Run(name, func(t *testing.T) {
			v1 := newV1Fixture(t)
			for _, d := range []Disk{v1.m.Root, v1.m.Data} {
				for i, x := range d.Extents {
					if x.Encoding == "zero" {
						continue
					}
					for _, damage := range []string{"flip", "missing", "short", "extra"} {
						f := newV1Fixture(t)
						switch damage {
						case "flip":
							f.objects[x.SHA256][len(f.objects[x.SHA256])/2] ^= 1
						case "missing":
							delete(f.objects, x.SHA256)
						case "short":
							f.objects[x.SHA256] = f.objects[x.SHA256][1:]
						case "extra":
							f.objects[x.SHA256] = append(f.objects[x.SHA256], 0)
						}
						e := ReconstructWith(context.Background(), f.m, memoryOutput(make([]byte, len(f.root))), memoryOutput(make([]byte, len(f.data))), f.fetch(nil), opts())
						if e == nil {
							t.Fatal("accepted", damage, x.Role, i)
						}
					}
				}
			}
			v2 := newV2Fixture(t)
			for _, d := range []DiskV2{v2.m.Root, v2.m.Data} {
				for i, x := range d.Extents {
					if x.Encoding == "zero" {
						continue
					}
					f := newV2Fixture(t)
					f.objects[x.StoredSHA256][len(f.objects[x.StoredSHA256])/2] ^= 1
					if e := ReconstructV2With(context.Background(), f.m, memoryOutput(make([]byte, len(f.root))), memoryOutput(make([]byte, len(f.data))), f.fetch(nil), opts()); e == nil {
						t.Fatal("v2 accepted corrupt", x.Encoding, x.Role, i)
					}
				}
			}
		})
	}
}

// A chunk whose bytes do not match its own digest is refused even when the
// full-disk digest is rewritten to match those bytes: the per-chunk check is
// not implied by the disk check.
func TestReconstructWithChecksChunkDigestIndependently(t *testing.T) {
	for name, opts := range optionMatrix(t) {
		t.Run(name, func(t *testing.T) {
			f := newV1Fixture(t)
			x := f.m.Root.Extents[3]
			changed := bytes.Clone(f.objects[x.SHA256])
			changed[5] ^= 1
			f.objects[x.SHA256] = changed
			root := bytes.Clone(f.root)
			copy(root[x.Offset:], changed)
			f.m.Root.SHA256 = byteDigest(root)
			if e := ReconstructWith(context.Background(), f.m, memoryOutput(make([]byte, len(root))), memoryOutput(make([]byte, len(f.data))), f.fetch(nil), opts()); !errors.Is(e, ErrIntegrity) {
				t.Fatal("chunk digest not checked", e)
			}
		})
	}
}

// For gzip extents the stored (encoded) digest is checked even when the object
// decodes to the right logical bytes: a different encoding of the same data
// is not the published object.
func TestReconstructV2ChecksStoredDigestOfEquivalentEncoding(t *testing.T) {
	for name, opts := range optionMatrix(t) {
		t.Run(name, func(t *testing.T) {
			f := newV2Fixture(t)
			var x ExtentV2
			for _, e := range f.m.Root.Extents {
				if e.Encoding == "gzip" {
					x = e
					break
				}
			}
			logical := f.root[x.Offset : x.Offset+x.Length]
			alternative := sameLengthEncoding(t, logical, int(x.StoredBytes))
			if bytes.Equal(alternative, f.objects[x.StoredSHA256]) {
				t.Fatal("alternative encoding equals the published object")
			}
			f.objects[x.StoredSHA256] = alternative
			if e := ReconstructV2With(context.Background(), f.m, memoryOutput(make([]byte, len(f.root))), memoryOutput(make([]byte, len(f.data))), f.fetch(nil), opts()); !errors.Is(e, ErrIntegrity) {
				t.Fatal("stored digest not checked", e)
			}
		})
	}
}

// sameLengthEncoding returns a valid gzip encoding of logical with exactly n
// bytes that differs from the pinned encoder's output, by varying the header
// comment and level.
func sameLengthEncoding(t *testing.T, logical []byte, n int) []byte {
	t.Helper()
	for _, level := range []int{gzip.BestSpeed, 2, 3, 4, 5, 6, 7, 8, gzip.BestCompression} {
		var plain bytes.Buffer
		z, _ := gzip.NewWriterLevel(&plain, level)
		z.Write(logical)
		z.Close()
		// A header comment adds len(comment)+1 bytes.
		pad := n - plain.Len() - 1
		if pad < 1 {
			continue
		}
		var out bytes.Buffer
		z, _ = gzip.NewWriterLevel(&out, level)
		z.Comment = strings.Repeat("c", pad)
		z.Write(logical)
		z.Close()
		if out.Len() == n {
			return out.Bytes()
		}
	}
	t.Fatal("no same-length alternative encoding")
	return nil
}

// With read-ahead, later chunks are fetched while earlier ones are still in
// flight. The reported error is still the first failing chunk in manifest
// order, whatever finishes first.
func TestReconstructWithReportsFirstFailureInOrder(t *testing.T) {
	f := newV1Fixture(t)
	first, later := errors.New("first in order"), errors.New("later in order")
	slowKey, fastKey := f.m.Root.Extents[0].SHA256, f.m.Root.Extents[3].SHA256
	fetch := func(ctx context.Context, c Chunk) (io.ReadCloser, error) {
		switch c.Extent.SHA256 {
		case slowKey:
			time.Sleep(50 * time.Millisecond)
			return nil, first
		case fastKey:
			return nil, later
		}
		return f.fetch(nil)(ctx, c)
	}
	for range 20 {
		if e := ReconstructWith(context.Background(), f.m, discardOutput{}, discardOutput{}, fetch, Options{ReadAhead: MaxReadAhead}); !errors.Is(e, first) {
			t.Fatal("reported", e)
		}
	}
}

type discardOutput struct{}

func (discardOutput) WriteAt(b []byte, _ int64) (int, error) { return len(b), nil }

// No goroutine outlives a reconstruction, on success, failure or cancellation.
func TestReconstructWithLeavesNoGoroutines(t *testing.T) {
	f := newV1Fixture(t)
	before := runtime.NumGoroutine()
	for i := range 30 {
		ctx, cancel := context.WithCancel(context.Background())
		fetch := f.fetch(nil)
		if i%3 == 1 {
			fetch = func(context.Context, Chunk) (io.ReadCloser, error) { return nil, errors.New("down") }
		}
		if i%3 == 2 {
			fetch = func(ctx context.Context, c Chunk) (io.ReadCloser, error) {
				cancel()
				<-ctx.Done()
				return nil, ctx.Err()
			}
		}
		ReconstructWith(ctx, f.m, discardOutput{}, discardOutput{}, fetch, Options{ReadAhead: 3})
		cancel()
	}
	time.Sleep(10 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before {
		t.Fatal("goroutines leaked", before, after)
	}
}

func TestReconstructWithCancellation(t *testing.T) {
	f := newV1Fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	fetch := func(ctx context.Context, c Chunk) (io.ReadCloser, error) {
		cancel()
		return f.fetch(nil)(ctx, c)
	}
	if e := ReconstructWith(ctx, f.m, discardOutput{}, discardOutput{}, fetch, Options{ReadAhead: 2}); !errors.Is(e, context.Canceled) {
		t.Fatal("lost cancellation", e)
	}
}

func TestOptionsAndCacheBounds(t *testing.T) {
	f := newV1Fixture(t)
	cache, e := NewChunkCache(1)
	if e != nil || cache == nil {
		t.Fatal(e)
	}
	for _, o := range []Options{{ReadAhead: -1}, {ReadAhead: MaxReadAhead + 1}, {Cache: cache}, {Scope: "store"}} {
		if e := ReconstructWith(context.Background(), f.m, discardOutput{}, discardOutput{}, f.fetch(nil), o); !errors.Is(e, ErrInvalid) {
			t.Fatal("accepted options", o, e)
		}
	}
	if c, e := NewChunkCache(0); c != nil || e != nil {
		t.Fatal("zero capacity", c, e)
	}
	for _, n := range []int{-1, MaxCacheChunks + 1} {
		if _, e := NewChunkCache(n); !errors.Is(e, ErrInvalid) {
			t.Fatal("capacity accepted", n)
		}
	}
	if c, e := NewChunkCache(MaxCacheChunks); c == nil || e != nil {
		t.Fatal("max capacity refused", e)
	}
}

// Reconstructions sharing a cache fetch each distinct chunk once; every one
// still produces the exact bytes.
func TestChunkCacheSharesVerifiedChunks(t *testing.T) {
	for _, version := range []string{"v1", "v2"} {
		t.Run(version, func(t *testing.T) {
			v1 := newV1Fixture(t)
			v2 := newV2Fixture(t)
			cache, _ := NewChunkCache(MaxCacheChunks)
			c := &counted{}
			var wg sync.WaitGroup
			errs := make([]error, 6)
			outputs := make([][2]memoryOutput, 6)
			for i := range errs {
				outputs[i] = [2]memoryOutput{make([]byte, len(v1.root)), make([]byte, len(v1.data))}
				wg.Add(1)
				go func() {
					defer wg.Done()
					o := Options{ReadAhead: i % 3, Cache: cache, Scope: "store-a"}
					if version == "v1" {
						errs[i] = ReconstructWith(context.Background(), v1.m, outputs[i][0], outputs[i][1], v1.fetch(c), o)
					} else {
						errs[i] = ReconstructV2With(context.Background(), v2.m, outputs[i][0], outputs[i][1], v2.fetch(c), o)
					}
				}()
			}
			wg.Wait()
			for i, e := range errs {
				if e != nil || !bytes.Equal(outputs[i][0], v1.root) || !bytes.Equal(outputs[i][1], v1.data) {
					t.Fatal(i, e)
				}
			}
			for key, n := range c.calls {
				if n != 1 {
					t.Fatal("chunk fetched", n, "times", key[:8])
				}
			}
			// The fixture's root and data disks share one chunk.
			if int(c.total.Load()) != nonZero(v1.m)-1 {
				t.Fatal("fetches", c.total.Load())
			}
		})
	}
}

// A cached chunk is never used for another scope (backend or project), and a
// failed fetch is never shared: a later reconstruction fetches and checks the
// chunk itself.
func TestChunkCacheScopeAndFailureIsolation(t *testing.T) {
	f := newV1Fixture(t)
	cache, _ := NewChunkCache(MaxCacheChunks)
	c := &counted{}
	if e := ReconstructWith(context.Background(), f.m, discardOutput{}, discardOutput{}, f.fetch(c), Options{Cache: cache, Scope: "store-a"}); e != nil {
		t.Fatal(e)
	}
	other := newV1Fixture(t)
	x := other.m.Root.Extents[0]
	other.objects[x.SHA256][0] ^= 1
	if e := ReconstructWith(context.Background(), other.m, discardOutput{}, discardOutput{}, other.fetch(nil), Options{Cache: cache, Scope: "store-b"}); !errors.Is(e, ErrIntegrity) {
		t.Fatal("another scope used the cached chunk", e)
	}
	// Corrupt object: the failure is not cached, so a good copy elsewhere
	// still verifies, and the corrupt one is refused every time.
	cache, _ = NewChunkCache(MaxCacheChunks)
	for range 2 {
		if e := ReconstructWith(context.Background(), other.m, discardOutput{}, discardOutput{}, other.fetch(nil), Options{Cache: cache, Scope: "store-a"}); !errors.Is(e, ErrIntegrity) {
			t.Fatal("corrupt chunk accepted", e)
		}
	}
	if e := ReconstructWith(context.Background(), f.m, discardOutput{}, discardOutput{}, f.fetch(nil), Options{Cache: cache, Scope: "store-a"}); e != nil {
		t.Fatal("good chunk refused after a failure", e)
	}
	// Concurrent waiters on a failing owner each fetch for themselves.
	cache, _ = NewChunkCache(MaxCacheChunks)
	var calls atomic.Int64
	gate := make(chan struct{})
	fetch := func(ctx context.Context, ch Chunk) (io.ReadCloser, error) {
		if ch.Extent.SHA256 == x.SHA256 && calls.Add(1) == 1 {
			<-gate
			return nil, errors.New("transient")
		}
		return f.fetch(nil)(ctx, ch)
	}
	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = ReconstructWith(context.Background(), f.m, discardOutput{}, discardOutput{}, fetch, Options{Cache: cache, Scope: "store-a"})
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(gate)
	wg.Wait()
	failed := 0
	for _, e := range errs {
		if e != nil {
			failed++
		}
	}
	if failed != 1 || calls.Load() < 2 {
		t.Fatal("failure shared or swallowed", errs, calls.Load())
	}
}

// A chunk key covers every extent field: the same object digest with another
// logical digest or length is a different entry.
func TestChunkCacheKeyCoversExtent(t *testing.T) {
	f := newV2Fixture(t)
	cache, _ := NewChunkCache(MaxCacheChunks)
	if e := ReconstructV2With(context.Background(), f.m, discardOutput{}, discardOutput{}, f.fetch(nil), Options{Cache: cache, Scope: "s"}); e != nil {
		t.Fatal(e)
	}
	bad := newV2Fixture(t)
	for i, x := range bad.m.Root.Extents {
		if x.Encoding == "gzip" {
			// Claim another logical digest for the same stored object.
			bad.m.Root.Extents[i].SHA256 = strings.Repeat("e", 64)
			break
		}
	}
	if e := ReconstructV2With(context.Background(), bad.m, discardOutput{}, discardOutput{}, bad.fetch(nil), Options{Cache: cache, Scope: "s"}); !errors.Is(e, ErrIntegrity) {
		t.Fatal("cache entry reused for a different extent", e)
	}
}

// Eviction keeps the cache bounded; an evicted chunk is fetched again.
func TestChunkCacheEvicts(t *testing.T) {
	f := newV1Fixture(t)
	cache, _ := NewChunkCache(1)
	c := &counted{}
	for range 2 {
		if e := ReconstructWith(context.Background(), f.m, discardOutput{}, discardOutput{}, f.fetch(c), Options{Cache: cache, Scope: "s"}); e != nil {
			t.Fatal(e)
		}
	}
	cache.mu.Lock()
	n := cache.order.Len()
	cache.mu.Unlock()
	if n != 1 || int(c.total.Load()) <= nonZero(f.m) {
		t.Fatal("cache size", n, "fetches", c.total.Load())
	}
}

// A gzip object must be exactly one gzip member: trailing bytes or a second
// member are refused even when the manifest's stored digest and size describe
// that object (as a hostile or broken publisher could write them).
func TestReconstructV2RefusesTrailingDataAndSecondMember(t *testing.T) {
	for name, opts := range optionMatrix(t) {
		for _, kind := range []string{"trailing", "member", "truncated", "checksum"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				f := newV2Fixture(t)
				i := -1
				for j, x := range f.m.Root.Extents {
					if x.Encoding == "gzip" {
						i = j
						break
					}
				}
				x := f.m.Root.Extents[i]
				object := bytes.Clone(f.objects[x.StoredSHA256])
				switch kind {
				case "trailing":
					object = append(object, 0)
				case "member":
					var second bytes.Buffer
					z := gzip.NewWriter(&second)
					z.Close() // an empty member decodes to no bytes
					object = append(object, second.Bytes()...)
				case "checksum":
					object[len(object)-8] ^= 1 // corrupt the gzip CRC
				case "truncated":
					object = object[:len(object)-4] // drops the ISIZE trailer
				}
				if int64(len(object)) >= x.Length {
					t.Fatal("fixture object too large for a gzip extent")
				}
				x.StoredBytes, x.StoredSHA256 = int64(len(object)), byteDigest(object)
				f.m.Root.Extents[i] = x
				f.objects[x.StoredSHA256] = object
				// All encoded bytes arrived. A malformed member is an
				// integrity failure, even if the decoder sees a short read.
				e := ReconstructV2With(context.Background(), f.m, discardOutput{}, discardOutput{}, f.fetch(nil), opts())
				if !errors.Is(e, ErrIntegrity) {
					t.Fatal("accepted", kind, e)
				}
				if _, e := DecodeChunkV2(context.Background(), x, bytes.NewReader(object)); !errors.Is(e, ErrIntegrity) {
					t.Fatal("DecodeChunkV2 accepted", kind)
				}
			})
		}
	}
}

// An entry evicted while a reconstruction still reads it keeps its buffer
// until that reader lets go; only then is the buffer reused.
func TestChunkCacheKeepsEvictedEntryWhileInUse(t *testing.T) {
	c, _ := NewChunkCache(1)
	if _, _, owner := c.acquire("a"); !owner {
		t.Fatal("not owner")
	}
	buffer := getBuffer()
	copy(buffer, "verified-a")
	a := c.insert("a", buffer, 10)
	if _, _, owner := c.acquire("b"); !owner {
		t.Fatal("not owner")
	}
	b := c.insert("b", getBuffer(), 10) // evicts a while a is referenced
	if !a.evicted || a.refs != 1 {
		t.Fatal("eviction", a.evicted, a.refs)
	}
	var held [][]byte
	for range 64 {
		other := getBuffer()
		if &other[0] == &a.buffer[0] {
			t.Fatal("buffer of an entry in use was reused")
		}
		copy(other, "overwrite")
		held = append(held, other)
	}
	if string(a.data) != "verified-a" {
		t.Fatal("entry in use changed", string(a.data))
	}
	c.unref(a)
	c.unref(b)
	if entry, _, _ := c.acquire("a"); entry != nil {
		t.Fatal("evicted entry still served")
	}
	runtime.KeepAlive(held)
}
