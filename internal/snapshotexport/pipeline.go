package snapshotexport

import (
	"bytes"
	"compress/gzip"
	"container/list"
	"context"
	"crypto/sha256"
	"io"
	"strconv"
	"sync"
)

// MaxReadAhead bounds how many chunks after the one being hashed into the
// full-disk digest one reconstruction may fetch and check at once.
const MaxReadAhead = 8

// MaxCacheChunks bounds a ChunkCache (8 MiB per entry).
const MaxCacheChunks = 64

// Options tunes reconstruction cost. It never changes what is verified: every
// non-zero chunk is checked against its digest(s) and every logical byte of both
// disks still passes through the full-disk SHA-256 before Reconstruct returns.
type Options struct {
	// ReadAhead lets up to ReadAhead further chunks be fetched, decoded and
	// checked while the current chunk is written and added to the full-disk
	// digest. 0 is strictly sequential. Peak payload memory is (ReadAhead+1)
	// chunk buffers, plus one encoded buffer per buffer for gzip extents.
	ReadAhead int
	// Cache, when set, shares chunks already verified in this run: a chunk whose
	// stored object and every extent field match an entry is not fetched or
	// re-checked, but its bytes still enter the full-disk digest. Scope is then
	// required and must name the object store and project that fetch reads
	// from, so an object at one location never stands in for another.
	Cache *ChunkCache
	Scope string
}

func (o Options) valid() bool {
	return o.ReadAhead >= 0 && o.ReadAhead <= MaxReadAhead && (o.Cache == nil) == (o.Scope == "")
}

// ChunkCache holds up to a fixed number of verified logical chunks for one
// verification run, and lets concurrent reconstructions wait for a chunk that
// another one is already fetching instead of fetching it again. Entries are
// immutable once inserted. A failed fetch is never shared: each waiter then
// fetches and checks the chunk itself, so errors stay per reconstruction.
//
// An entry's buffer is the one its bytes were verified in (no copy). Users
// hold a reference while they write and hash it; an evicted entry's buffer is
// reused only after its last user lets go.
type ChunkCache struct {
	mu       sync.Mutex
	capacity int
	entries  map[string]*list.Element
	order    *list.List // front = most recently used; values are *cacheEntry
	inflight map[string]chan struct{}
}
type cacheEntry struct {
	key     string
	buffer  []byte // full ChunkBytes buffer from the pool
	data    []byte // buffer[:extent length]
	refs    int
	evicted bool
}

// NewChunkCache returns nil for capacity 0 (no caching) and refuses a capacity
// above MaxCacheChunks.
func NewChunkCache(capacity int) (*ChunkCache, error) {
	if capacity < 0 || capacity > MaxCacheChunks {
		return nil, ErrInvalid
	}
	if capacity == 0 {
		return nil, nil
	}
	return &ChunkCache{capacity: capacity, entries: map[string]*list.Element{}, order: list.New(), inflight: map[string]chan struct{}{}}, nil
}

// acquire returns a referenced verified entry, or a channel closed when the
// in-flight fetch of key ends, or owner=true when the caller must fetch and
// then call insert or abandon exactly once.
func (c *ChunkCache) acquire(key string) (entry *cacheEntry, wait <-chan struct{}, owner bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.entries[key]; ok {
		c.order.MoveToFront(element)
		entry = element.Value.(*cacheEntry)
		entry.refs++
		return entry, nil, false
	}
	if ch, ok := c.inflight[key]; ok {
		return nil, ch, false
	}
	c.inflight[key] = make(chan struct{})
	return nil, nil, true
}

// insert ends the owner's fetch with verified bytes held in buffer, which the
// cache takes over. The returned entry carries the caller's reference.
func (c *ChunkCache) insert(key string, buffer []byte, length int64) *cacheEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := &cacheEntry{key: key, buffer: buffer, data: buffer[:length], refs: 1}
	c.entries[key] = c.order.PushFront(entry)
	for c.order.Len() > c.capacity {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		old := oldest.Value.(*cacheEntry)
		delete(c.entries, old.key)
		old.evicted = true
		if old.refs == 0 {
			putBuffer(old.buffer)
		}
	}
	close(c.inflight[key])
	delete(c.inflight, key)
	return entry
}

// abandon ends the owner's fetch without an entry (it failed).
func (c *ChunkCache) abandon(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	close(c.inflight[key])
	delete(c.inflight, key)
}

func (c *ChunkCache) unref(entry *cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry.refs--
	if entry.refs == 0 && entry.evicted {
		putBuffer(entry.buffer)
	}
}

// chunkBuffers recycles 8 MiB payload buffers between chunks, reconstructions
// and cache entries, so verification allocates about one buffer per buffer in
// use rather than one per chunk.
var chunkBuffers = sync.Pool{New: func() any { b := make([]byte, ChunkBytes); return &b }}

func getBuffer() []byte  { return *(chunkBuffers.Get().(*[]byte)) }
func putBuffer(b []byte) { b = b[:cap(b)]; chunkBuffers.Put(&b) }

// loadChunk fills part (exactly the extent length) with the bytes of one
// non-zero chunk. It does not need to check the logical digest; fill does
// that. scratch is reusable decoder state owned by the calling slot.
type loadChunk func(ctx context.Context, c Chunk, part []byte, scratch *slotScratch) error

// slotScratch is per-slot decoder state for encoded (gzip) objects.
type slotScratch struct {
	encoded []byte
	source  bytes.Reader
	gzip    *gzip.Reader
}

type reconstruction struct {
	load loadChunk
	key  func(Chunk) string // cache key covering the object location and every extent field
	opt  Options
}

type slot struct {
	buffer  []byte
	scratch slotScratch
}

func newSlot() *slot { return &slot{buffer: getBuffer()} }

// free returns the slot's buffers to the pool; nothing may use them after.
func (s *slot) free() {
	putBuffer(s.buffer)
	if s.scratch.encoded != nil {
		putBuffer(s.scratch.encoded)
	}
	s.buffer, s.scratch.encoded = nil, nil
}

func noRelease() {}

// fill produces the verified logical bytes of one chunk and a function the
// caller runs once it no longer reads them. The result aliases the slot buffer,
// or a cache entry.
func (r reconstruction) fill(ctx context.Context, c Chunk, s *slot) ([]byte, func(), error) {
	part := s.buffer[:c.Extent.Length]
	if c.Extent.Encoding == "zero" {
		// Manifest.Validate already bound every zero extent's digest to exactly
		// zeroDigest(length), so these bytes need no second chunk hash. They
		// still enter the full-disk digest.
		clear(part)
		return part, noRelease, nil
	}
	cache := r.opt.Cache
	key := ""
	if cache != nil {
		key = r.key(c)
		for {
			entry, wait, owner := cache.acquire(key)
			if entry != nil {
				return entry.data, func() { cache.unref(entry) }, nil
			}
			if owner {
				break
			}
			select {
			case <-wait:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
	}
	err := r.load(ctx, c, part, &s.scratch)
	if err == nil {
		sum := sha256.Sum256(part)
		if !hexEqual(sum[:], c.Extent.SHA256) {
			err = ErrIntegrity
		}
	}
	if cache == nil {
		if err != nil {
			return nil, nil, err
		}
		return part, noRelease, nil
	}
	if err != nil {
		cache.abandon(key)
		return nil, nil, err
	}
	// The verified buffer becomes the entry; the slot takes a fresh one.
	entry := cache.insert(key, s.buffer, c.Extent.Length)
	s.buffer = getBuffer()
	return entry.data, func() { cache.unref(entry) }, nil
}

func hexEqual(sum []byte, want string) bool {
	const digits = "0123456789abcdef"
	if len(want) != 2*len(sum) {
		return false
	}
	for i, b := range sum {
		if want[2*i] != digits[b>>4] || want[2*i+1] != digits[b&0x0f] {
			return false
		}
	}
	return true
}

type future struct {
	slot    *slot
	data    []byte
	release func()
	err     error
	done    chan struct{}
}

// run writes both disks in order and checks each full-disk digest. Chunks are
// produced in manifest order; with ReadAhead > 0 they are produced by
// concurrent goroutines but always consumed in order, so the first failing
// chunk in manifest order decides the error, as in the sequential path.
func (r reconstruction) run(ctx context.Context, m Manifest, root, data io.WriterAt) error {
	if ctx == nil || root == nil || data == nil || r.load == nil || !r.opt.valid() || (r.opt.Cache != nil && r.key == nil) {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.Validate(); err != nil {
		return err
	}
	disks := []struct {
		disk   Disk
		output io.WriterAt
	}{{m.Root, root}, {m.Data, data}}
	var next nextChunk
	var stop func()
	if r.opt.ReadAhead == 0 {
		next, stop = r.sequential(ctx)
	} else {
		next, stop = r.pipelined(ctx, m)
	}
	defer stop()
	for _, item := range disks {
		full := sha256.New()
		for index, extent := range item.disk.Extents {
			if err := ctx.Err(); err != nil {
				return err
			}
			part, release, err := next(Chunk{Index: index, Extent: extent})
			if err != nil {
				return err
			}
			err = ctx.Err()
			if err == nil {
				var n int
				if n, err = item.output.WriteAt(part, extent.Offset); err == nil && n != len(part) {
					err = io.ErrShortWrite
				}
			}
			if err == nil {
				full.Write(part)
			}
			release()
			if err != nil {
				return err
			}
		}
		if !matchesDigest(full, item.disk.SHA256) {
			return ErrIntegrity
		}
	}
	return ctx.Err()
}

type nextChunk func(Chunk) ([]byte, func(), error)

func (r reconstruction) sequential(ctx context.Context) (nextChunk, func()) {
	s := newSlot()
	return func(c Chunk) ([]byte, func(), error) {
		return r.fill(ctx, c, s)
	}, s.free
}

// pipelined starts one dispatcher that walks the manifest in order and hands
// each chunk to a goroutine as soon as a slot is free. The returned stop
// cancels outstanding work and waits for every goroutine, so none outlives
// the reconstruction.
func (r reconstruction) pipelined(parent context.Context, m Manifest) (nextChunk, func()) {
	ctx, cancel := context.WithCancel(parent)
	slots := make(chan *slot, r.opt.ReadAhead+1)
	all := make([]*slot, r.opt.ReadAhead+1)
	for i := range all {
		all[i] = newSlot()
		slots <- all[i]
	}
	queue := make(chan *future, r.opt.ReadAhead+1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(queue)
		for _, disk := range []Disk{m.Root, m.Data} {
			for index, extent := range disk.Extents {
				var s *slot
				select {
				case s = <-slots:
				case <-ctx.Done():
					return
				}
				f := &future{slot: s, done: make(chan struct{})}
				c := Chunk{Index: index, Extent: extent}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer close(f.done)
					f.data, f.release, f.err = r.fill(ctx, c, s)
				}()
				// Never blocks: at most ReadAhead+1 futures exist, one per slot.
				queue <- f
			}
		}
	}()
	next := func(Chunk) ([]byte, func(), error) {
		f, ok := <-queue
		if !ok {
			if err := parent.Err(); err != nil {
				return nil, nil, err
			}
			return nil, nil, ErrIntegrity
		}
		<-f.done
		if f.err != nil {
			return nil, nil, f.err
		}
		return f.data, func() { f.release(); slots <- f.slot }, nil
	}
	stop := func() {
		cancel()
		wg.Wait()
		// Futures never consumed still hold cache references.
		for f := range queue {
			if f.err == nil && f.release != nil {
				f.release()
			}
		}
		for _, s := range all {
			s.free()
		}
	}
	return next, stop
}

// chunkCacheKey names one stored object (encoding and stored digest, which fix
// its key under a project) and every check made on it. Scope is
// length-prefixed so it cannot run into the fields.
func chunkCacheKey(scope, encoding, storedSHA256 string, storedBytes, length int64, sha256 string) string {
	return strconv.Itoa(len(scope)) + ":" + scope + "|" + encoding + "|" + storedSHA256 + "|" + strconv.FormatInt(storedBytes, 10) + "|" + strconv.FormatInt(length, 10) + "|" + sha256
}
