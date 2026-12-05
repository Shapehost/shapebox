package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
)

const publicationID = "33333333333333333333333333333333"

var errInjected = errors.New("injected backend failure")

type memoryBackend struct {
	mu       sync.Mutex
	objects  map[string][]byte
	puts     []string
	fault    func(string, bool) error
	openHook func(string) (io.ReadCloser, error)
}

func newMemoryBackend() *memoryBackend { return &memoryBackend{objects: map[string][]byte{}} }
func (b *memoryBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := body.(io.ReadSeeker); !ok {
		return errors.New("put body must be seekable")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.puts = append(b.puts, key)
	if b.fault != nil {
		if err := b.fault(key, false); err != nil {
			return err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(body, size+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) != size {
		return ErrConflict
	}
	if _, ok := b.objects[key]; !ok {
		b.objects[key] = raw
	}
	if b.fault != nil {
		return b.fault(key, true)
	}
	return nil
}
func (b *memoryBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openHook != nil {
		return b.openHook(key)
	}
	raw, ok := b.objects[key]
	if !ok {
		return nil, ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(bytes.Clone(raw))), nil
}
func sourceFixture() (snapshotexport.SourceSpec, []byte, []byte) {
	root := []byte{1, 2, 3}
	data := []byte{0, 0, 0, 0}
	return snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: digest(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}}, root, data
}
func publishFixture(t *testing.T) (*Engine, *memoryBackend, snapshotexport.SourceSpec, []byte, []byte, Publication) {
	t.Helper()
	b := newMemoryBackend()
	e, _ := New(b)
	s, r, d := sourceFixture()
	p, err := e.Publish(context.Background(), s, publicationID, bytes.NewReader(r), bytes.NewReader(d))
	if err != nil {
		t.Fatal(err)
	}
	return e, b, s, r, d, p
}

type memoryOutput []byte

func (w memoryOutput) WriteAt(b []byte, o int64) (int, error) {
	if o < 0 || o > int64(len(w)) || int64(len(b)) > int64(len(w))-o {
		return 0, io.ErrShortWrite
	}
	return copy(w[o:], b), nil
}
func TestPublishManifestLastReplayVerifyAndRestore(t *testing.T) {
	e, b, s, root, data, p := publishFixture(t)
	if len(b.puts) != 2 || b.puts[0] != chunkKey(s.ProjectID, digest(root)) || b.puts[1] != manifestKey(s.ProjectID, publicationID) {
		t.Fatal("manifest not last", b.puts)
	}
	raw, _ := p.Manifest.Canonical()
	if p.ID != publicationID || p.ManifestSHA256 != digest(raw) || !bytes.Equal(raw, b.objects[b.puts[1]]) {
		t.Fatal("publication receipt not exact")
	}
	again, err := e.Publish(context.Background(), s, publicationID, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil || again.ManifestSHA256 != p.ManifestSHA256 || len(b.objects) != 2 {
		t.Fatal("exact replay", err)
	}
	if _, err = e.Lookup(context.Background(), s, publicationID); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Verify(context.Background(), s, publicationID); err != nil {
		t.Fatal(err)
	}
	outRoot := memoryOutput(bytes.Repeat([]byte{0xff}, len(root)))
	outData := memoryOutput(bytes.Repeat([]byte{0xff}, len(data)))
	restored, err := e.RestoreToScratch(context.Background(), s, publicationID, outRoot, outData)
	if err != nil || restored.ManifestSHA256 != p.ManifestSHA256 || !bytes.Equal(outRoot, root) || !bytes.Equal(outData, data) {
		t.Fatal("restore differs", err)
	}
}
func TestAmbiguousPutReconcilesSameIdentity(t *testing.T) {
	b := newMemoryBackend()
	b.fault = func(_ string, after bool) error {
		if after {
			return errInjected
		}
		return nil
	}
	e, _ := New(b)
	s, r, d := sourceFixture()
	p, err := e.Publish(context.Background(), s, publicationID, bytes.NewReader(r), bytes.NewReader(d))
	if err != nil || p.ID != publicationID || len(b.objects) != 2 {
		t.Fatal("lost successful response not reconciled", err)
	}
	if len(b.puts) != 2 {
		t.Fatal("unexpected retries", b.puts)
	}
}
func TestFailureBeforePutAndSourceMismatchNeverPublishManifest(t *testing.T) {
	for _, name := range []string{"chunk before put", "manifest before put", "root digest", "data digest", "source extra", "source short"} {
		t.Run(name, func(t *testing.T) {
			b := newMemoryBackend()
			e, _ := New(b)
			s, r, d := sourceFixture()
			switch name {
			case "chunk before put":
				b.fault = func(key string, after bool) error {
					if !after && !strings.Contains(key, "/publications/") {
						return errInjected
					}
					return nil
				}
			case "manifest before put":
				b.fault = func(key string, after bool) error {
					if !after && strings.Contains(key, "/publications/") {
						return errInjected
					}
					return nil
				}
			case "root digest":
				s.Root.SHA256 = strings.Repeat("a", 64)
			case "data digest":
				s.Data.SHA256 = strings.Repeat("a", 64)
			case "source extra":
				r = append(r, 4)
			case "source short":
				r = r[:2]
			}
			if _, err := e.Publish(context.Background(), s, publicationID, bytes.NewReader(r), bytes.NewReader(d)); err == nil {
				t.Fatal("failed publication succeeded")
			}
			if _, ok := b.objects[manifestKey(s.ProjectID, publicationID)]; ok {
				t.Fatal("failed source published manifest")
			}
		})
	}
}
func TestExistingCorruptChunkCannotBeOverwritten(t *testing.T) {
	for _, payload := range [][]byte{{1}, {1, 2, 4}, {1, 2, 3, 4}} {
		b := newMemoryBackend()
		e, _ := New(b)
		s, r, d := sourceFixture()
		key := chunkKey(s.ProjectID, digest(r))
		b.objects[key] = bytes.Clone(payload)
		if _, err := e.Publish(context.Background(), s, publicationID, bytes.NewReader(r), bytes.NewReader(d)); !errors.Is(err, ErrConflict) {
			t.Fatal("corrupt chunk accepted", err)
		}
		if !bytes.Equal(payload, b.objects[key]) {
			t.Fatal("existing object overwritten")
		}
		if _, ok := b.objects[manifestKey(s.ProjectID, publicationID)]; ok {
			t.Fatal("corrupt publication published")
		}
	}
}
func TestMissingOrCorruptObjectsFailVerifyButLookupIsMetadataOnly(t *testing.T) {
	for _, name := range []string{"missing", "short", "corrupt", "oversized", "full disk"} {
		t.Run(name, func(t *testing.T) {
			e, b, s, r, _, p := publishFixture(t)
			key := chunkKey(s.ProjectID, digest(r))
			switch name {
			case "missing":
				delete(b.objects, key)
			case "short":
				b.objects[key] = []byte{1}
			case "corrupt":
				b.objects[key] = []byte{1, 2, 4}
			case "oversized":
				b.objects[key] = []byte{1, 2, 3, 4}
			case "full disk":
				p.Manifest.Data.SHA256 = strings.Repeat("a", 64)
				s.Data.SHA256 = p.Manifest.Data.SHA256
				raw, _ := p.Manifest.Canonical()
				b.objects[manifestKey(s.ProjectID, publicationID)] = raw
			}
			if _, err := e.Lookup(context.Background(), s, publicationID); err != nil {
				t.Fatal("metadata lookup depends on object bytes", err)
			}
			if _, err := e.Verify(context.Background(), s, publicationID); err == nil {
				t.Fatal("corrupt reconstructed bytes verified")
			}
		})
	}
}
func TestManifestConflictBindingsAndCanonicalBytes(t *testing.T) {
	e, b, s, r, d, _ := publishFixture(t)
	key := manifestKey(s.ProjectID, publicationID)
	before := bytes.Clone(b.objects[key])
	changed := s
	changed.SourceManifestSHA256 = strings.Repeat("f", 64)
	if _, err := e.Publish(context.Background(), changed, publicationID, bytes.NewReader(r), bytes.NewReader(d)); !errors.Is(err, ErrConflict) {
		t.Fatal("conflicting publication accepted", err)
	}
	if !bytes.Equal(before, b.objects[key]) {
		t.Fatal("manifest overwritten")
	}
	for _, change := range []func(*snapshotexport.SourceSpec){func(s *snapshotexport.SourceSpec) { s.SnapshotID = strings.Repeat("4", 32) }, func(s *snapshotexport.SourceSpec) { s.Root.Bytes++ }, func(s *snapshotexport.SourceSpec) { s.Data.SHA256 = strings.Repeat("a", 64) }} {
		want := s
		change(&want)
		if _, err := e.Lookup(context.Background(), want, publicationID); !errors.Is(err, ErrConflict) {
			t.Fatal("binding mismatch accepted", err)
		}
	}
	foreign := s
	foreign.ProjectID = "other"
	if _, err := e.Lookup(context.Background(), foreign, publicationID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-project key reused", err)
	}
	b.objects[key] = append(before, '\n')
	if _, err := e.Lookup(context.Background(), s, publicationID); !errors.Is(err, ErrConflict) {
		t.Fatal("noncanonical manifest accepted", err)
	}
}
func TestConcurrentExactReplayIsIdempotent(t *testing.T) {
	b := newMemoryBackend()
	e, _ := New(b)
	s, r, d := sourceFixture()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.Publish(context.Background(), s, publicationID, bytes.NewReader(r), bytes.NewReader(d))
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(b.objects) != 2 {
		t.Fatal("duplicate objects", len(b.objects))
	}
}
func TestCanceledAndInvalidRequestsHaveNoBackendEffects(t *testing.T) {
	b := newMemoryBackend()
	b.openHook = func(string) (io.ReadCloser, error) {
		t.Fatal("backend open before request validation")
		return nil, errInjected
	}
	e, _ := New(b)
	s, r, d := sourceFixture()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.Publish(ctx, s, publicationID, bytes.NewReader(r), bytes.NewReader(d)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, id := range []string{"../bad", "https://host", strings.Repeat("a", 33)} {
		if _, err := e.Publish(context.Background(), s, id, bytes.NewReader(r), bytes.NewReader(d)); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	bad := s
	bad.ProjectID = "../project"
	if _, err := e.Lookup(context.Background(), bad, publicationID); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	for _, change := range []func(*snapshotexport.SourceSpec){func(s *snapshotexport.SourceSpec) { s.Root.Bytes = 0 }, func(s *snapshotexport.SourceSpec) { s.Data.Bytes = snapshotexport.MaxLogicalBytes }, func(s *snapshotexport.SourceSpec) { s.SourceManifestSHA256 = "bad" }, func(s *snapshotexport.SourceSpec) { s.Root.SHA256 = "bad" }} {
		bad := s
		change(&bad)
		if _, err := e.Publish(context.Background(), bad, publicationID, bytes.NewReader(r), bytes.NewReader(d)); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid source accepted", err)
		}
		if _, err := e.Lookup(context.Background(), bad, publicationID); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid lookup binding accepted", err)
		}
	}
	if len(b.puts) != 0 {
		t.Fatal("I/O before validation")
	}
}
func TestCancellationAfterPutRetainsSameIdentityForRetry(t *testing.T) {
	b := newMemoryBackend()
	e, _ := New(b)
	s, r, d := sourceFixture()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.fault = func(_ string, after bool) error {
		if after {
			cancel()
		}
		return nil
	}
	if _, err := e.Publish(ctx, s, publicationID, bytes.NewReader(r), bytes.NewReader(d)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if len(b.objects) != 1 {
		t.Fatal("unexpected partial state")
	}
	b.fault = nil
	if _, err := e.Publish(context.Background(), s, publicationID, bytes.NewReader(r), bytes.NewReader(d)); err != nil {
		t.Fatal("same identity retry", err)
	}
}

type endlessObject struct {
	read   int
	closed bool
}

func (r *endlessObject) Read(b []byte) (int, error) { clear(b); r.read += len(b); return len(b), nil }
func (r *endlessObject) Close() error               { r.closed = true; return nil }
func TestBackendReadbackIsLengthBoundedAndCloses(t *testing.T) {
	b := newMemoryBackend()
	e, _ := New(b)
	s, root, data := sourceFixture()
	var object *endlessObject
	var opened []*endlessObject
	b.openHook = func(string) (io.ReadCloser, error) {
		object = &endlessObject{}
		opened = append(opened, object)
		return object, nil
	}
	if _, err := e.Publish(context.Background(), s, publicationID, bytes.NewReader(root), bytes.NewReader(data)); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	// One readback before the upload (SNP-57 skip check), one after it.
	if len(opened) != 2 {
		t.Fatal("chunk readbacks", len(opened))
	}
	for _, o := range opened {
		if o.read != len(root)+1 || !o.closed {
			t.Fatal("unbounded chunk readback", o.read, o.closed)
		}
	}
	if _, err := e.Lookup(context.Background(), s, publicationID); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if object.read != snapshotexport.MaxJSONBytes+1 || !object.closed {
		t.Fatal("unbounded manifest readback", object.read, object.closed)
	}
}
func TestReadOnlyOperationsNeverPut(t *testing.T) {
	e, b, s, root, data, _ := publishFixture(t)
	before := len(b.puts)
	if _, err := e.Lookup(context.Background(), s, publicationID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Verify(context.Background(), s, publicationID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RestoreToScratch(context.Background(), s, publicationID, memoryOutput(make([]byte, len(root))), memoryOutput(make([]byte, len(data)))); err != nil {
		t.Fatal(err)
	}
	if len(b.puts) != before {
		t.Fatal("read-only operation mutated backend")
	}
}
