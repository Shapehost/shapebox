package snapshotexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

func byteDigest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func streamFixture() (SourceSpec, []byte, []byte) {
	root := make([]byte, ChunkBytes+3)
	root[0] = 7
	root[ChunkBytes-1] = 8
	data := []byte{0, 0, 0, 0, 0}
	return SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64), Root: DiskSpec{int64(len(root)), byteDigest(root)}, Data: DiskSpec{int64(len(data)), byteDigest(data)}}, root, data
}

type memoryOutput []byte

func (w memoryOutput) WriteAt(b []byte, offset int64) (int, error) {
	if offset < 0 || offset > int64(len(w)) || int64(len(b)) > int64(len(w))-offset {
		return 0, io.ErrShortWrite
	}
	return copy(w[offset:], b), nil
}
func scanFixture(t *testing.T) (Manifest, []byte, []byte, map[string][]byte) {
	t.Helper()
	spec, root, data := streamFixture()
	objects := map[string][]byte{}
	m, e := Scan(context.Background(), spec, bytes.NewReader(root), bytes.NewReader(data), func(_ context.Context, c Chunk, b []byte) error {
		if c.Extent.Encoding != "raw" || len(b) > int(ChunkBytes) || c.Index != 0 || c.Extent.Role != "root" {
			t.Fatal("unexpected emitted chunk", c)
		}
		objects[c.Extent.SHA256] = bytes.Clone(b)
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return m, root, data, objects
}
func objectFetch(objects map[string][]byte) FetchRaw {
	return func(_ context.Context, c Chunk) (io.ReadCloser, error) {
		b, ok := objects[c.Extent.SHA256]
		if !ok {
			return nil, errors.New("missing object")
		}
		return io.NopCloser(bytes.NewReader(b)), nil
	}
}
func TestScanReconstructSparseEquivalentBytes(t *testing.T) {
	m, root, data, objects := scanFixture(t)
	if len(objects) != 1 || m.Root.Extents[1].Encoding != "zero" || m.Data.Extents[0].Encoding != "zero" {
		t.Fatal("zero ranges emitted as raw")
	}
	// Scratch deliberately contains nonzero garbage, including zero extents.
	restoredRoot := memoryOutput(bytes.Repeat([]byte{0xff}, len(root)))
	restoredData := memoryOutput(bytes.Repeat([]byte{0xff}, len(data)))
	if e := Reconstruct(context.Background(), m, restoredRoot, restoredData, objectFetch(objects)); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(restoredRoot, root) || !bytes.Equal(restoredData, data) {
		t.Fatal("logical bytes differ")
	}
	spec, _, _ := streamFixture()
	// Different reader implementations and backing allocation yield the same map.
	again, e := Scan(context.Background(), spec, zeroTailReader{prefix: root[:ChunkBytes], size: int64(len(root))}, zeroTailReader{size: int64(len(data))}, func(context.Context, Chunk, []byte) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	a, _ := m.Canonical()
	b, _ := again.Canonical()
	if !bytes.Equal(a, b) {
		t.Fatal("sparse representation changed manifest")
	}
}

type zeroTailReader struct {
	prefix []byte
	size   int64
}

func (r zeroTailReader) ReadAt(b []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, errors.New("offset")
	}
	if offset >= r.size {
		return 0, io.EOF
	}
	n := len(b)
	if int64(n) > r.size-offset {
		n = int(r.size - offset)
	}
	clear(b[:n])
	if offset < int64(len(r.prefix)) {
		copy(b[:n], r.prefix[offset:])
	}
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}
func TestScanRejectsWrongSourceAndCancellation(t *testing.T) {
	for _, name := range []string{"root digest", "data digest", "root short", "root extra", "data short", "callback error", "canceled", "cancel callback"} {
		t.Run(name, func(t *testing.T) {
			spec, root, data := streamFixture()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			emit := func(context.Context, Chunk, []byte) error { return nil }
			switch name {
			case "root digest":
				spec.Root.SHA256 = strings.Repeat("a", 64)
			case "data digest":
				spec.Data.SHA256 = strings.Repeat("a", 64)
			case "root short":
				root = root[:len(root)-1]
			case "root extra":
				root = append(root, 0)
			case "data short":
				data = data[:len(data)-1]
			case "callback error":
				emit = func(context.Context, Chunk, []byte) error { return errors.New("upload failed") }
			case "canceled":
				cancel()
			case "cancel callback":
				emit = func(context.Context, Chunk, []byte) error { cancel(); return nil }
			}
			m, e := Scan(ctx, spec, bytes.NewReader(root), bytes.NewReader(data), emit)
			if e == nil || m.Version != 0 {
				t.Fatal("failed scan produced manifest", e)
			}
			if strings.Contains(name, "cancel") && !errors.Is(e, context.Canceled) {
				t.Fatal("lost cancellation", e)
			}
		})
	}
}
func TestReconstructRejectsMissingCorruptShortExtraAndFullDigest(t *testing.T) {
	for _, name := range []string{"missing", "corrupt", "short", "extra", "full digest", "invalid map", "short write", "cancel fetch"} {
		t.Run(name, func(t *testing.T) {
			m, root, data, objects := scanFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			key := m.Root.Extents[0].SHA256
			var out io.WriterAt = memoryOutput(make([]byte, len(root)))
			fetch := objectFetch(objects)
			switch name {
			case "missing":
				delete(objects, key)
			case "corrupt":
				objects[key][0] ^= 0xff
			case "short":
				objects[key] = objects[key][:len(objects[key])-1]
			case "extra":
				objects[key] = append(objects[key], 1)
			case "full digest":
				m.Data.SHA256 = strings.Repeat("a", 64)
			case "invalid map":
				m.Root.Extents[0].Length--
			case "short write":
				out = shortOutput{}
			case "cancel fetch":
				fetch = func(context.Context, Chunk) (io.ReadCloser, error) {
					cancel()
					return io.NopCloser(bytes.NewReader(objects[key])), nil
				}
			}
			e := Reconstruct(ctx, m, out, memoryOutput(make([]byte, len(data))), fetch)
			if e == nil {
				t.Fatal("accepted bad reconstruction")
			}
			if name == "cancel fetch" && !errors.Is(e, context.Canceled) {
				t.Fatal("lost cancellation", e)
			}
		})
	}
}

type shortOutput struct{}

func (shortOutput) WriteAt(b []byte, _ int64) (int, error) { return len(b) - 1, nil }

type countingOutput struct{ calls int }

func (w *countingOutput) WriteAt(b []byte, _ int64) (int, error) { w.calls++; return len(b), nil }
func TestInvalidManifestAndCanceledContextPerformNoIO(t *testing.T) {
	m, _, _, _ := scanFixture(t)
	out := &countingOutput{}
	calls := 0
	fetch := func(context.Context, Chunk) (io.ReadCloser, error) { calls++; return nil, errors.New("must not fetch") }
	bad := m
	bad.Version++
	if Reconstruct(context.Background(), bad, out, out, fetch) == nil {
		t.Fatal("invalid accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := Reconstruct(ctx, m, out, out, fetch); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if calls != 0 || out.calls != 0 {
		t.Fatal("I/O before validation")
	}
}

type stalledReader struct{}

func (stalledReader) Read([]byte) (int, error) { return 0, nil }
func TestChunkReaderBoundsNoProgressAndLength(t *testing.T) {
	if e := readExactChunk(context.Background(), stalledReader{}, make([]byte, 3)); !errors.Is(e, io.ErrNoProgress) {
		t.Fatal(e)
	}
	for _, data := range [][]byte{{1, 2}, {1, 2, 3, 4}} {
		if e := readExactChunk(context.Background(), bytes.NewReader(data), make([]byte, 3)); e == nil {
			t.Fatal("incorrect length accepted")
		}
	}
	if e := readExactChunk(context.Background(), bytes.NewReader([]byte{1, 2, 3}), make([]byte, 3)); e != nil {
		t.Fatal(e)
	}
}

type cancelReader struct{ cancel context.CancelFunc }

func (r cancelReader) Read([]byte) (int, error) { r.cancel(); return 0, context.Canceled }
func TestChunkReaderPreservesCancellationDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if e := readExactChunk(ctx, cancelReader{cancel}, make([]byte, 1)); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}

// A reader may deliver bytes and the terminal error in the same call.
type finalChunkRead struct {
	n   int
	err error
}

func (r finalChunkRead) Read(p []byte) (int, error) {
	return copy(p, []byte{1, 2, 3}[:r.n]), r.err
}

func TestChunkReaderDistinguishesReadFailureFromShortObject(t *testing.T) {
	for _, tc := range []struct {
		reader finalChunkRead
		want   error
	}{
		{finalChunkRead{2, io.EOF}, ErrIntegrity},
		{finalChunkRead{3, io.EOF}, nil},
		{finalChunkRead{2, io.ErrUnexpectedEOF}, io.ErrUnexpectedEOF},
		{finalChunkRead{3, io.ErrUnexpectedEOF}, io.ErrUnexpectedEOF},
		{finalChunkRead{2, context.DeadlineExceeded}, context.DeadlineExceeded},
	} {
		if got := readExactChunk(t.Context(), tc.reader, make([]byte, 3)); !errors.Is(got, tc.want) {
			t.Fatalf("read %d bytes with %v: got %v, want %v", tc.reader.n, tc.reader.err, got, tc.want)
		}
	}
}
