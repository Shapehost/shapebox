package snapshotexport

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Run one gzip/N or raw/N case per process. The heap baseline includes the
// source and objects. External process RSS also includes fixture preparation.
func TestReconstructionMemoryMeasurement(t *testing.T) {
	scenario := os.Getenv("SHAPEBOX_RECONSTRUCTION_MEMORY_CASE")
	if scenario == "" {
		t.Skip("opt-in reconstruction memory observation")
	}
	encoding, n, _ := strings.Cut(scenario, "/")
	ahead, err := strconv.Atoi(n)
	if err != nil || ahead < 0 || ahead > MaxReadAhead || (encoding != "gzip" && encoding != "raw") {
		t.Fatalf("want gzip/N or raw/N with N in 0..%d", MaxReadAhead)
	}

	// Keep the workload constant. Each slot in the widest window gets its
	// own full root chunk. A second disk exercises slot reuse. The small
	// zero tail makes gzip worthwhile while touching most encoded pages.
	root := &memoryCheckDisk{source: make([]byte, (MaxReadAhead+1)*ChunkBytes)}
	data := &memoryCheckDisk{source: make([]byte, ChunkBytes)}
	rng := rand.New(rand.NewSource(73))
	for _, disk := range []*memoryCheckDisk{root, data} {
		rng.Read(disk.source)
		if encoding == "gzip" {
			for end := ChunkBytes; end <= int64(len(disk.source)); end += ChunkBytes {
				clear(disk.source[end-(128<<10) : end])
			}
		}
	}
	spec := SourceSpec{
		ProjectID: "memory-fixture", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64),
		Root: DiskSpec{Bytes: int64(len(root.source)), SHA256: checksum(root.source)},
		Data: DiskSpec{Bytes: int64(len(data.source)), SHA256: checksum(data.source)},
	}
	objects := map[string][]byte{}
	var stored int64
	m, err := ScanV2(t.Context(), EncoderProfileV2, spec, bytes.NewReader(root.source), bytes.NewReader(data.source), func(_ context.Context, c ChunkV2, b []byte) error {
		e := c.Extent
		if e.Encoding != encoding || e.Length != ChunkBytes || objects[e.StoredSHA256] != nil {
			return fmt.Errorf("unexpected or repeated extent %v", e)
		}
		objects[e.StoredSHA256] = bytes.Clone(b)
		stored += int64(len(b))
		return nil
	})
	if err != nil || len(objects) != MaxReadAhead+2 {
		t.Fatalf("prepared %d objects: %v", len(objects), err)
	}

	// Hold the first fetches until every slot is occupied. A pipeline that
	// stops filling the window must fail instead of reporting a smaller run.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	full := make(chan struct{})
	var mu sync.Mutex
	seen := map[string]bool{}
	fetch := func(ctx context.Context, c ChunkV2) (io.ReadCloser, error) {
		key := c.Extent.StoredSHA256
		mu.Lock()
		if seen[key] || objects[key] == nil {
			mu.Unlock()
			return nil, fmt.Errorf("unexpected fetch %s", key)
		}
		seen[key] = true
		if len(seen) == ahead+1 {
			close(full)
		}
		mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-full:
			return io.NopCloser(bytes.NewReader(objects[key])), nil
		}
	}
	report := startCodecMemorySample(t, "reconstruct-slots/"+scenario)
	if err := ReconstructV2With(ctx, m, root, data, fetch, Options{ReadAhead: ahead}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(objects) || root.written != spec.Root.Bytes || data.written != spec.Data.Bytes {
		t.Fatalf("incomplete reconstruction: %d fetches, %d root bytes, %d data bytes", len(seen), root.written, data.written)
	}
	report(stored, map[string]any{
		"read_ahead": ahead, "occupied_slots": ahead + 1, "cache_chunks": 0,
		"encoding": encoding, "distinct_fetches": len(seen), "root_bytes": root.written, "data_bytes": data.written,
		"fixture_in_baseline": true, "verified_output": true,
	})
	runtime.KeepAlive(objects)
	runtime.KeepAlive(root)
	runtime.KeepAlive(data)
}

// Check the actual writes without allocating another pair of full disks.
type memoryCheckDisk struct {
	source  []byte
	written int64
}

func (d *memoryCheckDisk) WriteAt(p []byte, off int64) (int, error) {
	end := off + int64(len(p))
	if off != d.written || end > int64(len(d.source)) || !bytes.Equal(p, d.source[off:end]) {
		return 0, fmt.Errorf("wrong reconstruction at offset %d", off)
	}
	d.written = end
	return len(p), nil
}
