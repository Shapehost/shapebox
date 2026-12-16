package snapshotexport

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Run each selected case in a fresh test-binary process; see the measurement doc.
// This reports observations, never a performance or quota pass/fail threshold.
func TestCompressedMemoryMeasurement(t *testing.T) {
	scenario := os.Getenv("SHAPEBOX_CODEC_MEMORY_CASE")
	if scenario == "" {
		t.Skip("opt-in memory observation")
	}
	parts := strings.Split(scenario, "/")
	if len(parts) != 2 {
		t.Fatal("invalid case")
	}
	mode, kind := parts[0], parts[1]
	if mode != "encode" && mode != "reconstruct" && mode != "store-simulation" {
		t.Fatal("invalid mode")
	}
	if kind != "zero" && kind != "compressible" && kind != "incompressible" {
		t.Fatal("invalid data kind")
	}
	report := startCodecMemorySample(t, scenario)
	ctx := context.Background()
	raw := make([]byte, ChunkBytes)
	switch kind {
	case "compressible":
		for i := range raw {
			raw[i] = byte('a' + i%7)
		}
	case "incompressible":
		rand.New(rand.NewSource(73)).Read(raw)
	}
	var retained [][]byte
	var decoded []byte
	var storedBytes int64
	if mode == "encode" || mode == "store-simulation" {
		encoding, stored, e := EncodeChunkV2(ctx, EncoderProfileV2, raw)
		if e != nil {
			t.Fatal(e)
		}
		storedBytes = int64(len(stored))
		retained = append(retained, raw, stored)
		if mode == "store-simulation" && encoding != "zero" {
			// Synchronous simulation intentionally retains a backend-owned object copy
			// and caller input during readback. It does not model HTTP/SDK buffers.
			object := append([]byte(nil), stored...)
			retained = append(retained, object)
			extent := ExtentV2{Role: "root", Length: int64(len(raw)), Encoding: encoding, SHA256: checksum(raw), StoredBytes: int64(len(stored)), StoredSHA256: checksum(stored)}
			decoded, e = DecodeChunkV2(ctx, extent, bytes.NewReader(object))
			if e != nil {
				t.Fatal(e)
			}
		}
	} else {
		data := []byte{0}
		s := SourceSpec{ProjectID: "memory-fixture", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64), Root: DiskSpec{Bytes: int64(len(raw)), SHA256: checksum(raw)}, Data: DiskSpec{Bytes: 1, SHA256: checksum(data)}}
		objects := map[string][]byte{}
		m, e := ScanV2(ctx, EncoderProfileV2, s, bytes.NewReader(raw), bytes.NewReader(data), func(_ context.Context, c ChunkV2, b []byte) error {
			objects[c.Extent.StoredSHA256] = append([]byte(nil), b...)
			storedBytes += int64(len(b))
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
		// Include publication preparation and retained source/object buffers in the
		// measurement: this is a conservative whole-scenario observation.
		e = ReconstructV2(ctx, m, memoryDiscard{}, memoryDiscard{}, func(_ context.Context, c ChunkV2) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(objects[c.Extent.StoredSHA256])), nil
		})
		if e != nil {
			t.Fatal(e)
		}
		for _, b := range objects {
			retained = append(retained, b)
		}
		retained = append(retained, raw)
	}
	report(storedBytes, nil)
	runtime.KeepAlive(retained)
	runtime.KeepAlive(decoded)
}

func startCodecMemorySample(t *testing.T, scenario string) func(int64, map[string]any) {
	runtime.GC()
	var baseline runtime.MemStats
	runtime.ReadMemStats(&baseline)
	peakAlloc, peakInuse := baseline.HeapAlloc, baseline.HeapInuse
	var mu sync.Mutex
	sample := func() {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		mu.Lock()
		if m.HeapAlloc > peakAlloc {
			peakAlloc = m.HeapAlloc
		}
		if m.HeapInuse > peakInuse {
			peakInuse = m.HeapInuse
		}
		mu.Unlock()
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				sample()
			case <-stop:
				return
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
	start := time.Now()
	return func(storedBytes int64, details map[string]any) {
		sample()
		var end runtime.MemStats
		runtime.ReadMemStats(&end)
		mu.Lock()
		a, h := peakAlloc, peakInuse
		mu.Unlock()
		result := map[string]any{
			"scenario":                           scenario,
			"source_revision":                    os.Getenv("SHAPEBOX_CODEC_MEMORY_SOURCE"),
			"toolchain":                          runtime.Version(),
			"goos":                               runtime.GOOS,
			"goarch":                             runtime.GOARCH,
			"logical_chunk_bytes":                ChunkBytes,
			"stored_bytes":                       storedBytes,
			"elapsed_nanoseconds":                time.Since(start).Nanoseconds(),
			"baseline_heap_alloc":                baseline.HeapAlloc,
			"baseline_heap_inuse":                baseline.HeapInuse,
			"sampled_peak_heap_alloc":            a,
			"sampled_peak_heap_inuse":            h,
			"sampled_peaks_are_lower_bounds":     true,
			"total_alloc_delta":                  end.TotalAlloc - baseline.TotalAlloc,
			"sampling_interval_nanoseconds":      time.Millisecond.Nanoseconds(),
			"runtime_or_sdk_quota_qualification": false,
		}
		for k, v := range details {
			result[k] = v
		}
		b, e := json.Marshal(result)
		if e != nil {
			t.Fatal(e)
		}
		t.Log("CODEC_MEMORY_JSON " + string(b))
	}
}

type memoryDiscard struct{}

func (memoryDiscard) WriteAt(b []byte, _ int64) (int, error) { return len(b), nil }
