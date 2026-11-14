package snapshotexport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"runtime"
	"strings"
	"testing"
)

func TestCompressedPinnedGoldenAndFallback(t *testing.T) {
	raw := bytes.Repeat([]byte("snapshot-publication-golden\n"), 1000)
	enc, b, e := EncodeChunkV2(context.Background(), EncoderProfileV2, raw)
	if runtime.Version() != "go1.27.3" {
		if !errors.Is(e, ErrInvalid) {
			t.Fatal("unsupported compiler accepted")
		}
		return
	}
	if e != nil || enc != "gzip" {
		t.Fatal(enc, e)
	}
	if len(b) != 132 || checksum(b) != "16635535d7b7c395917a052bd618fcd7b0975199532d9b8b249db2abdee2bf87" {
		t.Fatal("pinned encoder golden changed")
	}
	if _, _, e = EncodeChunkV2(context.Background(), "unknown", raw); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	random := make([]byte, 65536)
	rand.New(rand.NewSource(73)).Read(random)
	enc, b, e = EncodeChunkV2(context.Background(), EncoderProfileV2, random)
	if e != nil || enc != "raw" || !bytes.Equal(b, random) {
		t.Fatal(enc, e)
	}
	enc, b, e = EncodeChunkV2(context.Background(), EncoderProfileV2, make([]byte, 13))
	if e != nil || enc != "zero" || len(b) != 0 {
		t.Fatal(enc, e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, e = EncodeChunkV2(ctx, EncoderProfileV2, raw); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
func compressedExtent(raw, stored []byte) ExtentV2 {
	return ExtentV2{Role: "root", Length: int64(len(raw)), Encoding: "gzip", SHA256: checksum(raw), StoredBytes: int64(len(stored)), StoredSHA256: checksum(stored)}
}
func TestCompressedDecodeIntegrityBoundaries(t *testing.T) {
	raw := bytes.Repeat([]byte("nonzero"), 10000)
	_, stored, e := encodeChunkV2(context.Background(), raw)
	if e != nil {
		t.Fatal(e)
	}
	valid := compressedExtent(raw, stored)
	out, e := DecodeChunkV2(context.Background(), valid, bytes.NewReader(stored))
	if e != nil || !bytes.Equal(out, raw) {
		t.Fatal(e)
	}
	for _, name := range []string{"encoded-hash", "decoded-hash", "truncated", "trailer", "trailing", "second-member", "expansion", "short-output", "oversized-object"} {
		t.Run(name, func(t *testing.T) {
			v := valid
			b := append([]byte(nil), stored...)
			switch name {
			case "encoded-hash":
				v.StoredSHA256 = strings.Repeat("0", 64)
			case "decoded-hash":
				v.SHA256 = strings.Repeat("0", 64)
			case "truncated":
				b = b[:len(b)-1]
			case "trailer":
				b[len(b)-1] ^= 1
			case "trailing":
				b = append(b, 1)
			case "second-member":
				b = append(b, stored...)
			case "expansion":
				v.Length--
			case "short-output":
				v.Length++
			case "oversized-object":
				b = append(b, 1)
			}
			if name != "encoded-hash" && name != "oversized-object" {
				v.StoredBytes = int64(len(b))
				v.StoredSHA256 = checksum(b)
			}
			if _, e := DecodeChunkV2(context.Background(), v, bytes.NewReader(b)); e == nil {
				t.Fatal("accepted corrupt object")
			}
		})
	}
	v := valid
	v.Length = ChunkBytes + 1
	if _, e := DecodeChunkV2(context.Background(), v, bytes.NewReader(stored)); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := DecodeChunkV2(ctx, valid, bytes.NewReader(stored)); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}

type compressedOutput []byte

func (w compressedOutput) WriteAt(b []byte, o int64) (int, error) { return copy(w[o:], b), nil }
func TestCompressedManifestRoundTripAndLegacyCompatibility(t *testing.T) {
	if runtime.Version() != "go1.27.3" {
		t.Skip("pinned encoder toolchain required")
	}
	root := append(make([]byte, ChunkBytes), bytes.Repeat([]byte("payload"), 1000)...)
	data := []byte("raw")
	s := SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64), Root: DiskSpec{Bytes: int64(len(root)), SHA256: checksum(root)}, Data: DiskSpec{Bytes: int64(len(data)), SHA256: checksum(data)}}
	objects := map[string][]byte{}
	m, e := ScanV2(context.Background(), EncoderProfileV2, s, bytes.NewReader(root), bytes.NewReader(data), func(_ context.Context, c ChunkV2, b []byte) error {
		objects[c.Extent.StoredSHA256] = append([]byte(nil), b...)
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if m.Root.Extents[0].Encoding != "zero" || m.Root.Extents[1].Encoding != "gzip" || m.Data.Extents[0].Encoding != "raw" {
		t.Fatal("wrong representations")
	}
	wire, e := m.Canonical()
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := DecodeV2(bytes.NewReader(wire))
	if e != nil {
		t.Fatal(e)
	}
	a, b := make(compressedOutput, len(root)), make(compressedOutput, len(data))
	e = ReconstructV2(context.Background(), decoded, a, b, func(_ context.Context, c ChunkV2) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(objects[c.Extent.StoredSHA256])), nil
	})
	if e != nil || !bytes.Equal(a, root) || !bytes.Equal(b, data) {
		t.Fatal(e)
	}
	if _, e = Decode(bytes.NewReader(wire)); e == nil {
		t.Fatal("v1 accepted v2")
	}
	legacy, e := Scan(context.Background(), s, bytes.NewReader(root), bytes.NewReader(data), func(context.Context, Chunk, []byte) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	old, e := legacy.Canonical()
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(old, []byte("stored_")) {
		t.Fatal("legacy wire changed")
	}
	again, e := Decode(bytes.NewReader(old))
	if e != nil {
		t.Fatal(e)
	}
	same, _ := again.Canonical()
	if !bytes.Equal(same, old) {
		t.Fatal("legacy roundtrip changed")
	}
	for _, bad := range [][]byte{bytes.Replace(wire, []byte(`"version":2`), []byte(`"version":2,"version":2`), 1), bytes.Replace(wire, []byte(`,"stored_bytes":0`), nil, 1), append(append([]byte(nil), wire...), []byte(`{}`)...)} {
		if _, e = DecodeV2(bytes.NewReader(bad)); e == nil {
			t.Fatal("invalid schema accepted")
		}
	}
	// Missing stored fields must fail even where their Go zero values are valid.
	var obj map[string]any
	json.Unmarshal(wire, &obj)
	obj["extra"] = 1
	bad, _ := json.Marshal(obj)
	if _, e = DecodeV2(bytes.NewReader(bad)); e == nil {
		t.Fatal("unknown field accepted")
	}
}

type cancelCompressedReader struct {
	reader *bytes.Reader
	cancel context.CancelFunc
}

func (r *cancelCompressedReader) Read(p []byte) (int, error) {
	n, e := r.reader.Read(p)
	r.cancel()
	return n, e
}
func TestCompressedCancellationDuringReadAndEncode(t *testing.T) {
	raw := bytes.Repeat([]byte("payload"), 1000)
	_, stored, e := encodeChunkV2(context.Background(), raw)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	reader := &cancelCompressedReader{bytes.NewReader(stored), cancel}
	if _, e = DecodeChunkV2(ctx, compressedExtent(raw, stored), reader); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	ctx, cancel = context.WithCancel(context.Background())
	w := &cappedEncoding{ctx: ctx, limit: 1}
	cancel()
	if _, e = w.Write([]byte("exceeds bound")); !errors.Is(e, context.Canceled) {
		t.Fatal("cancellation masked as fallback", e)
	}
}
