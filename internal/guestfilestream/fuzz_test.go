package guestfilestream

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"reflect"
	"runtime"
	"testing"
)

type fuzzCountingReader struct {
	r io.Reader
	n int
}

func (c *fuzzCountingReader) Read(p []byte) (int, error) {
	n, e := c.r.Read(p)
	c.n += n
	return n, e
}

// hashingWriter is the private staging stand-in: it keeps only a digest and a
// count so the allocation measurement excludes destination growth.
type hashingWriter struct {
	h hash.Hash
	n int64
}

func (w *hashingWriter) Write(p []byte) (int, error) {
	w.h.Write(p)
	w.n += int64(len(p))
	return len(p), nil
}

func fuzzAllocated(run func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func metadataFrame(body []byte) []byte {
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(body)))
	return append(h[:], body...)
}

// FuzzReadMetadata feeds peer-controlled metadata frames to the strict reader
// used by the host (hostruntime file stream), the gateway and the user client.
// A declared length above MaxMetadataBytes is refused after the 4-byte header
// without reading or allocating it; a refused frame leaves the destination
// untouched; an accepted frame replaces the whole destination (no field kept
// from an earlier frame), round-trips, and rejects an extra unknown member.
func FuzzReadMetadata(f *testing.F) {
	c := contractCommand()
	d := wireDescriptor([]byte("abc"))
	for _, v := range []any{Status{Command: c, State: "reserved", Descriptor: &d}, Status{Command: c, State: "absent"}, c, d} {
		raw, _ := json.Marshal(v)
		f.Add(metadataFrame(raw))
	}
	f.Add(metadataFrame([]byte(`{"state":"absent","unknown":1}`)))
	f.Add(metadataFrame([]byte(`[]`)))
	f.Add([]byte{0, 0, 0x40, 1, '{'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	sentinelDescriptor := wireDescriptor([]byte("sentinel"))
	f.Fuzz(func(t *testing.T, stream []byte) {
		dest := Status{State: "sentinel", Descriptor: &sentinelDescriptor}
		before := dest
		src := &fuzzCountingReader{r: bytes.NewReader(stream)}
		var err error
		alloc := fuzzAllocated(func() { err = ReadMetadata(src, &dest) })
		if alloc > 32*MaxMetadataBytes {
			t.Fatalf("allocated %d bytes for metadata bounded by %d", alloc, MaxMetadataBytes)
		}
		if len(stream) >= 4 {
			n := binary.BigEndian.Uint32(stream[:4])
			if (n == 0 || n > MaxMetadataBytes) && (err == nil || src.n != 4) {
				t.Fatalf("declared %d: err=%v consumed=%d", n, err, src.n)
			}
			if src.n > 4+int(min(n, MaxMetadataBytes)) {
				t.Fatalf("consumed %d bytes past the frame", src.n)
			}
		}
		if err != nil {
			if !reflect.DeepEqual(dest, before) || dest.Descriptor != &sentinelDescriptor {
				t.Fatal("refused frame changed the destination")
			}
			return
		}
		body := stream[4:src.n]
		var fresh Status
		strict := json.NewDecoder(bytes.NewReader(body))
		strict.DisallowUnknownFields()
		if strict.Decode(&fresh) != nil || !sameJSON(fresh, dest) {
			t.Fatal("accepted frame kept state from the previous destination")
		}
		var wire bytes.Buffer
		if e := WriteMetadata(&wire, dest); e == nil {
			var back Status
			if ReadMetadata(&wire, &back) != nil || !sameJSON(back, dest) {
				t.Fatal("metadata does not round trip")
			}
		}
		trimmed := bytes.TrimRight(body, " \t\r\n")
		if len(trimmed) > 2 && trimmed[len(trimmed)-1] == '}' && len(trimmed)+24 <= MaxMetadataBytes {
			extended := append(append([]byte{}, trimmed[:len(trimmed)-1]...), []byte(`,"fuzz_unknown_member":1}`)...)
			var x Status
			if ReadMetadata(bytes.NewReader(metadataFrame(extended)), &x) == nil {
				t.Fatalf("unknown member accepted: %s", extended)
			}
		}
	})
}

// FuzzReceivePayload feeds peer-controlled chunk frames to the payload reader
// (host get from the guest, gateway, user client and guest bridge). Frames
// may be arbitrary or a valid encoding spliced with arbitrary bytes. The
// reader must never write more than the descriptor's size, must use a fixed
// chunk buffer regardless of declared chunk lengths, and may succeed only
// with exactly the described bytes; a valid encoding always round-trips.
func FuzzReceivePayload(f *testing.F) {
	f.Add([]byte("hello"), []byte{}, uint16(0))
	f.Add([]byte{}, []byte{}, uint16(0))
	f.Add(bytes.Repeat([]byte{0x82}, 3000), []byte{0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}, uint16(0))
	f.Add([]byte("abc"), []byte{0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0}, uint16(1))
	f.Add([]byte("abc"), []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0}, uint16(2))
	f.Fuzz(func(t *testing.T, content, tail []byte, cut uint16) {
		if len(content) > 1<<20 {
			return
		}
		d := wireDescriptor(content)
		var valid bytes.Buffer
		if e := SendPayload(&valid, bytes.NewReader(content), d); e != nil {
			t.Fatalf("send: %v", e)
		}
		// Round trip of the unmodified encoding.
		var out bytes.Buffer
		if e := ReceivePayload(&out, bytes.NewReader(valid.Bytes()), d); e != nil || !bytes.Equal(out.Bytes(), content) {
			t.Fatalf("valid payload refused: %v", e)
		}
		k := 0
		if valid.Len() > 0 {
			k = int(cut) % (valid.Len() + 1)
		}
		stream := append(append([]byte{}, valid.Bytes()[:k]...), tail...)
		src := &fuzzCountingReader{r: bytes.NewReader(stream)}
		w := &hashingWriter{h: sha256.New()}
		var err error
		alloc := fuzzAllocated(func() { err = ReceivePayload(w, src, d) })
		if alloc > 4*MaxChunkBytes+(64<<10) {
			t.Fatalf("allocated %d bytes with a %d-byte chunk bound", alloc, MaxChunkBytes)
		}
		if w.n > d.Size {
			t.Fatalf("wrote %d bytes for a %d-byte descriptor", w.n, d.Size)
		}
		if err == nil && (w.n != d.Size || hex.EncodeToString(w.h.Sum(nil)) != d.ContentSHA256) {
			t.Fatal("accepted bytes other than the described content")
		}
		if err == nil && src.n > len(stream) {
			t.Fatal("consumed past the stream")
		}
	})
}

// sameJSON compares encodings: decoding cannot preserve nil-versus-empty
// slices or time.Location pointers, which DeepEqual would report.
func sameJSON(a, b any) bool {
	x, e1 := json.Marshal(a)
	y, e2 := json.Marshal(b)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}
