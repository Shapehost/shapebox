package snapshotstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

type scratch []byte

func (s scratch) WriteAt(p []byte, offset int64) (int, error) {
	if offset < 0 || offset > int64(len(s)) || int64(len(p)) > int64(len(s))-offset {
		return 0, io.ErrShortWrite
	}
	return copy(s[offset:], p), nil
}

func TestSDKPublicationAmbiguousWriteAndRestore(t *testing.T) {
	f := &fixture{objects: map[string][]byte{}}
	var loseFirst atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" && strings.Contains(r.URL.Path, "/chunks/raw/") && loseFirst.CompareAndSwap(false, true) {
			// Store the object, then lose its successful response. The SDK has
			// no automatic retry; the engine must verify this same immutable key.
			f.serve(httptest.NewRecorder(), r)
			errorXML(w, 503, "SlowDown")
			return
		}
		f.serve(w, r)
	}))
	defer server.Close()
	store, err := New(config(server.URL), credentials())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	engine, err := snapshotpublication.New(store)
	if err != nil {
		t.Fatal(err)
	}
	root := append(make([]byte, snapshotexport.ChunkBytes), []byte("captured-root")...)
	data := []byte("captured-data")
	spec := snapshotexport.SourceSpec{ProjectID: "project-a", SnapshotID: strings.Repeat("a", 32), SourceManifestSHA256: strings.Repeat("b", 64), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: hash(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: hash(data)}}
	id := strings.Repeat("c", 32)
	ctx := context.Background()
	first, err := engine.Publish(ctx, spec, id, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil || !loseFirst.Load() {
		t.Fatal("ambiguous write was not reconciled", err)
	}
	replay, err := engine.Publish(ctx, spec, id, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil || first.ManifestSHA256 != replay.ManifestSHA256 {
		t.Fatal("conditional replay changed publication", err)
	}
	if _, err = engine.Verify(ctx, spec, id); err != nil {
		t.Fatal(err)
	}
	rootOut, dataOut := scratch(bytes.Repeat([]byte{0xff}, len(root))), scratch(bytes.Repeat([]byte{0xff}, len(data)))
	if _, err = engine.RestoreToScratch(ctx, spec, id, rootOut, dataOut); err != nil || !bytes.Equal(rootOut, root) || !bytes.Equal(dataOut, data) {
		t.Fatal("SDK reconstruction differed", err)
	}
	f.mu.Lock()
	if len(f.objects) != 3 || len(f.badHeaders) != 0 {
		t.Fatal("unexpected objects or wire contract", len(f.objects), f.badHeaders)
	}
	for key := range f.objects {
		if strings.HasSuffix(key, "/chunks/raw/"+hash(data)) {
			corrupt := append([]byte(nil), data...)
			corrupt[0] ^= 0xff
			f.objects[key] = corrupt
		}
	}
	f.mu.Unlock()
	if _, err = engine.Verify(ctx, spec, id); !errors.Is(err, snapshotexport.ErrIntegrity) {
		t.Fatal("corrupt remote object accepted", err)
	}
}
