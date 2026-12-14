package snapshotstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

func TestSDKPublicationResumesAfterStorageFull(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			f := &fixture{objects: map[string][]byte{}}
			var chunks, manifests atomic.Int32
			var failedKey atomic.Pointer[string]
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					if strings.Contains(r.URL.Path, "/publications/") {
						manifests.Add(1)
					} else if chunks.Add(1) == 2 {
						path := r.URL.Path
						failedKey.Store(&path)
						errorXML(w, http.StatusInsufficientStorage, "InsufficientStorage")
						return
					}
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
			ctx := context.Background()
			id := strings.Repeat("c", 32)
			root, data := bytes.Repeat([]byte("root"), 8192), bytes.Repeat([]byte("data"), 8192)
			spec := snapshotexport.SourceSpec{
				ProjectID: "project-a", SnapshotID: strings.Repeat("a", 32), SourceManifestSHA256: strings.Repeat("b", 64),
				Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: hash(root)},
				Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: hash(data)},
			}
			publish := func() (string, error) {
				if version == snapshotexport.VersionV2 {
					p, err := engine.PublishV2(ctx, spec, id, snapshotexport.EncoderProfileV2, bytes.NewReader(root), bytes.NewReader(data))
					return p.ManifestSHA256, err
				}
				p, err := engine.Publish(ctx, spec, id, bytes.NewReader(root), bytes.NewReader(data))
				return p.ManifestSHA256, err
			}
			if pin, err := publish(); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrStorageFull) || pin != "" || manifests.Load() != 0 {
				t.Fatalf("failed chunk yielded %v and %d manifest PUTs", err, manifests.Load())
			}
			pin, err := publish()
			if err != nil || chunks.Load() != 3 || manifests.Load() != 1 {
				t.Fatalf("retry yielded %v, %d chunk attempts and %d manifest PUTs", err, chunks.Load(), manifests.Load())
			}
			rootOut, dataOut := make(scratch, len(root)), make(scratch, len(data))
			_, err = engine.RestoreVersionedPinnedToScratch(ctx, spec, id, version, pin, rootOut, dataOut)
			if err != nil || !bytes.Equal(root, rootOut) || !bytes.Equal(data, dataOut) {
				t.Fatal("reconstruction after retry failed", err)
			}

			// The destination gets a byte copy, never the source endpoint or disks.
			clear(rootOut)
			clear(dataOut)
			server.Close()
			clear(root)
			clear(data)
			if len(f.objects) != 3 || len(f.badHeaders) != 0 {
				t.Fatal("unexpected source inventory or request headers", len(f.objects), f.badHeaders)
			}
			replica := make(map[string][]byte)
			for key, raw := range f.objects {
				replica[key] = bytes.Clone(raw)
				clear(raw)
			}
			clear(f.objects)
			key := failedKey.Load()
			if key == nil || len(replica[*key]) == 0 {
				t.Fatal("retry did not store the failed chunk at its original key")
			}
			encoding := "raw"
			if version == snapshotexport.VersionV2 {
				encoding = "gzip"
			}
			if !strings.Contains(*key, "/chunks/"+encoding+"/") {
				t.Fatalf("expected a %s data object, got %s", encoding, *key)
			}
			testReplicaRestore(t, replica, *key, spec, id, version, pin)
		})
	}
}

func testReplicaRestore(t *testing.T, replica map[string][]byte, dataKey string, spec snapshotexport.SourceSpec, id string, version int, pin string) {
	t.Helper()
	for _, tc := range []struct {
		name string
		want error
	}{
		{"missing", snapshotpublication.ErrNotFound},
		{"corrupt", snapshotexport.ErrIntegrity},
		{"intact", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, dest := newFixture(t)
			for k, raw := range replica {
				dest.objects[k] = bytes.Clone(raw)
			}
			switch tc.name {
			case "missing":
				delete(dest.objects, dataKey)
			case "corrupt":
				raw := dest.objects[dataKey]
				raw[len(raw)/2] ^= 1
			}
			engine, err := snapshotpublication.New(store)
			if err != nil {
				t.Fatal(err)
			}
			root := make(scratch, spec.Root.Bytes)
			data := make(scratch, spec.Data.Bytes)
			got, err := engine.RestoreVersionedPinnedToScratch(t.Context(), spec, id, version, pin, root, data)
			if !errors.Is(err, tc.want) || hash(root) != spec.Root.SHA256 {
				t.Fatalf("restore error %v, want %v with a complete root disk", err, tc.want)
			}
			if tc.want != nil {
				if got != (snapshotpublication.VersionedPublication{}) || !bytes.Equal(data, make([]byte, len(data))) {
					t.Fatal("accepted a partial restore or wrote unverified data")
				}
			} else if got.ManifestSHA256 != pin || got.ID != id || got.Version != version || hash(data) != spec.Data.SHA256 {
				t.Fatal("restored publication or data disk differs")
			}
			dest.mu.Lock()
			defer dest.mu.Unlock()
			if dest.puts != 0 || dest.gets != 3 || len(dest.badHeaders) != 0 {
				t.Fatalf("replica PUTs %d GETs %d bad headers %v", dest.puts, dest.gets, dest.badHeaders)
			}
		})
	}
}
