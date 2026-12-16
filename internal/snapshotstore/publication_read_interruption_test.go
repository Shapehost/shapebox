package snapshotstore

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// A lost data response must not count toward the five integrity failures
// that end a managed restore. A complete but short object is different.
func TestSDKRestoreAfterInterruptedDataGET(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			objects := &fixture{objects: map[string][]byte{}}
			origin := httptest.NewServer(http.HandlerFunc(objects.serve))
			defer origin.Close()
			source, err := New(config(origin.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			publisher, err := snapshotpublication.New(source)
			if err != nil {
				t.Fatal(err)
			}
			root, data := bytes.Repeat([]byte("root"), 8192), bytes.Repeat([]byte("data"), 8192)
			id := strings.Repeat("c", 32)
			spec, publish := sdkPairPublisher(t.Context(), publisher, version, id, root, data)
			pin, err := publish()
			if err != nil {
				t.Fatal(err)
			}
			clear(root)
			clear(data)
			origin.Close()
			replica := &fixture{objects: map[string][]byte{}}
			objects.mu.Lock()
			for k, v := range objects.objects {
				replica.objects[k] = bytes.Clone(v)
				clear(v)
			}
			clear(objects.objects)
			objects.mu.Unlock()

			var gets atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("unexpected restore request %s", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				n := gets.Add(1)
				attempt := (n-1)/3 + 1
				if n%3 != 0 || attempt > 6 {
					replica.serve(w, r)
					return
				}
				// Ordered reconstruction reads the manifest, root, then data.
				encoding := "raw"
				if version == snapshotexport.VersionV2 {
					encoding = "gzip"
				}
				body := replica.objects[r.URL.Path]
				if !strings.Contains(r.URL.Path, "/chunks/"+encoding+"/") || len(body) < 2 {
					t.Error("expected encoded data object")
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				part := body[:len(body)/2]
				if attempt == 6 {
					// The sixth attempt receives a complete short object.
					w.Header().Set("Content-Length", fmt.Sprint(len(part)))
					w.Write(part)
					return
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				w.Write(part)
				if err := http.NewResponseController(w).Flush(); err != nil {
					t.Error(err)
				}
				panic(http.ErrAbortHandler)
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
			for attempt := 1; attempt <= 7; attempt++ {
				rootOut := make(scratch, spec.Root.Bytes)
				dataOut := scratch(bytes.Repeat([]byte{0xff}, int(spec.Data.Bytes)))
				before := bytes.Clone(dataOut)
				got, err := engine.RestoreVersionedPinnedToScratch(t.Context(), spec, id, version, pin, rootOut, dataOut)
				if gets.Load() != int32(3*attempt) || hash(rootOut) != spec.Root.SHA256 {
					t.Fatalf("attempt %d failed before data read or retried a GET", attempt)
				}
				if attempt == 7 {
					if err != nil || got.ManifestSHA256 != pin || got.ID != id || got.Version != version || hash(dataOut) != spec.Data.SHA256 {
						t.Fatal("repair did not recover the verified pair", err)
					}
					continue
				}
				want := ErrUnavailable
				if attempt == 6 {
					want = snapshotexport.ErrIntegrity
				}
				if !errors.Is(err, want) || errors.Is(err, snapshotexport.ErrIntegrity) != (attempt == 6) || errors.Is(err, snapshotpublication.ErrNotFound) {
					t.Fatalf("attempt %d got %v, want %v", attempt, err, want)
				}
				if got != (snapshotpublication.VersionedPublication{}) || !bytes.Equal(dataOut, before) {
					t.Fatal("partial publication or unverified data returned")
				}
			}
		})
	}
}

// No restore GET requests a range. Even a prefix matching every pinned byte
// cannot establish the complete object's length when the server says more exists.
func TestSDKRestoreRefusesUnrequestedRanges(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			objects := &fixture{objects: map[string][]byte{}}
			origin := httptest.NewServer(http.HandlerFunc(objects.serve))
			defer origin.Close()
			source, err := New(config(origin.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			publisher, err := snapshotpublication.New(source)
			if err != nil {
				t.Fatal(err)
			}
			id := strings.Repeat("c", 32)
			spec, publish := sdkPairPublisher(t.Context(), publisher, version, id, bytes.Repeat([]byte("root"), 8192), bytes.Repeat([]byte("data"), 8192))
			pin, err := publish()
			if err != nil {
				t.Fatal(err)
			}
			origin.Close()
			for _, tc := range []struct {
				name   string
				get    int32
				status int
				short  bool
			}{
				{"partial manifest", 1, http.StatusPartialContent, true},
				{"partial data", 3, http.StatusPartialContent, true},
				{"matching prefix", 3, http.StatusOK, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var gets atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method != http.MethodGet || r.Header.Get("Range") != "" {
							t.Error("expected full-object GET")
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						if gets.Add(1) != tc.get {
							objects.serve(w, r)
							return
						}
						body := objects.objects[r.URL.Path]
						total := len(body) + 1
						if tc.short {
							total = len(body)
							body = body[:len(body)/2]
						}
						w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(body)-1, total))
						w.Header().Set("Content-Length", fmt.Sprint(len(body)))
						w.WriteHeader(tc.status)
						w.Write(body)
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
					restore := func() (snapshotpublication.VersionedPublication, scratch, scratch, error) {
						root, data := make(scratch, spec.Root.Bytes), make(scratch, spec.Data.Bytes)
						got, err := engine.RestoreVersionedPinnedToScratch(t.Context(), spec, id, version, pin, root, data)
						return got, root, data, err
					}
					got, root, data, err := restore()
					if !errors.Is(err, ErrUnavailable) || errors.Is(err, snapshotexport.ErrIntegrity) || errors.Is(err, snapshotpublication.ErrConflict) ||
						got != (snapshotpublication.VersionedPublication{}) || gets.Load() != tc.get || !bytes.Equal(data, make([]byte, len(data))) ||
						(tc.get == 1 && !bytes.Equal(root, make([]byte, len(root)))) {
						t.Fatal("range response did not stop restore as unavailable", err)
					}
					got, root, data, err = restore()
					if err != nil || got.ManifestSHA256 != pin || hash(root) != spec.Root.SHA256 || hash(data) != spec.Data.SHA256 {
						t.Fatal("full GET retry failed", err)
					}
				})
			}
		})
	}
}
