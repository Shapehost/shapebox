package snapshotstore

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A 503 cannot establish whether the provider applied an abort. A fresh
// sweeper must list the remaining upload IDs, even when they share one key.
func TestAbortStaleMultipartRetryAfterAmbiguousResponse(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		for _, applied := range []bool{false, true} {
			t.Run(fmt.Sprintf("fallback=%t/applied=%t", fallback, applied), func(t *testing.T) {
				now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
				cutoff := now.Add(-MinMultipartAge)
				completed := []byte("completed object")
				chunk := "lab/snapshots/" + key(completed)
				f := &maintenanceFixture{
					objects:      map[string][]byte{chunk: bytes.Clone(completed)},
					minioUploads: fallback,
					pageSize:     1000,
					uploads: []multipartUpload{
						{chunk, "first", cutoff.Add(-2 * time.Second)},
						{chunk, "second", cutoff.Add(-time.Second)},
						{chunk, "boundary", cutoff},
						{chunk, "recent", cutoff.Add(time.Second)},
					},
				}
				var injected atomic.Bool
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodDelete && r.URL.Query().Get("uploadId") == "first" && injected.CompareAndSwap(false, true) {
						if applied {
							f.serve(httptest.NewRecorder(), r)
						}
						errorXML(w, http.StatusServiceUnavailable, "SlowDown")
						return
					}
					f.serve(w, r)
				}))
				defer server.Close()

				sweep := func() (MultipartCleanup, error) {
					t.Helper()
					store, err := New(config(server.URL), credentials())
					if err != nil {
						t.Fatal(err)
					}
					defer store.Close()
					store.now = func() time.Time { return now }
					return store.AbortStaleMultipartUploads(t.Context(), MinMultipartAge)
				}
				report, err := sweep()
				if !injected.Load() || !errors.Is(err, ErrUnavailable) || report != (MultipartCleanup{Listed: 1, Unprefixed: fallback}) {
					t.Fatalf("ambiguous response: %+v, %v", report, err)
				}
				left := uploadsLeft(f)
				if left["first"] == applied || !left["second"] || !left["recent"] || !left["boundary"] {
					t.Fatalf("unexpected uploads after first attempt: %v", left)
				}

				remaining := 2
				if applied {
					remaining--
				}
				for _, expected := range []int{remaining, 0} {
					report, err = sweep()
					want := MultipartCleanup{Listed: expected + 2, Aborted: expected, SkippedRecent: 2, Unprefixed: fallback}
					if err != nil || report != want {
						t.Fatalf("repeat sweep: got %+v, %v; want %+v", report, err, want)
					}
					left = uploadsLeft(f)
					if len(left) != 2 || !left["recent"] || !left["boundary"] {
						t.Fatalf("unexpected remaining uploads: %v", left)
					}
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if len(f.aborted) != 2 || len(f.deleted) != 0 || !bytes.Equal(f.objects[chunk], completed) {
					t.Fatalf("aborts %v, object deletes %v, completed object %q", f.aborted, f.deleted, f.objects[chunk])
				}
			})
		}
	}
}
