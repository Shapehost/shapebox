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

// An upload identity has only one initiation time. Never use an ambiguous
// listing to abort the upload, even if its first observation looks stale.
func TestMultipartConflictingAge(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		for _, name := range []string{"stale first", "recent first", "zero time", "same age"} {
			t.Run(fmt.Sprintf("fallback=%t/%s", fallback, name), func(t *testing.T) {
				s, f := newMaintenanceFixture(t)
				f.minioUploads = fallback
				f.pageSize = 1000
				now := time.Now().UTC().Truncate(time.Second)
				s.now = func() time.Time { return now }
				chunk := "lab/snapshots/" + key([]byte("retained"))
				stale := multipartUpload{chunk, "shared", now.Add(-2 * MinMultipartAge)}
				recent := multipartUpload{chunk, "shared", now}
				switch name {
				case "stale first":
					f.uploads = []multipartUpload{stale, recent}
				case "recent first":
					f.uploads = []multipartUpload{recent, stale}
				case "zero time":
					f.uploads = []multipartUpload{{chunk, "unknown", time.Time{}}}
				case "same age":
					f.uploads = []multipartUpload{stale, stale}
				}
				var cursor MultipartCursor
				r, err := s.SweepMultipart(t.Context(), MinMultipartAge, &cursor)
				if !errors.Is(err, ErrUnavailable) || r.Aborted != 0 || len(f.aborted) != 0 || cursor != (MultipartCursor{}) {
					t.Fatalf("untrusted age led to %+v, %v, %d aborts", r, err, len(f.aborted))
				}
			})
		}
	}
}

func TestMultipartConflictingAgeAcrossPages(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("fallback=%t", fallback), func(t *testing.T) {
			chunk := "lab/snapshots/" + key([]byte("retained"))
			now := time.Now().UTC().Truncate(time.Second)
			var pages, mutations atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					mutations.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				q := r.URL.Query()
				w.Header().Set("Content-Type", "application/xml")
				fmt.Fprint(w, "<ListMultipartUploadsResult>")
				defer fmt.Fprint(w, "</ListMultipartUploadsResult>")
				if fallback && q.Has("prefix") {
					fmt.Fprint(w, "<IsTruncated>false</IsTruncated>")
					return
				}
				pages.Add(1)
				stamp := now
				if !q.Has("upload-id-marker") {
					stamp = now.Add(-2 * MinMultipartAge)
					fmt.Fprintf(w, "<IsTruncated>true</IsTruncated><NextKeyMarker>%s</NextKeyMarker><NextUploadIdMarker>shared</NextUploadIdMarker>", chunk)
				} else {
					fmt.Fprint(w, "<IsTruncated>false</IsTruncated>")
				}
				fmt.Fprintf(w, "<Upload><Key>%s</Key><UploadId>shared</UploadId><Initiated>%s</Initiated></Upload>", chunk, stamp.Format(time.RFC3339))
			}))
			defer server.Close()
			s, err := New(config(server.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			s.now = func() time.Time { return now }
			var cursor MultipartCursor
			report, err := s.SweepMultipart(t.Context(), MinMultipartAge, &cursor)
			if !errors.Is(err, ErrUnavailable) || pages.Load() != 2 || mutations.Load() != 0 || report.Aborted != 0 || cursor != (MultipartCursor{}) {
				t.Fatal(report, err, pages.Load(), mutations.Load())
			}
		})
	}
}

// S3 orders uploads at one key by initiation time. The continuation ID
// can decrease lexically while the provider advances to the next upload.
func TestMultipartOpaqueUploadMarkers(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("fallback=%t", fallback), func(t *testing.T) {
			const prefix = "lab/snapshots/"
			chunk := prefix + key([]byte("retained"))
			now := time.Now().UTC().Truncate(time.Second)
			ids := []string{"z-first", "m-second", "a-third"}
			var pages, aborts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.Method == http.MethodDelete {
					if pages.Load() != 3 || r.URL.Path != "/snapshot-test/"+chunk || q.Get("uploadId") != ids[0] {
						t.Error("unexpected or premature abort")
					}
					aborts.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if r.Method != http.MethodGet || !q.Has("uploads") {
					t.Error("unexpected multipart request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/xml")
				fmt.Fprint(w, "<ListMultipartUploadsResult>")
				defer fmt.Fprint(w, "</ListMultipartUploadsResult>")
				if fallback && q.Get("prefix") == prefix {
					fmt.Fprint(w, "<IsTruncated>false</IsTruncated>")
					return
				}
				i := int(pages.Add(1)) - 1
				if i >= len(ids) {
					t.Error("unexpected extra page")
					return
				}
				if i > 0 && (q.Get("key-marker") != chunk || q.Get("upload-id-marker") != ids[i-1]) {
					t.Error("opaque marker not preserved")
				}
				more := i+1 < len(ids)
				fmt.Fprintf(w, "<IsTruncated>%t</IsTruncated>", more)
				if more {
					fmt.Fprintf(w, "<NextKeyMarker>%s</NextKeyMarker><NextUploadIdMarker>%s</NextUploadIdMarker>", chunk, ids[i])
				}
				stamp := now.Add(-MinMultipartAge).Add(time.Duration(i-1) * time.Second)
				fmt.Fprintf(w, "<Upload><Key>%s</Key><UploadId>%s</UploadId><Initiated>%s</Initiated></Upload>", chunk, ids[i], stamp.Format(time.RFC3339))
			}))
			defer server.Close()
			s, err := New(config(server.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			s.now = func() time.Time { return now }
			var cursor MultipartCursor
			report, err := s.SweepMultipart(t.Context(), MinMultipartAge, &cursor)
			want := MultipartCleanup{Listed: 3, Aborted: 1, SkippedRecent: 2, Unprefixed: fallback}
			if err != nil || report != want || pages.Load() != 3 || aborts.Load() != 1 || cursor != (MultipartCursor{}) {
				t.Fatal(report, err, pages.Load(), aborts.Load())
			}
		})
	}
}
