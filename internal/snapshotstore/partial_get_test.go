package snapshotstore

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Valid XML is insufficient when the HTTP response describes only a range.
// Keep the body usable so the SDK would otherwise act on the partial result.
func TestPartialControlGETs(t *testing.T) {
	for _, fault := range []string{"versioning", "object-lock", "manifest absence", "manifest list", "chunk list", "uploads"} {
		t.Run(fault, func(t *testing.T) {
			chunk := "lab/snapshots/projects/project-a/chunks/raw/" + strings.Repeat("a", 64)
			f := &maintenanceFixture{objects: map[string][]byte{chunk: []byte("x")}, pageSize: 10,
				uploads: []multipartUpload{{chunk, "old", time.Now().Add(-48 * time.Hour)}}}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("unexpected mutation %s", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				q := r.URL.Query()
				response := httptest.NewRecorder()
				var kind string
				switch {
				case q.Has("versioning"):
					kind = "versioning"
					fmt.Fprint(response, versioningEnabled)
				case q.Has("object-lock"):
					kind = "object-lock"
					fmt.Fprint(response, lockGovernance)
				default:
					f.serve(response, r)
					switch {
					case q.Has("uploads"):
						kind = "uploads"
					case strings.HasSuffix(q.Get("prefix"), "/publications/"):
						kind = "manifest list"
					case strings.HasSuffix(q.Get("prefix"), "/chunks/"):
						kind = "chunk list"
					default:
						kind = "manifest absence"
					}
				}
				w.Header().Set("Content-Type", "application/xml")
				if kind == fault {
					n := response.Body.Len()
					w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", n-1, n+1))
					if kind == "manifest list" || kind == "uploads" {
						response.Code = http.StatusPartialContent
					}
				}
				w.WriteHeader(response.Code)
				w.Write(response.Body.Bytes())
			}))
			defer server.Close()
			store, err := New(config(server.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			switch fault {
			case "versioning", "object-lock":
				want := BucketProtection{Versioning: ProtectionUnknown, ObjectLock: ProtectionEnabled, ObjectLockMode: "GOVERNANCE"}
				if fault == "object-lock" {
					want = BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionUnknown}
				}
				if got, err := store.BucketProtection(t.Context()); err != nil || got != want {
					t.Fatal("partial bucket evidence", got, err)
				}
			case "uploads":
				var cursor MultipartCursor
				got, err := store.SweepMultipart(t.Context(), 24*time.Hour, &cursor)
				if !errors.Is(err, ErrUnavailable) || got != (MultipartCleanup{}) || cursor != (MultipartCursor{}) {
					t.Fatal("partial upload listing advanced cleanup", got, err)
				}
			default:
				engine, err := snapshotpublication.New(store)
				if err != nil {
					t.Fatal(err)
				}
				id := strings.Repeat("b", 32)
				spec, _ := sdkPairPublisher(t.Context(), engine, snapshotexport.Version, id, []byte("root"), []byte("data"))
				plan := snapshotpublication.CollectionPlan{Sweep: true, Target: snapshotpublication.ManifestRef{
					ID: id, Version: snapshotexport.Version, Source: spec,
				}}
				report, err := engine.Collect(t.Context(), store, plan)
				if !errors.Is(err, snapshotpublication.ErrRetained) || !errors.Is(err, ErrUnavailable) ||
					report.DeletedChunks != 0 || report.ManifestDeleted || report.ManifestAbsenceChecked {
					t.Fatal("partial evidence allowed collection", report, err)
				}
			}
		})
	}
}
