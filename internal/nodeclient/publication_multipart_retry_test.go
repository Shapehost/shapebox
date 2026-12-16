package nodeclient

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// One stale upload per page, with one more page than the store can process
// in a single sweep. A fresh listing must pick up the remaining upload.
func TestPublicationMultipartRetriesTruncatedSweep(t *testing.T) {
	const prefix = "lab/snapshots/"
	var listed, aborted atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The collector validates the entire bounded listing before aborting.
		// Advance pages independently of the number of completed aborts.
		keyFor := func(n int32) string { return fmt.Sprintf("%sprojects/project-a/chunks/raw/%064x", prefix, n) }
		idFor := func(n int32) string { return fmt.Sprintf("upload-%d", n) }
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && q.Has("uploads") && q.Get("prefix") == prefix:
			n := listed.Add(1) - 1
			if n > 10 || (n == 10 && aborted.Load() != 10) {
				t.Error("listing continued beyond the page bound")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if n == 0 || n == 10 {
				if q.Has("key-marker") || q.Has("upload-id-marker") {
					t.Error("expected a fresh listing")
				}
			} else if q.Get("key-marker") != keyFor(n-1) || q.Get("upload-id-marker") != idFor(n-1) {
				t.Errorf("wrong continuation for page %d", n+1)
			}
			key, id := keyFor(n), idFor(n)
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<ListMultipartUploadsResult><IsTruncated>%t</IsTruncated>
<NextKeyMarker>%s</NextKeyMarker><NextUploadIdMarker>%s</NextUploadIdMarker>
<Upload><Key>%s</Key><UploadId>%s</UploadId><Initiated>2020-01-01T00:00:00Z</Initiated></Upload>
</ListMultipartUploadsResult>`, n < 10, key, id, key, id)
		case r.Method == http.MethodDelete:
			n := aborted.Load()
			if listed.Load() != max(int32(10), n+1) || r.URL.Path != "/snapshot-test/"+keyFor(n) || q.Get("uploadId") != idFor(n) {
				t.Errorf("unexpected abort %d after %d pages", n, listed.Load())
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			aborted.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	c := &Client{}
	opens, closes := 0, 0
	settings := publicationBackendSettings{Role: machines.PublicationRoleCollector, Open: func(context.Context) (snapshotpublication.Backend, func(), error) {
		opens++
		store, err := snapshotstore.New(snapshotstore.Config{Bucket: "snapshot-test", Prefix: "lab/snapshots", Region: "us-east-1", Endpoint: server.URL, AllowLoopbackHTTP: true},
			aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "test-access", SecretAccessKey: "test-secret"}, nil
			}))
		if err != nil {
			return nil, nil, err
		}
		return store, func() { store.Close(); closes++ }, nil
	}}
	run := func() error { return c.sweepPublicationMultipart(t.Context(), settings) }
	if err := run(); err == nil || err.Error() != "publication multipart sweep incomplete" || aborted.Load() != 10 || closes != 1 || len(c.publicationTransfer.slot) != 0 {
		t.Fatalf("truncated sweep: error=%v aborted=%d closes=%d", err, aborted.Load(), closes)
	}
	if err := run(); err != nil || opens != 1 {
		t.Fatalf("immediate retry: error=%v opens=%d", err, opens)
	}
	c.publicationMultipartSweep = time.Now().Add(-publicationMultipartInterval)
	if err := run(); err != nil || aborted.Load() != 11 || closes != 2 || len(c.publicationTransfer.slot) != 0 {
		t.Fatalf("next sweep: error=%v aborted=%d closes=%d", err, aborted.Load(), closes)
	}
}

// A collector opens a fresh store each interval. Recent uploads sharing an
// object key must not hide an older upload under the next key forever.
func TestPublicationMultipartSkipsUnchangedRange(t *testing.T) {
	const prefix = "lab/snapshots/"
	first := fmt.Sprintf("%sprojects/project-a/chunks/raw/%064x", prefix, 1)
	last := fmt.Sprintf("%sprojects/project-a/chunks/raw/%064x", prefix, 2)
	var aborted, listed atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == "GET" && q.Has("uploads") && q.Get("prefix") == prefix:
			n := listed.Add(1)
			if n > 1 && (q.Get("key-marker") != first || q.Get("upload-id-marker") != fmt.Sprint(n-1)) {
				t.Error("wrong continuation")
			}
			if n > 11 {
				t.Error("unexpected extra page")
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			if n == 11 {
				fmt.Fprintf(w, `<ListMultipartUploadsResult><IsTruncated>false</IsTruncated><Upload><Key>%s</Key><UploadId>old</UploadId><Initiated>2020-01-01T00:00:00Z</Initiated></Upload></ListMultipartUploadsResult>`, last)
				return
			}
			fmt.Fprintf(w, `<ListMultipartUploadsResult><IsTruncated>true</IsTruncated><NextKeyMarker>%s</NextKeyMarker><NextUploadIdMarker>%d</NextUploadIdMarker><Upload><Key>%s</Key><UploadId>%d</UploadId><Initiated>%s</Initiated></Upload></ListMultipartUploadsResult>`, first, n, first, n, time.Now().UTC().Format(time.RFC3339))
		case r.Method == "DELETE" && r.URL.Path == "/snapshot-test/"+last && q.Get("uploadId") == "old":
			aborted.Add(1)
			w.WriteHeader(204)
		default:
			t.Error("unexpected request")
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	c := &Client{}
	settings := publicationBackendSettings{Role: machines.PublicationRoleCollector, Open: func(context.Context) (snapshotpublication.Backend, func(), error) {
		store, err := snapshotstore.New(snapshotstore.Config{Bucket: "snapshot-test", Prefix: "lab/snapshots", Region: "us-east-1", Endpoint: server.URL, AllowLoopbackHTTP: true}, aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test-access", SecretAccessKey: "test-secret"}, nil
		}))
		if err != nil {
			return nil, nil, err
		}
		return store, store.Close, nil
	}}
	if err := c.sweepPublicationMultipart(t.Context(), settings); err == nil || listed.Load() != 10 || aborted.Load() != 0 {
		t.Fatal(err, listed.Load(), aborted.Load())
	}
	replacement := &Client{}
	for _, reset := range []func() error{
		func() error { return replacement.SetPublicationCredentialRole(machines.PublicationRolePublisher) },
		func() error {
			return replacement.SetPublicationBackend(machines.PublicationBackend{ID: "new", Scope: "local", ConfigSHA256: fmt.Sprintf("%064x", 1)}, settings.Open)
		},
	} {
		replacement.publicationMultipartCursor = c.publicationMultipartCursor
		saved := c.publicationMultipartCursor
		if saved == (snapshotstore.MultipartCursor{}) {
			t.Fatal("missing cursor")
		}
		if err := reset(); err != nil || replacement.publicationMultipartCursor != (snapshotstore.MultipartCursor{}) {
			t.Fatal("cursor survived replacement", err)
		}

	}
	c.publicationMultipartSweep = time.Now().Add(-publicationMultipartInterval)
	if err := c.sweepPublicationMultipart(t.Context(), settings); err != nil || listed.Load() != 11 || aborted.Load() != 1 || c.publicationMultipartCursor != (snapshotstore.MultipartCursor{}) {
		t.Fatal(err, listed.Load(), aborted.Load())
	}
}
