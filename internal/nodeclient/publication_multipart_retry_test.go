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
	var aborted atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := aborted.Load()
		key := fmt.Sprintf("%sprojects/project-a/chunks/raw/%064x", prefix, n)
		id := fmt.Sprintf("upload-%d", n)
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && q.Has("uploads") && q.Get("prefix") == prefix:
			if n == 10 && q.Get("key-marker") != "" {
				t.Error("listing continued beyond the page bound")
			}
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<ListMultipartUploadsResult><IsTruncated>%t</IsTruncated>
<NextKeyMarker>%s</NextKeyMarker><NextUploadIdMarker>%s</NextUploadIdMarker>
<Upload><Key>%s</Key><UploadId>%s</UploadId><Initiated>2020-01-01T00:00:00Z</Initiated></Upload>
</ListMultipartUploadsResult>`, n < 10, key, id, key, id)
		case r.Method == http.MethodDelete && r.URL.Path == "/snapshot-test/"+key && q.Get("uploadId") == id:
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
