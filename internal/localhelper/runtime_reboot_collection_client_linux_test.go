package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// collectionReceiptBody encodes a RebootCollectionResult exactly as the helper
// does (json.Encoder, trailing newline) padded to exactly size bytes.
func collectionReceiptBody(t *testing.T, size int) []byte {
	t.Helper()
	r := hostruntime.RebootCollectionResult{Version: 1, Resources: []hostruntime.RebootCollectionResource{{Type: "directory"}}}
	encode := func() []byte {
		var b bytes.Buffer
		if err := json.NewEncoder(&b).Encode(r); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	r.Resources[0].Path = strings.Repeat("a", size-len(encode()))
	body := encode()
	if len(body) != size {
		t.Fatal("receipt body size", len(body), size)
	}
	return body
}

// CKP-13: the collection receipt arrives only after the helper deleted the
// storage. The client admits a receipt up to the contract-derived bound on
// the exact collection route (the largest valid receipt is checked against
// that bound in hostruntime), refuses one byte more, and leaves every other
// route on its own bound.
func TestRebootCollectionClientAdmitsLargestReceipt(t *testing.T) {
	limit := hostruntime.MaxRebootCollectionResultBytes
	if limit <= 1<<20 {
		t.Fatal("collection bound not above the largest generic route bound", limit)
	}
	request := func(t *testing.T, path string, body []byte) (hostruntime.RebootCollectionResult, error) {
		t.Helper()
		socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}))
		var got hostruntime.RebootCollectionResult
		err := helperRequest(context.Background(), socket, uint32(os.Geteuid()), 30*time.Second, http.MethodPost, path, strings.NewReader("{}"), &got)
		return got, err
	}
	got, err := request(t, rebootCollectionPath, collectionReceiptBody(t, limit))
	if err != nil || got.Version != 1 || len(got.Resources) != 1 || len(got.Resources[0].Path) < limit-1024 {
		t.Fatal("largest collection receipt refused", err)
	}
	if _, err = request(t, rebootCollectionPath, collectionReceiptBody(t, limit+1)); err == nil {
		t.Fatal("collection receipt beyond the bound accepted")
	}
	// The exception is exact: neighbouring routes keep the generic bound.
	for _, path := range []string{rebootRetirementPath, rebootCollectionPath + "-lookup", rebootCollectionPath + "/"} {
		if _, err = request(t, path, collectionReceiptBody(t, responseLimit+1)); err == nil {
			t.Fatal("generic bound lifted for", path)
		}
		if _, err = request(t, path, collectionReceiptBody(t, responseLimit)); err != nil {
			t.Fatal("generic bound shrunk for", path, err)
		}
	}
}
