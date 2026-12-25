package publicationconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// The loopback fixture selects synthetic IDs and session tokens only. It
// does not verify signatures or exercise provider or systemd rotation.
func TestPublicationCredentialRotationAcrossStoreOpens(t *testing.T) {
	old := credentials{AccessKeyID: "fixture-old", SecretAccessKey: "fixture-secret-a", SessionToken: "fixture-token-a"}
	next := credentials{AccessKeyID: "fixture-new", SecretAccessKey: "fixture-secret-b", SessionToken: "fixture-token-b"}
	key := "projects/test/publications/" + strings.Repeat("a", 32) + "/manifest-v1.json"
	const object = `{"fixture":true}`
	var rotated atomic.Bool
	var refused atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		matches := func(c credentials) bool {
			return strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential="+c.AccessKeyID+"/") &&
				r.Header.Get("X-Amz-Security-Token") == c.SessionToken
		}
		if r.Method != http.MethodGet || r.URL.Path != "/ac-snapshot-lab/isolated/"+key {
			t.Error("unexpected object request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if rotated.Load() {
			if matches(old) {
				refused.Add(1)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if !matches(next) {
				t.Error("missing replacement identity")
				w.WriteHeader(http.StatusForbidden)
				return
			}
		} else if !matches(old) {
			t.Error("missing original identity")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		io.WriteString(w, object)
	}))
	defer server.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "backend.json")
	secret := filepath.Join(dir, "credentials.json")
	replace := func(name string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil || os.WriteFile(name+".new", raw, 0600) != nil || os.Rename(name+".new", name) != nil {
			t.Fatal("cannot install fixture file")
		}
	}
	replace(secret, old)
	replace(path, File{
		Destination: Destination{
			Version: 1, ID: "lab", Scope: "local", Endpoint: server.URL, Bucket: "ac-snapshot-lab",
			Prefix: "isolated", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1",
		},
		CredentialsFile: secret, Role: "publisher", ReportAccessKeyIDSHA256: true,
	})
	identity, role, report, err := ReadCollectionSettings(path)
	if err != nil || role != "publisher" || report == nil {
		t.Fatal("cannot configure fixture reporting")
	}
	checkReport := func(c credentials) {
		t.Helper()
		sum := sha256.Sum256([]byte(c.AccessKeyID))
		if got, err := report(); err != nil || got != hex.EncodeToString(sum[:]) {
			t.Fatal("report did not follow protected file")
		}
	}
	open := func() *snapshotstore.Store {
		t.Helper()
		got, store, err := Load(path)
		if err != nil {
			t.Fatal("cannot open fixture store")
		}
		t.Cleanup(store.Close)
		if got != identity {
			t.Fatal("changed publication destination")
		}
		return store
	}
	read := func(store *snapshotstore.Store) {
		t.Helper()
		body, err := store.Open(t.Context(), key)
		if err != nil {
			t.Fatal("fixture read refused")
		}
		defer body.Close()
		data, err := io.ReadAll(body)
		if err != nil || string(data) != object {
			t.Fatal("fixture object changed")
		}
	}

	checkReport(old)
	first := open()
	read(first)
	replace(secret, next)
	checkReport(next)
	// A fresh report does not change the credentials of a store in use.
	rotated.Store(true)
	if body, err := first.Open(t.Context(), key); body != nil || err != snapshotstore.ErrUnavailable || refused.Load() != 1 {
		t.Fatal("expected one refused read from the original store")
	}
	read(open())
}
