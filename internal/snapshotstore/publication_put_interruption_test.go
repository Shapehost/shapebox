package snapshotstore

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Unlike a lost acknowledgement, the server reads only a prefix and never
// commits the object. Restart the SDK and publisher after each disconnect.
func TestSDKPublicationInterruptedPUTBodies(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			f := &fixture{objects: map[string][]byte{}}
			var mu sync.Mutex
			var puts []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					mu.Lock()
					puts = append(puts, r.URL.Path)
					n := len(puts)
					mu.Unlock()
					// Accept root. Interrupt data, then accept it on replay.
					// Interrupt the manifest, then accept it on the last attempt.
					if n == 2 || n == 4 {
						if r.ContentLength < 2 || r.Header.Get("If-None-Match") != "*" {
							t.Errorf("invalid conditional PUT %d", n)
						} else if _, err := io.CopyN(io.Discard, r.Body, r.ContentLength/2); err != nil {
							t.Errorf("reading PUT %d prefix: %v", n, err)
						}
						// Take over the HTTP/1 socket so net/http cannot drain
						// the rest of the small request body during cleanup.
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Errorf("hijacking PUT %d: %v", n, err)
							return
						}
						if err := conn.Close(); err != nil {
							t.Errorf("closing PUT %d: %v", n, err)
						}
						return
					}
				}
				f.serve(w, r)
			}))
			defer server.Close()

			id := strings.Repeat("c", 32)
			root, data := bytes.Repeat([]byte("root"), 8192), bytes.Repeat([]byte("data"), 8192)
			attemptPublish := func() (snapshotexport.SourceSpec, string, error, error) {
				t.Helper()
				store, err := New(config(server.URL), credentials())
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				engine, err := snapshotpublication.New(store)
				if err != nil {
					t.Fatal(err)
				}
				spec, publish := sdkPairPublisher(t.Context(), engine, version, id, root, data)
				pin, err := publish()
				_, lookupErr := engine.LookupVersioned(t.Context(), spec, id, version)
				return spec, pin, err, lookupErr
			}
			for attempt := 1; attempt <= 2; attempt++ {
				_, pin, err, lookupErr := attemptPublish()
				if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrStorageFull) || pin != "" || !errors.Is(lookupErr, snapshotpublication.ErrNotFound) {
					t.Fatalf("attempt %d: publish=%v pin=%q lookup=%v", attempt, err, pin, lookupErr)
				}
				mu.Lock()
				count := len(puts)
				mu.Unlock()
				f.mu.Lock()
				committed := len(f.objects)
				f.mu.Unlock()
				if count != 2*attempt || committed != attempt {
					t.Fatalf("attempt %d: PUTs=%d committed=%d", attempt, count, committed)
				}
			}
			spec, pin, err, lookupErr := attemptPublish()
			if err != nil || lookupErr != nil || pin == "" {
				t.Fatalf("final replay: publish=%v pin=%q lookup=%v", err, pin, lookupErr)
			}
			server.Close()
			clear(root)
			clear(data)
			if len(puts) != 5 || puts[0] == puts[1] || puts[1] != puts[2] || puts[3] != puts[4] ||
				!strings.Contains(puts[0], "/chunks/") || !strings.Contains(puts[1], "/chunks/") || !strings.Contains(puts[3], "/publications/") {
				t.Fatalf("unexpected replay paths: %v", puts)
			}
			if len(f.objects) != 3 || len(f.badHeaders) != 0 || hash(f.objects[puts[3]]) != pin {
				t.Fatal("incorrect inventory, wire contract or pin", len(f.objects), f.badHeaders)
			}
			testReplicaRestore(t, f.objects, puts[1], spec, id, version, pin)
		})
	}
}
