package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// SNP-06/SNP-13 S2: a node sends credential_role only when its backend file
// names one. With none, the collection-next body is byte-for-byte the REV_S3
// body, which an older control plane's strict decoder accepts. A publisher
// skips the stale multipart sweep; a collector and a node naming no role
// sweep as before.
func TestPublicationCredentialRoleReportAndSweep(t *testing.T) {
	identity := machines.PublicationBackend{ID: "test-store", ConfigSHA256: strings.Repeat("1", 64), Scope: "local", Enabled: true}
	legacy, _ := json.Marshal(struct {
		Backend *machines.PublicationBackend `json:"backend"`
		Paged   bool                         `json:"paged"`
	}{&identity, true})
	for _, c := range []struct {
		role  string
		sweep int32
	}{{"", 1}, {machines.PublicationRoleCollector, 1}, {machines.PublicationRolePublisher, 0}} {
		t.Run("role="+c.role, func(t *testing.T) {
			backend := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}}
			var mu sync.Mutex
			var bodies [][]byte
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/publications/cancellation-next":
					json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
				case "/v1/nodes/publications/next":
					json.NewEncoder(w).Encode(map[string]any{"command": nil})
				case "/v1/nodes/publications/collection-next":
					raw, _ := io.ReadAll(r.Body)
					mu.Lock()
					bodies = append(bodies, raw)
					mu.Unlock()
					json.NewEncoder(w).Encode(map[string]any{"collection_page": nil})
				default:
					t.Error("unexpected path", r.URL.Path)
					http.Error(w, "missing", 404)
				}
			}))
			cl := open()
			defer cl.Close()
			cl.mu.Lock()
			cl.cfg.PublicationReconciliation = true
			cl.mu.Unlock()
			// The role survives a later backend binding.
			if e := cl.SetPublicationCredentialRole(c.role); e != nil {
				t.Fatal(e)
			}
			if e := cl.SetPublicationBackend(identity, func(context.Context) (snapshotpublication.Backend, func(), error) { return backend, func() {}, nil }); e != nil {
				t.Fatal(e)
			}
			if e := cl.ReconcilePublications(context.Background()); e != nil {
				t.Fatal(e)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(bodies) != 1 {
				t.Fatalf("%d collection requests", len(bodies))
			}
			body := bytes.TrimSpace(bodies[0])
			// An older control plane decodes strictly without credential_role.
			var old struct {
				Backend *machines.PublicationBackend `json:"backend,omitempty"`
				Paged   bool                         `json:"paged,omitempty"`
			}
			d := json.NewDecoder(bytes.NewReader(body))
			d.DisallowUnknownFields()
			oldAccepts := d.Decode(&old) == nil
			if c.role == "" {
				if !bytes.Equal(body, legacy) || !oldAccepts {
					t.Fatalf("no-role body %s, want %s", body, legacy)
				}
			} else if !bytes.Contains(body, []byte(`"credential_role":"`+c.role+`"`)) || oldAccepts {
				t.Fatalf("role body %s", body)
			}
			if got := backend.multipart.Load(); got != c.sweep {
				t.Fatalf("multipart sweeps %d, want %d", got, c.sweep)
			}
		})
	}
	cl := &Client{}
	for _, bad := range []string{"owner", "Collector", " publisher"} {
		if cl.SetPublicationCredentialRole(bad) == nil {
			t.Errorf("role %q accepted", bad)
		}
	}
}
