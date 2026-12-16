package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
			if bytes.Contains(body, []byte("access_key_id_sha256")) {
				t.Fatal("unexpected digest in legacy request")
			}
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

func TestPublicationAccessKeyIDReport(t *testing.T) {
	identity := machines.PublicationBackend{ID: "test-store", ConfigSHA256: strings.Repeat("1", 64), Scope: "local", Enabled: true}
	var mu sync.Mutex
	var bodies []string
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			io.WriteString(w, `{"cancellation":null}`)
		case "/v1/nodes/publications/next":
			io.WriteString(w, `{"command":null}`)
		case "/v1/nodes/publications/collection-next":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			bodies = append(bodies, string(raw))
			count := len(bodies)
			mu.Unlock()
			if count == 1 {
				http.Error(w, "strict old control plane", 400)
				return
			}
			io.WriteString(w, `{"collection_page":null}`)
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	c := open()
	defer c.Close()
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.mu.Unlock()
	factory := func(context.Context) (snapshotpublication.Backend, func(), error) {
		t.Fatal("publisher should not open backend on idle poll")
		return nil, nil, nil
	}
	reports := 0
	value := strings.Repeat("a", 64)
	var readErr error
	read := func() (string, error) { reports++; return value, readErr }
	if c.SetPublicationAccessKeyIDReporter(read) == nil {
		t.Fatal("accepted unbound reader")
	}
	if err := c.SetPublicationBackend(identity, factory); err != nil {
		t.Fatal(err)
	}
	if c.SetPublicationAccessKeyIDReporter(read) == nil {
		t.Fatal("accepted reader without role")
	}
	if err := c.SetPublicationCredentialRole("publisher"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPublicationAccessKeyIDReporter(read); err != nil {
		t.Fatal(err)
	}
	if c.SetPublicationAccessKeyIDReporter(nil) == nil || c.SetPublicationCredentialRole("") == nil || c.SetPublicationBackend(identity, factory) == nil {
		t.Fatal("silently dropped report binding")
	}
	if reports != 0 {
		t.Fatal("read credentials at setup")
	}
	if err := c.ReconcilePublications(t.Context()); err == nil {
		t.Fatal("old server rejection swallowed")
	}
	value = strings.Repeat("b", 64)
	if err := c.ReconcilePublications(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.Repeat("A", 64), "private-sentinel", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("c", 64)} {
		value = bad
		if value == strings.Repeat("c", 64) {
			readErr = errors.New("private-sentinel")
		}
		if err := c.ReconcilePublications(t.Context()); err == nil || strings.Contains(err.Error(), "private-sentinel") {
			t.Fatal("invalid report allowed or reader error exposed")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if reports != 8 || len(bodies) != 2 {
		t.Fatalf("unexpected reads %d or polls %d", reports, len(bodies))
	}
	backend, _ := json.Marshal(identity)
	for i, digest := range []string{strings.Repeat("a", 64), strings.Repeat("b", 64)} {
		want := `{"backend":` + string(backend) + `,"paged":true,"credential_role":"publisher","access_key_id_sha256":"` + digest + `"}`
		if bodies[i] != want {
			t.Fatal("unexpected report body or digest-less fallback")
		}
	}
}
