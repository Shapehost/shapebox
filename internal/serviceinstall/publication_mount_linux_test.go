package serviceinstall

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/servicecredentials"
)

// Run only inside the isolated containers described in the SNP-23 report.
// Stage in an empty scratch volume, never in the service namespace.
func TestPublicationCAMountedHTTPS(t *testing.T) {
	mode := os.Getenv("SHAPEBOX_TEST_CA_MOUNT")
	if mode == "" {
		t.Skip("requires disposable Linux credential mount")
	}
	const endpoint = "127.0.0.1:19443"
	const payload = "fixture object"
	key := "projects/project-a/chunks/raw/" + hash([]byte(payload))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/shapebox/lab/test/"+key || r.TLS == nil {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		io.WriteString(w, payload)
	}))
	srv.Listener.Close()
	var err error
	srv.Listener, err = net.Listen("tcp4", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	defer srv.Close()
	source := publisherCAPlan(t).Publication.Source
	source.Destination.Endpoint = srv.URL
	id, err := source.Destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	switch mode {
	case "stage":
		dir, err := os.MkdirTemp("/run", "ca-source-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		source.CAFile = filepath.Join(dir, "ca.pem")
		source.CredentialsFile = filepath.Join(dir, "fixture.json")
		backend := filepath.Join(dir, "backend.json")
		data, err := json.Marshal(source)
		if err != nil {
			t.Fatal(err)
		}
		for p, b := range map[string][]byte{
			backend:                data,
			source.CAFile:          ca,
			source.CredentialsFile: []byte(`{"access_key_id":"test","secret_access_key":"fixture"}`),
		} {
			if err := os.WriteFile(p, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		plan, err := buildPublicationPlan(PublicationConfig{BackendFile: backend})
		if err != nil {
			t.Fatal(err)
		}
		files, err := publicationInputFiles(plan)
		if err != nil || len(files) != 3 {
			t.Fatal("installer inputs", err)
		}
		for _, file := range files {
			f, err := os.OpenFile(filepath.Join("/fixture", filepath.Base(file.path)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.Write(file.data)
			if closeErr := f.Close(); err != nil || closeErr != nil {
				t.Fatal(err, closeErr)
			}
		}
	case "readonly", "writable", "drift":
		// Separate CA drift from unreadable credentials or a malformed PEM.
		mountedID, readErr := publicationconfig.ReadIdentity(servicecredentials.PublicationBackendPath)
		if mode == "writable" {
			if readErr == nil {
				t.Fatal("read backend on writable mount")
			}
		} else {
			if readErr != nil || mountedID != id {
				t.Fatal("wrong mounted destination", readErr)
			}
			mounted, err := servicecredentials.ReadPublicationCA()
			if mode == "drift" {
				ca = append(ca, '\n')
			}
			if err != nil || !bytes.Equal(mounted, ca) || !validPublicationCA(mounted) {
				t.Fatal("wrong mounted CA", err)
			}
		}
		got, store, err := publicationconfig.Load(servicecredentials.PublicationBackendPath)
		if mode != "readonly" {
			if err == nil {
				store.Close()
				t.Fatal("accepted invalid mount")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if got != id {
			t.Fatal("destination changed")
		}
		body, err := store.Open(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		defer body.Close()
		b, err := io.ReadAll(body)
		if err != nil || string(b) != payload {
			t.Fatal("object mismatch", err)
		}
	default:
		t.Fatal("unknown mount mode")
	}
}
