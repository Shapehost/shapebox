package nodeclient

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"github.com/shapehost/shapebox/internal/nodepki"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpectedNodeEnrollmentBinding(t *testing.T) {
	const issued = "0123456789abcdef0123456789abcdef"
	ca, key, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			t.Error("request")
			return
		}
		csr, e := nodepki.ParseCSR([]byte(in["csr_pem"]))
		if e != nil {
			t.Error(e)
			return
		}
		cert, _, e := issuer.Issue(csr, issued, "lab")
		if e != nil {
			t.Error(e)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"node_id": issued, "certificate_pem": string(cert), "ca_pem": string(ca)})
	}))
	defer server.Close()
	for _, expected := range []string{"", issued, strings.Repeat("a", 32)} {
		t.Run("expected-"+expected, func(t *testing.T) {
			dir := t.TempDir()
			for name, b := range map[string][]byte{"server.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), "node.pem": ca, "ticket": []byte("test-ticket")} {
				if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			cfg := Config{ExpectedNodeID: expected, ServerURL: server.URL, ServerCAFile: filepath.Join(dir, "server.pem"), NodeCAFile: filepath.Join(dir, "node.pem"), TicketFile: filepath.Join(dir, "ticket"), StateDirectory: filepath.Join(dir, "state")}
			c, e := Open(cfg)
			if e != nil {
				t.Fatal(e)
			}
			if c.terminalRelayCurrent(issued)() {
				t.Fatal("relay identity published before enrollment")
			}
			e = c.Enroll(context.Background())
			if expected != "" && expected != issued {
				if e == nil || c.state.NodeID != "" || len(c.state.CertificatePEM) != 0 {
					t.Fatal("mismatched signed identity accepted")
				}
				c.Close()
				b, e := os.ReadFile(filepath.Join(cfg.StateDirectory, "identity.json"))
				if e != nil {
					t.Fatal(e)
				}
				var saved state
				if json.Unmarshal(b, &saved) != nil || saved.NodeID != "" || len(saved.CertificatePEM) != 0 {
					t.Fatal("mismatched identity persisted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			// Enrollment publishes the identity the relay's lock-free check reads.
			if !c.terminalRelayCurrent(issued)() || c.terminalRelayCurrent(strings.Repeat("b", 32))() {
				t.Fatal("enrolled identity not published to the relay check")
			}
			if e = c.EnsureEnrolled(context.Background()); e != nil {
				t.Fatal(e)
			}
			c.cfg.ExpectedNodeID = strings.Repeat("b", 32)
			if c.EnsureEnrolled(context.Background()) == nil {
				t.Fatal("in-memory retarget accepted")
			}
			c.Close()
			cfg.ExpectedNodeID = strings.Repeat("b", 32)
			if other, e := Open(cfg); e == nil {
				other.Close()
				t.Fatal("persisted identity retarget accepted")
			}
		})
	}
}
func TestExpectedNodeConfigCanonicalAndOmitted(t *testing.T) {
	cfg := Config{ServerURL: "https://localhost", ServerCAFile: "/tmp/server", NodeCAFile: "/tmp/node", TicketFile: "/tmp/ticket", StateDirectory: "/tmp/state"}
	if e := cfg.Validate(); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(cfg)
	if strings.Contains(string(b), "expected_node_id") {
		t.Fatal("legacy JSON changed")
	}
	for _, id := range []string{"a", strings.Repeat("A", 32), strings.Repeat("g", 32), strings.Repeat("a", 33)} {
		cfg.ExpectedNodeID = id
		if cfg.Validate() == nil {
			t.Fatal("noncanonical expected identity accepted")
		}
	}
	cfg.ExpectedNodeID = strings.Repeat("a", 32)
	if e := cfg.Validate(); e != nil {
		t.Fatal(e)
	}
}
