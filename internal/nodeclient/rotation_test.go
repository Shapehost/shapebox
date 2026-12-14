package nodeclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestRotationSurvivesLostResponsesAndRestarts(t *testing.T) {
	original := newTrustCA(t)
	testRotationRetries(t, original, original)
}

// A node that missed local staging cannot learn the successor from a
// rotation reply. Once staged locally, the same pending rotation can finish.
func TestNodeTrustRotationAcrossIssuers(t *testing.T) {
	testRotationRetries(t, newTrustCA(t), newTrustCA(t))
}

func testRotationRetries(t *testing.T, initial, target trustCA) {
	t.Helper()
	crossCA := initial.id != target.id
	var err error
	const node = "0123456789abcdef0123456789abcdef"
	var mu sync.Mutex
	var oldCert, newCert, seenCSR []byte
	var rotationKey string
	rotationRequests, ackRequests := 0, 0
	enrollmentRequests := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var input map[string]string
		if json.NewDecoder(r.Body).Decode(&input) != nil {
			http.Error(w, "bad", 400)
			return
		}
		issue := func(issuer *nodepki.Issuer, csrBytes []byte) []byte {
			csr, e := nodepki.ParseCSR(csrBytes)
			if e != nil {
				t.Error(e)
				http.Error(w, "bad", 400)
				return nil
			}
			cert, _, e := issuer.Issue(csr, node, "lab")
			if e != nil {
				t.Error(e)
			}
			return cert
		}
		reply := func(cert, ca []byte) {
			json.NewEncoder(w).Encode(map[string]string{"node_id": node, "certificate_pem": string(cert), "ca_pem": string(ca)})
		}
		drop := func() {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
		}
		switch r.URL.Path {
		case "/v1/node-enrollments/redeem":
			enrollmentRequests++
			oldCert = issue(initial.issuer, []byte(input["csr_pem"]))
			reply(oldCert, initial.pem)
		case "/v1/nodes/rotate":
			b, _ := pem.Decode(oldCert)
			if len(r.TLS.VerifiedChains) == 0 || b == nil || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, b.Bytes) {
				t.Error("rotation not authenticated by original identity")
				http.Error(w, "unauthorized", 401)
				return
			}
			rotationRequests++
			if rotationRequests == 1 {
				seenCSR = []byte(input["csr_pem"])
				rotationKey = input["rotation_key"]
				newCert = issue(target.issuer, seenCSR)
				drop()
				return
			}
			if rotationKey != input["rotation_key"] || !bytes.Equal(seenCSR, []byte(input["csr_pem"])) {
				t.Error("retry changed CSR or key")
				http.Error(w, "conflict", 409)
				return
			}
			if rotationRequests == 2 {
				// SEC-07 S3: the audit chain head was busy (audit.ErrHeadBusy);
				// the control plane committed nothing.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(503)
				fmt.Fprint(w, `{"error":"temporarily_unavailable"}`)
				return
			}
			reply(newCert, target.pem)
		case "/v1/nodes/rotate/ack":
			ackRequests++
			if rotationKey == "" || input["rotation_key"] != rotationKey {
				t.Error("ack changed rotation key")
			}
			b, _ := pem.Decode(newCert)
			if len(r.TLS.VerifiedChains) == 0 || b == nil || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, b.Bytes) {
				t.Error("ack not authenticated by new identity")
				http.Error(w, "unauthorized", 403)
				return
			}
			if ackRequests == 1 {
				conn, buffer, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				fmt.Fprint(buffer, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nContent-Type: application/json\r\n\r\n{\"ack")
				buffer.Flush()
				conn.Close()
				return
			}
			json.NewEncoder(w).Encode(map[string]bool{"acknowledged": true})
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewUnstartedServer(handler)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(initial.pem)
	roots.AppendCertsFromPEM(target.pem)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	cfg := Config{ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), NodeCAFile: write("node.pem", initial.pem), TicketFile: write("ticket", []byte("test-ticket")), StateDirectory: filepath.Join(dir, "state")}
	n := trustNode{cfg: cfg, dir: dir}
	c := n.open(t)
	defer func() { c.Close() }()
	if err = c.EnsureEnrolled(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = c.EnsureEnrolled(context.Background()); err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), c.state.KeyPEM...)
	originalLeaf := bytes.Clone(c.state.CertificatePEM)
	c.state.Sequence = 12
	if err = c.save(); err != nil {
		t.Fatal(err)
	}
	if err = c.Rotate(context.Background()); !Retryable(err) {
		t.Fatalf("want retryable lost rotation response: %v", err)
	}
	if c.state.Pending == nil || c.state.Pending.Installed {
		t.Fatal("pending request not retained")
	}
	staged := append([]byte(nil), c.state.Pending.KeyPEM...)
	c.Close()
	c = n.open(t)
	if !bytes.Equal(c.state.Pending.KeyPEM, staged) {
		t.Fatal("staged key changed after restart")
	}
	if err = c.Rotate(context.Background()); !Retryable(err) {
		t.Fatalf("want retryable busy audit head: %v", err)
	}
	if c.state.Pending == nil || c.state.Pending.Installed || !bytes.Equal(c.state.Pending.KeyPEM, staged) {
		t.Fatal("pending request not retained after 503")
	}
	wantRotations := 3
	if crossCA {
		if err = c.Rotate(context.Background()); err == nil || err.Error() != "issuer pin mismatch" {
			t.Fatalf("unstaged successor: %v", err)
		}
		wantRotations++
		if c.state.Pending == nil || c.state.Pending.Installed || !bytes.Equal(c.state.KeyPEM, original) ||
			!bytes.Equal(c.state.CertificatePEM, originalLeaf) || !bytes.Equal(readFile(t, cfg.NodeCAFile), initial.pem) {
			t.Fatal("unstaged reply changed identity, trust or pending rotation")
		}
		c.Close()
		n.apply(t, stageRequest(n, target))
		c = n.open(t)
		report := c.nodeCATrustReport(c.state.CertificatePEM)
		if !report.Trusts(initial.id) || !report.Trusts(target.id) || report.InstalledIssuerSPKISHA256 != initial.spki() {
			t.Fatal("expected original identity and both issuers after local staging")
		}
	}
	if err = c.Rotate(context.Background()); !Retryable(err) {
		t.Fatalf("want retryable lost ack: %v", err)
	}
	if !c.state.Pending.Installed || bytes.Equal(c.state.KeyPEM, original) {
		t.Fatal("new identity not installed before acknowledgement")
	}
	c.Close()
	c = n.open(t)
	if err = c.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.state.Pending != nil || c.state.Sequence != 12 || c.state.NodeID != node || !bytes.Equal(c.state.KeyPEM, staged) {
		t.Fatal("rotation lost durable identity state")
	}
	if crossCA {
		c.Close()
		if _, err = TrustStagePlanFor(n.request(nodepki.NodeTrustStepUnstage)); !errors.Is(err, nodepki.ErrTrustInstalledIssuer) {
			t.Fatalf("unstage installed successor: %v", err)
		}
		for _, step := range []string{nodepki.NodeTrustStepDemote, nodepki.NodeTrustStepDrop} {
			n.apply(t, memberRequest(n, step, initial))
			c = n.open(t)
			report := c.nodeCATrustReport(c.state.CertificatePEM)
			if report.Trusts(initial.id) || !report.Trusts(target.id) || report.InstalledIssuerSPKISHA256 != target.spki() {
				t.Fatalf("unexpected issuer after %s", step)
			}
			if err = c.EnsureEnrolled(context.Background()); err != nil {
				t.Fatalf("rotated identity after %s: %v", step, err)
			}
			c.Close()
		}
		if _, err = TrustStagePlanFor(stageRequest(n, initial)); !errors.Is(err, nodepki.ErrTrustMemberReused) {
			t.Fatalf("restaging retired issuer: %v", err)
		}
		c = n.open(t)
	}
	c.state.CertificatePEM = nil
	if err = c.EnsureEnrolled(context.Background()); err == nil {
		t.Fatal("missing assigned certificate silently reenrolled")
	}
	mu.Lock()
	defer mu.Unlock()
	if enrollmentRequests != 1 {
		t.Fatal("ensure enrollment issued duplicate identity")
	}
	if rotationRequests != wantRotations || ackRequests != 2 {
		t.Fatalf("unexpected retries %d %d", rotationRequests, ackRequests)
	}
}
