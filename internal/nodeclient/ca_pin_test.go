package nodeclient

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// OPS-05 K0 (docs/design/authority-key-rotation.md §1.2) pins how a node
// trusts its node CA today, the facts the CA-expiry runbook relies on: one
// pinned CA, bound by file hash into identity.json, read once at Open. In
// particular, re-signing the CA with the same key and a later date (the
// obvious "renewal") is refused everywhere.

// resignCA returns a new self-signed certificate for the CA key in keyPEM,
// with caPEM's subject and a later not-after: what a same-key renewal makes.
func resignCA(t *testing.T, caPEM, keyPEM []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(caPEM)
	old, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := key.(crypto.Signer)
	tmpl := &x509.Certificate{SerialNumber: new(big.Int).Add(old.SerialNumber, big.NewInt(1)), Subject: old.Subject, NotBefore: old.NotBefore, NotAfter: old.NotAfter.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: old.KeyUsage}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	renewed := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if _, err = nodepki.NewIssuer(renewed, keyPEM); err != nil {
		t.Fatalf("re-signed CA is not a usable issuer: %v", err)
	}
	return renewed
}

// identity.json binds the SHA-256 of both CA files: any changed byte in
// either, including a same-key re-signed node CA, stops Open with
// "node state trust mismatch"; the original files open again.
func TestNodeStateBindsBothCAFileHashes(t *testing.T) {
	nodeCA, nodeKey, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	serverCA, _, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	nodePath, serverPath := filepath.Join(dir, "node-ca.pem"), filepath.Join(dir, "server-ca.pem")
	write := func(p string, data []byte) {
		t.Helper()
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(nodePath, nodeCA)
	write(serverPath, serverCA)
	cfg := Config{ServerURL: "https://127.0.0.1:18444", ServerCAFile: serverPath, NodeCAFile: nodePath, TicketFile: filepath.Join(dir, "ticket"), StateDirectory: filepath.Join(dir, "state")}
	c, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	for _, change := range []struct {
		name string
		path string
		orig []byte
		data []byte
	}{
		{"node CA re-signed with the same key", nodePath, nodeCA, resignCA(t, nodeCA, nodeKey)},
		{"node CA with a trailing newline", nodePath, nodeCA, append(append([]byte(nil), nodeCA...), '\n')},
		{"server CA replaced", serverPath, serverCA, nodeCA},
	} {
		write(change.path, change.data)
		if c, err := Open(cfg); err == nil || err.Error() != "node state trust mismatch" {
			if c != nil {
				c.Close()
			}
			t.Fatalf("%s: Open err = %v, want node state trust mismatch", change.name, err)
		}
		write(change.path, change.orig)
		c, err := Open(cfg)
		if err != nil {
			t.Fatalf("%s: original files refused after restore: %v", change.name, err)
		}
		c.Close()
	}
}

// A node accepts only the exact pinned CA certificate. Enrollment refuses a
// CA re-signed with the same key although the leaf it issued would chain to
// that key, and the pin is the copy read at Open: replacing the file later
// does not change what an installed identity is checked against.
func TestNodeCAPinIsExactAndReadOnce(t *testing.T) {
	ca, key, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.LoadIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	renewed := resignCA(t, ca, key)
	const node = "0123456789abcdef0123456789abcdef"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input map[string]string
		if r.URL.Path != "/v1/node-enrollments/redeem" || json.NewDecoder(r.Body).Decode(&input) != nil {
			http.Error(w, "bad", 400)
			return
		}
		csr, e := nodepki.ParseCSR([]byte(input["csr_pem"]))
		if e != nil {
			http.Error(w, "bad", 400)
			return
		}
		cert, _, e := issuer.Issue(csr, node, "lab")
		if e != nil {
			http.Error(w, "bad", 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"node_id": node, "pool": "lab", "certificate_pem": string(cert), "ca_pem": string(renewed), "expires_at": time.Now().Add(time.Hour)})
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	cfg := Config{ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), NodeCAFile: write("node.pem", ca), TicketFile: write("ticket", []byte("test-ticket")), StateDirectory: filepath.Join(dir, "state")}
	c, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.Enroll(context.Background()); err == nil || err.Error() != "node issuer pin mismatch" {
		t.Fatalf("enrollment with a same-key re-signed CA: err = %v, want node issuer pin mismatch", err)
	}
	if c.state.NodeID != "" || len(c.state.CertificatePEM) != 0 {
		t.Fatal("refused enrollment installed an identity")
	}

	// The rotation and installed-identity check (validateIssued) pins the
	// same CA: the exact CA passes, the re-signed one does not.
	csr, err := nodepki.ParseCSR(c.state.CSRPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _, err := issuer.Issue(csr, node, "lab")
	if err != nil {
		t.Fatal(err)
	}
	c.state.NodeID = node
	if err = c.validateIssued(issuedIdentity{NodeID: node, CertificatePEM: string(leaf), CAPEM: string(ca)}, c.state.KeyPEM); err != nil {
		t.Fatalf("exact pinned CA refused: %v", err)
	}
	if err = c.validateIssued(issuedIdentity{NodeID: node, CertificatePEM: string(leaf), CAPEM: string(renewed)}, c.state.KeyPEM); err == nil || err.Error() != "issuer pin mismatch" {
		t.Fatalf("same-key re-signed CA: err = %v, want issuer pin mismatch", err)
	}
	// Read once: replacing the file under a running client changes nothing.
	write("node.pem", renewed)
	if err = c.validateIssued(issuedIdentity{NodeID: node, CertificatePEM: string(leaf), CAPEM: string(ca)}, c.state.KeyPEM); err != nil {
		t.Fatalf("pin changed after the file was replaced: %v", err)
	}
	if err = c.validateIssued(issuedIdentity{NodeID: node, CertificatePEM: string(leaf), CAPEM: string(renewed)}, c.state.KeyPEM); err == nil || !strings.Contains(err.Error(), "pin mismatch") {
		t.Fatalf("replaced file became the pin: err = %v", err)
	}
}
