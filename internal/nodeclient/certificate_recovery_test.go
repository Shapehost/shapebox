package nodeclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/shapehost/shapebox/internal/nodepki"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func recoveryTestLeaf(t *testing.T, ca, key, csrPEM []byte, node string, expired bool) []byte {
	t.Helper()
	block, _ := pem.Decode(ca)
	parent, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	kb, _ := pem.Decode(key)
	signer, e := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	csr, e := nodepki.ParseCSR(csrPEM)
	if e != nil {
		t.Fatal(e)
	}
	uri, _ := url.Parse("spiffe://shapebox/nodes/" + node)
	now := time.Now()
	start, end := now.Add(-time.Minute), now.Add(time.Hour)
	if expired {
		start, end = now.Add(-time.Hour), now.Add(-time.Minute)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	template := &x509.Certificate{SerialNumber: serial, NotBefore: start, NotAfter: end, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
	der, e := x509.CreateCertificate(rand.Reader, template, parent, csr.PublicKey, signer.(crypto.Signer))
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
func certificateRecoveryFixture(t *testing.T, h func(http.ResponseWriter, *http.Request, []byte, []byte)) (Config, *Client, []byte, []byte) {
	t.Helper()
	return certificateReplacementFixture(t, true, h)
}

func certificateReplacementFixture(t *testing.T, expired bool, h func(http.ResponseWriter, *http.Request, []byte, []byte)) (Config, *Client, []byte, []byte) {
	t.Helper()
	ca, key, e := nodepki.CreateCA(time.Now().Add(-2 * time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expired && len(r.TLS.PeerCertificates) != 0 {
			t.Error("expired identity sent over TLS")
		}
		h(w, r, ca, key)
	}))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	server.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, ClientCAs: pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	dir := t.TempDir()
	serverCA := filepath.Join(dir, "server.pem")
	nodeCA := filepath.Join(dir, "node.pem")
	os.WriteFile(serverCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600)
	os.WriteFile(nodeCA, ca, 0600)
	cfg := Config{ServerURL: server.URL, ServerCAFile: serverCA, NodeCAFile: nodeCA, TicketFile: filepath.Join(dir, "unused-ticket"), StateDirectory: filepath.Join(dir, "state")}
	c, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	c.state.NodeID = strings.Repeat("1", 32)
	c.state.Sequence = 42
	c.state.CertificatePEM = recoveryTestLeaf(t, ca, key, c.state.CSRPEM, c.state.NodeID, expired)
	if e = c.save(); e != nil {
		t.Fatal(e)
	}
	return cfg, c, ca, key
}
func TestCertificateRecoveryLostReplyReopenPreservesIdentityAndJournals(t *testing.T) {
	var csr, issued []byte
	calls := 0
	cfg, c, ca, _ := certificateRecoveryFixture(t, func(w http.ResponseWriter, r *http.Request, ca, key []byte) {
		if r.URL.Path != "/v1/node-certificate-recoveries/redeem" {
			t.Error("unexpected endpoint", r.URL.Path)
			http.Error(w, "bad", 400)
			return
		}
		var in map[string]string
		if json.NewDecoder(r.Body).Decode(&in) != nil || in["token"] != "protected-recovery-token" {
			t.Error("request")
			return
		}
		calls++
		if csr == nil {
			csr = []byte(in["csr_pem"])
			issued = recoveryTestLeaf(t, ca, key, csr, strings.Repeat("1", 32), false)
		} else if !bytes.Equal(csr, []byte(in["csr_pem"])) {
			t.Error("CSR changed")
		}
		if calls == 1 {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"node_id": strings.Repeat("1", 32), "certificate_pem": string(issued), "ca_pem": string(ca)})
	})
	old := append([]byte(nil), c.state.CertificatePEM...)
	oldKey := append([]byte(nil), c.state.KeyPEM...)
	rotationKey, rotationCSR, _ := nodepki.GenerateKeyCSR()
	fp, _ := fingerprint(old)
	c.state.Qualification = &qualificationProgress{Key: strings.Repeat("b", 32), Generation: strings.Repeat("c", 64)}
	c.state.Pending = &pendingRotation{Key: strings.Repeat("a", 32), KeyPEM: rotationKey, CSRPEM: rotationCSR, OldFingerprint: fp}
	if e := c.save(); e != nil {
		t.Fatal(e)
	}
	sentinel := filepath.Join(cfg.StateDirectory, "retained-inbox-evidence")
	os.WriteFile(sentinel, []byte("preserve"), 0600)
	prepared, e := c.PrepareCertificateRecovery(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if prepared.PriorFingerprint != fp || prepared.CSRSHA256 == "" {
		t.Fatal("descriptor")
	}
	if _, e = OpenCertificateRecovery(cfg); e == nil {
		t.Fatal("concurrent recovery bypassed lock")
	}
	if _, e = c.RedeemCertificateRecovery(context.Background(), "protected-recovery-token"); e == nil {
		t.Fatal("lost reply credited")
	}
	c.Close()
	c, e = OpenCertificateRecovery(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	again, e := c.PrepareCertificateRecovery(context.Background())
	if e != nil || again != prepared {
		t.Fatal("pending preparation changed", e)
	}
	if _, e = c.RedeemCertificateRecovery(context.Background(), "protected-recovery-token"); e != nil {
		t.Fatal(e)
	}
	if c.state.Qualification == nil || c.state.Qualification.Key != strings.Repeat("b", 32) {
		t.Fatal("qualification evidence lost")
	}
	if c.state.Sequence != 42 || c.state.NodeID != prepared.NodeID || c.state.Pending != nil || bytes.Equal(c.state.KeyPEM, oldKey) || bytes.Equal(c.state.CertificatePEM, old) {
		t.Fatal("identity/sequence installation")
	}
	if b, _ := os.ReadFile(sentinel); string(b) != "preserve" {
		t.Fatal("journal changed")
	}
	if !bytes.Equal(c.nodeCA, ca) {
		t.Fatal("trust changed")
	}
	c.Close()
	c, e = OpenCertificateRecovery(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if _, e = c.RedeemCertificateRecovery(context.Background(), "protected-recovery-token"); e != nil {
		t.Fatal("exact installed replay", e)
	}
	pending, err := c.readCertificateRecovery()
	if err != nil || pending.SupersededRotation == nil || pending.SupersededRotation.Key != strings.Repeat("a", 32) {
		t.Fatal("rotation evidence not archived", err)
	}
	if calls != 3 {
		t.Fatal(calls)
	}
}
func TestCertificateRecoveryRejectsChangedCSRForeignNodeAndRevokedTicket(t *testing.T) {
	for _, kind := range []string{"csr", "foreign-node", "expired-replacement", "revoked", "trust", "valid-predecessor"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			cfg, c, ca, key := certificateRecoveryFixture(t, func(w http.ResponseWriter, r *http.Request, ca, key []byte) {
				calls++
				if kind == "revoked" {
					http.Error(w, "denied", 403)
					return
				}
				var in map[string]string
				json.NewDecoder(r.Body).Decode(&in)
				node := strings.Repeat("1", 32)
				if kind == "foreign-node" {
					node = strings.Repeat("2", 32)
				}
				cert := recoveryTestLeaf(t, ca, key, []byte(in["csr_pem"]), node, kind == "expired-replacement")
				json.NewEncoder(w).Encode(map[string]string{"node_id": node, "certificate_pem": string(cert), "ca_pem": string(ca)})
			})
			defer c.Close()
			if kind == "valid-predecessor" {
				c.state.CertificatePEM = recoveryTestLeaf(t, ca, key, c.state.CSRPEM, c.state.NodeID, false)
				if _, e := c.PrepareCertificateRecovery(context.Background()); e == nil {
					t.Fatal("valid identity recovery allowed")
				}
				return
			}
			if _, e := c.PrepareCertificateRecovery(context.Background()); e != nil {
				t.Fatal(e)
			}
			before := append([]byte(nil), c.state.CertificatePEM...)
			if kind == "csr" {
				p, e := c.readCertificateRecovery()
				if e != nil {
					t.Fatal(e)
				}
				_, p.CSRPEM, _ = nodepki.GenerateKeyCSR()
				if e = c.saveCertificateRecovery(p); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "trust" {
				c.Close()
				other, _, _ := nodepki.GenerateCA()
				os.WriteFile(cfg.NodeCAFile, other, 0600)
				if _, e := OpenCertificateRecovery(cfg); e == nil {
					t.Fatal("trust drift accepted")
				}
				return
			}
			if _, e := c.RedeemCertificateRecovery(context.Background(), "protected-recovery-token"); e == nil {
				t.Fatal("invalid recovery accepted")
			}
			if !bytes.Equal(before, c.state.CertificatePEM) {
				t.Fatal("identity mutated")
			}
			if kind == "csr" && calls != 0 {
				t.Fatal("changed CSR sent")
			}
		})
	}
}

func TestCertificateRecoveryRejectsExpiredIssuerWithoutNetwork(t *testing.T) {
	ca, key, e := nodepki.CreateCAValidFor(time.Now().AddDate(-2, 0, 0), 1) // a one-year CA made two years ago
	if e != nil {
		t.Fatal(e)
	}
	_, csr, e := nodepki.GenerateKeyCSR()
	if e != nil {
		t.Fatal(e)
	}
	trust, e := nodepki.ParseNodeTrust(ca)
	if e != nil {
		t.Fatal(e)
	}
	c := &Client{nodeCA: ca, trust: trust, state: state{NodeID: strings.Repeat("1", 32)}}
	leaf := recoveryTestLeaf(t, ca, key, csr, c.state.NodeID, true)
	if e = c.verifyRecoveryPredecessor(leaf); e == nil || e.Error() != "recovery issuer is not currently trusted" {
		t.Fatalf("expired trust root accepted: %v", e)
	}
}

func TestCertificateRecoveryArchivesCompletedAfterRotationAndProgress(t *testing.T) {
	_, c, ca, signer := certificateRecoveryFixture(t, func(http.ResponseWriter, *http.Request, []byte, []byte) { t.Error("unexpected network") })
	defer c.Close()
	first, e := c.PrepareCertificateRecovery(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	p, e := c.readCertificateRecovery()
	if e != nil {
		t.Fatal(e)
	}
	p.Replacement = &issuedIdentity{NodeID: c.state.NodeID, CertificatePEM: string(recoveryTestLeaf(t, ca, signer, p.CSRPEM, c.state.NodeID, false)), CAPEM: string(ca)}
	if e = c.saveCertificateRecovery(p); e != nil {
		t.Fatal(e)
	}
	// Simulate a later ordinary rotation and elapsed certificate lifetime. The
	// original completion receipt remains immutable while sequence/qualification advance.
	key, csr, _ := nodepki.GenerateKeyCSR()
	c.state.KeyPEM = key
	c.state.CSRPEM = csr
	c.state.CertificatePEM = recoveryTestLeaf(t, ca, signer, csr, c.state.NodeID, true)
	c.state.Sequence++
	c.state.Qualification = &qualificationProgress{Key: strings.Repeat("a", 32), Generation: strings.Repeat("b", 64)}
	if e = c.save(); e != nil {
		t.Fatal(e)
	}
	second, e := c.PrepareCertificateRecovery(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if second == first || second.CSRSHA256 == first.CSRSHA256 {
		t.Fatal("old preparation reused")
	}
	files, e := filepath.Glob(filepath.Join(c.cfg.StateDirectory, "certificate-recovery-*.json"))
	if e != nil || len(files) != 1 {
		t.Fatal("archive missing", files, e)
	}
	raw, e := readNodeSecret(files[0])
	if e != nil {
		t.Fatal(e)
	}
	var archived certificateRecoveryPending
	if json.Unmarshal(raw, &archived) != nil || archived.Preparation != first || archived.Replacement == nil {
		t.Fatal("archive changed")
	}
	if c.state.Sequence != 43 || c.state.Qualification == nil {
		t.Fatal("progress lost")
	}
	replay, e := c.PrepareCertificateRecovery(context.Background())
	if e != nil || replay != second {
		t.Fatal("new pending not stable", e)
	}
}
