package nodeclient

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// The node accepts exactly spiffe://shapebox/nodes/<its id> (rename slice R6,
// no fallback), for a rotated certificate and for the expired predecessor a
// certificate recovery replaces: a certificate under a trusted CA naming the
// pre-rename identity, or a near miss of the new one, is refused.
func TestNodeIdentityURIIsExact(t *testing.T) {
	c1 := newTrustCA(t)
	n := newTrustNode(t, c1.pem, c1)
	c := n.open(t)
	defer c.Close()
	csr, err := nodepki.ParseCSR(c.state.CSRPEM)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(c1.key)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(expired bool, uris ...*url.URL) string {
		now := time.Now()
		start, end := now.Add(-time.Minute), now.Add(time.Hour)
		if expired {
			start, end = c1.issuer.NotBefore(), now.Add(-time.Second)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: start, NotAfter: end, URIs: uris, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, c1.issuer.Certificate(), csr.PublicKey, key.(crypto.Signer))
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	node := func(host, path string) *url.URL { return &url.URL{Scheme: "spiffe", Host: host, Path: path} }
	good := node("shapebox", "/nodes/"+trustNodeID)
	if err = c.validateIssued(issuedIdentity{NodeID: trustNodeID, CertificatePEM: issue(false, good), CAPEM: string(c1.pem)}, c.state.KeyPEM); err != nil {
		t.Fatalf("exact identity refused on rotation: %v", err)
	}
	if err = c.verifyRecoveryPredecessor([]byte(issue(true, good))); err != nil {
		t.Fatalf("exact expired identity refused on recovery: %v", err)
	}
	for name, uris := range map[string][]*url.URL{
		"pre-rename":     {node("agents-cloud", "/nodes/"+trustNodeID)},
		"host case":      {node("SHAPEBOX", "/nodes/"+trustNodeID)},
		"longer path":    {node("shapebox", "/nodes/"+trustNodeID+"/x")},
		"longer id":      {node("shapebox", "/nodes/"+trustNodeID+"0")},
		"other node":     {node("shapebox", "/nodes/fedcba9876543210fedcba9876543210")},
		"two identities": {good, node("agents-cloud", "/nodes/"+trustNodeID)},
		"none":           nil,
	} {
		if err := c.validateIssued(issuedIdentity{NodeID: trustNodeID, CertificatePEM: issue(false, uris...), CAPEM: string(c1.pem)}, c.state.KeyPEM); err == nil || err.Error() != "rotation identity mismatch" {
			t.Errorf("rotation %s: %v", name, err)
		}
		if err := c.verifyRecoveryPredecessor([]byte(issue(true, uris...))); err == nil || err.Error() != "recovery requires exact expired node identity" {
			t.Errorf("recovery %s: %v", name, err)
		}
	}
}
