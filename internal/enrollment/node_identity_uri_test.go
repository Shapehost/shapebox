package enrollment

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// The issued node identity is exactly spiffe://shapebox/nodes/<id>, one URI
// and nothing else (rename slice R6, no fallback): a certificate signed by
// the node CA for the requested key but naming the pre-rename identity, or
// any near miss of the new one, is refused.
func TestValidateIssuedNodeIdentityIsExact(t *testing.T) {
	const id, other = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	caPEM, keyPEM, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(caPEM)
	ca, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = pem.Decode(keyPEM)
	caKey, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	nodeKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(uris ...*url.URL) []byte {
		now := time.Now()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), URIs: uris, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &nodeKey.PublicKey, caKey.(crypto.Signer))
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	node := func(host, path string) *url.URL { return &url.URL{Scheme: "spiffe", Host: host, Path: path} }
	good := node("shapebox", "/nodes/"+id)
	if leaf, err := validateIssued(csr, id, issue(good), caPEM); err != nil || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+id {
		t.Fatalf("exact identity refused: %v", err)
	}
	for name, uris := range map[string][]*url.URL{
		"pre-rename":     {node("agents-cloud", "/nodes/"+id)},
		"host case":      {node("Shapebox", "/nodes/"+id)},
		"other trust":    {node("shapebox.evil", "/nodes/"+id)},
		"longer path":    {node("shapebox", "/nodes/"+id+"/x")},
		"longer id":      {node("shapebox", "/nodes/"+id+"0")},
		"prefix id":      {node("shapebox", "/nodes/"+id[:31])},
		"other node":     {node("shapebox", "/nodes/"+other)},
		"other scheme":   {{Scheme: "https", Host: "shapebox", Path: "/nodes/" + id}},
		"two identities": {good, node("agents-cloud", "/nodes/"+id)},
		"none":           nil,
	} {
		if _, err := validateIssued(csr, id, issue(uris...), caPEM); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v accepted (%v)", name, uris, err)
		}
	}
}
