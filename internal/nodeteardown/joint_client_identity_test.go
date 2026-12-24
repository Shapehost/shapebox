//go:build integration

package nodeteardown

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

// Only the canonical state immediately after nodeclient.EnsureEnrolled is
// in scope. Rotation and qualification records require separate review.
type jointClientState struct {
	KeyPEM         []byte `json:"key_pem"`
	CSRPEM         []byte `json:"csr_pem"`
	CertificatePEM []byte `json:"certificate_pem"`
	NodeID         string `json:"node_id"`
	Sequence       int64  `json:"sequence"`
	ServerURL      string `json:"server_url"`
	ServerCAHash   string `json:"server_ca_sha256"`
	NodeCAHash     string `json:"node_ca_sha256"`
}

func jointIdentityPin(raw, caPEM []byte, node, serverURL, serverCAHash string) (jointtest.ClientPin, bool) {
	var zero jointtest.ClientPin
	var state jointClientState
	err := json.Unmarshal(raw, &state)
	defer clear(state.KeyPEM)
	if err != nil || state.NodeID != node || len(node) != 32 || state.Sequence != 0 || state.NodeCAHash != FileSHA256(caPEM) ||
		state.ServerURL != serverURL || state.ServerCAHash != serverCAHash {
		return zero, false
	}
	canonical, err := json.Marshal(state)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, false
	}
	ca, err := nodepki.ParseCA(caPEM)
	if err != nil {
		return zero, false
	}
	csr, err := nodepki.ParseCSR(state.CSRPEM)
	if err != nil {
		return zero, false
	}
	// X509KeyPair alone tolerates trailing data. Match enrollment's
	// single issued certificate and the persisted PKCS#8 key format.
	certBlock, rest := pem.Decode(state.CertificatePEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return zero, false
	}
	keyBlock, rest := pem.Decode(state.KeyPEM)
	if keyBlock == nil {
		return zero, false
	}
	defer clear(keyBlock.Bytes)
	if len(bytes.TrimSpace(rest)) != 0 {
		return zero, false
	}
	if _, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err != nil {
		return zero, false
	}
	pair, err := tls.X509KeyPair(state.CertificatePEM, state.KeyPEM)
	if err != nil || len(pair.Certificate) != 1 {
		return zero, false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+node ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return zero, false
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return zero, false
	}
	return jointtest.ClientPin{NodeID: node, Certificate: sha256.Sum256(leaf.Raw), CSR: sha256.Sum256(csr.Raw)}, true
}

func TestJointClientIdentityPin(t *testing.T) {
	const node = "0123456789abcdef0123456789abcdef"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ca, key, err := nodepki.GenerateCA()
	must(err)
	defer clear(key)
	issuer, err := nodepki.NewIssuer(ca, key)
	must(err)
	private, request, err := nodepki.GenerateAgentCSR()
	must(err)
	defer clear(private)
	csr, err := nodepki.ParseCSR(request)
	must(err)
	cert, _, err := issuer.Issue(csr, node, "lab")
	must(err)
	state := jointClientState{NodeID: node, KeyPEM: private, CSRPEM: request, CertificatePEM: cert, NodeCAHash: FileSHA256(ca), ServerURL: "https://127.0.0.1", ServerCAHash: FileSHA256([]byte("test server"))}
	raw, err := json.Marshal(state)
	must(err)
	defer clear(raw)
	if pin, ok := jointIdentityPin(raw, ca, node, state.ServerURL, state.ServerCAHash); !ok || pin.NodeID != node || pin.CSR != sha256.Sum256(csr.Raw) || pin.Certificate == [32]byte{} {
		t.Fatal("original client identity refused")
	}
	otherKey, otherCSR, err := nodepki.GenerateAgentCSR()
	must(err)
	defer clear(otherKey)
	otherCA, otherIssuer, err := nodepki.GenerateCA()
	must(err)
	defer clear(otherIssuer)
	for _, name := range []string{"private key", "CSR", "leaf node", "CA", "server URL", "server CA", "duplicate node", "sequence", "node CA hash", "trailing certificate", "trailing key"} {
		t.Run(name, func(t *testing.T) {
			changed, root, expected := state, ca, node
			switch name {
			case "sequence":
				changed.Sequence = 1
			case "node CA hash":
				changed.NodeCAHash = FileSHA256(otherCA)
			case "trailing certificate":
				changed.CertificatePEM = append(bytes.Clone(cert), "extra"...)
			case "trailing key":
				changed.KeyPEM = append(bytes.Clone(private), "extra"...)
				defer clear(changed.KeyPEM)
			case "server URL":
				changed.ServerURL = "https://127.0.0.1:8080"
			case "server CA":
				changed.ServerCAHash = FileSHA256([]byte("other server"))
			case "private key":
				changed.KeyPEM = otherKey
			case "CSR":
				changed.CSRPEM = otherCSR
			case "leaf node":
				expected = "1123456789abcdef0123456789abcdef"
				changed.NodeID = expected
			case "CA":
				root = otherCA
				changed.NodeCAHash = FileSHA256(root)
			}
			b, err := json.Marshal(changed)
			must(err)
			if name == "duplicate node" {
				next := append([]byte(`{"node_id":"foreign",`), b[1:]...)
				clear(b)
				b = next
			}
			defer clear(b)
			if pin, ok := jointIdentityPin(b, root, expected, state.ServerURL, state.ServerCAHash); ok || pin != (jointtest.ClientPin{}) {
				t.Fatal("changed identity disclosed a pin")
			}
		})
	}
}
