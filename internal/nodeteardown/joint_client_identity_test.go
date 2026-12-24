//go:build integration

package nodeteardown

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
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
	certificate, csr, ok := nodeclient.ReviewInitialIdentity(raw, caPEM, node, serverURL, serverCAHash)
	if !ok {
		return jointtest.ClientPin{}, false
	}
	return jointtest.ClientPin{NodeID: node, Certificate: certificate, CSR: csr}, true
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
