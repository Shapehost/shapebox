package nodeclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestReviewInitialIdentity(t *testing.T) {
	const node = "0123456789abcdef0123456789abcdef"
	const origin = "https://127.0.0.1:8443"
	serverHash := strings.Repeat("a", 64)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	digest := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	ca, issuerKey, err := nodepki.GenerateCA()
	must(err)
	defer clear(issuerKey)
	issuer, err := nodepki.NewIssuer(ca, issuerKey)
	must(err)
	key, request, err := nodepki.GenerateAgentCSR()
	must(err)
	defer clear(key)
	csr, err := nodepki.ParseCSR(request)
	must(err)
	cert, _, err := issuer.Issue(csr, node, "lab")
	must(err)
	leaf, _ := pem.Decode(cert)
	original := state{NodeID: node, KeyPEM: key, CSRPEM: request, CertificatePEM: cert, NodeCAHash: digest(ca), ServerURL: origin, ServerCAHash: serverHash}
	raw, err := json.Marshal(original)
	must(err)
	defer clear(raw)
	before := sha256.Sum256(raw)
	c, r, ok := ReviewInitialIdentity(raw, ca, node, origin, serverHash)
	if !ok || c != sha256.Sum256(leaf.Bytes) || r != sha256.Sum256(csr.Raw) || sha256.Sum256(raw) != before {
		t.Fatal("expected original DER fingerprints and unchanged input")
	}
	otherKey, otherRequest, err := nodepki.GenerateAgentCSR()
	must(err)
	defer clear(otherKey)
	otherCA, otherIssuer, err := nodepki.GenerateCA()
	must(err)
	defer clear(otherIssuer)
	for _, name := range []string{"unknown", "duplicate", "trailing", "oversize", "pending", "qualified", "heartbeat", "wrong key", "wrong CSR", "CSR newline", "key prefix", "certificate prefix", "other issuer", "other node", "CA hash", "origin", "server trust", "invalid origin", "invalid hash", "missing certificate"} {
		t.Run(name, func(t *testing.T) {
			s, root, id, url, hash := original, ca, node, origin, serverHash
			switch name {
			case "pending":
				s.Pending = &pendingRotation{KeyPEM: otherKey}
			case "qualified":
				s.Qualification = &qualificationProgress{}
			case "heartbeat":
				s.Sequence = 1
			case "wrong key":
				s.KeyPEM = otherKey
			case "wrong CSR":
				s.CSRPEM = otherRequest
			case "CSR newline":
				s.CSRPEM = bytes.ReplaceAll(request, []byte("\n"), []byte("\r\n"))
			case "key prefix":
				s.KeyPEM = append([]byte("extra\n"), key...)
				defer clear(s.KeyPEM)
			case "certificate prefix":
				s.CertificatePEM = append([]byte("extra\n"), cert...)
			case "other issuer":
				root = otherCA
				s.NodeCAHash = digest(root)
			case "other node":
				id = strings.Repeat("b", 32)
				s.NodeID = id
			case "CA hash":
				s.NodeCAHash = digest(otherCA)
			case "origin":
				s.ServerURL = "https://127.0.0.1:8444"
			case "server trust":
				s.ServerCAHash = strings.Repeat("b", 64)
			case "invalid origin":
				url = "http://127.0.0.1"
				s.ServerURL = url
			case "invalid hash":
				hash = strings.ToUpper(serverHash)
				s.ServerCAHash = hash
			case "missing certificate":
				s.CertificatePEM = nil
			}
			b, e := json.Marshal(s)
			if e != nil {
				t.Fatal(e)
			}
			defer clear(b)
			switch name {
			case "unknown":
				b = append([]byte(`{"extra":true,`), b[1:]...)
			case "duplicate":
				b = append([]byte(`{"node_id":"foreign",`), b[1:]...)
			case "trailing":
				b = append(bytes.Clone(b), '\n')
			case "oversize":
				b = make([]byte, 16385)
			}
			defer clear(b)
			certPin, requestPin, accepted := ReviewInitialIdentity(b, root, id, url, hash)
			if accepted || certPin != [32]byte{} || requestPin != [32]byte{} {
				t.Fatal("invalid identity released a fingerprint")
			}
		})
	}
}
