package nodeclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"net/url"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// ReviewInitialIdentity checks the exact identity saved by an initial
// enrollment with one PEM issuer. The caller supplies the installation's
// trusted inputs, protects and clears raw, and compares both DER fingerprints
// with independent enrollment records. This does not check revocation.
func ReviewInitialIdentity(raw, caPEM []byte, node, serverURL, serverCAHash string) (certificate, csr [32]byte, ok bool) {
	// Match readStateSecretAt's bound before decoding any key material.
	if len(raw) == 0 || len(raw) > 16384 || len(caPEM) > nodepki.MaxPEMBytes || len(node) != 32 || !validNodeID(node) || len(serverCAHash) != 64 || len(serverURL) > len(raw) {
		return
	}
	hash, err := hex.DecodeString(serverCAHash)
	if err != nil || hex.EncodeToString(hash) != serverCAHash {
		return
	}
	origin, err := url.Parse(serverURL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || serverURL != "https://"+origin.Host {
		return
	}

	var s state
	err = jsonv2.Unmarshal(raw, &s, jsonv2.RejectUnknownMembers(true))
	defer clear(s.KeyPEM)
	if s.Pending != nil {
		clear(s.Pending.KeyPEM)
		return
	}
	caHash := sha256.Sum256(caPEM)
	if err != nil || s.Qualification != nil || s.Sequence != 0 || s.NodeID != node || s.NodeCAHash != hex.EncodeToString(caHash[:]) || s.ServerURL != serverURL || s.ServerCAHash != serverCAHash {
		return
	}
	canonical, err := json.Marshal(s)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return
	}

	ca, err := nodepki.ParseCA(caPEM)
	if err != nil {
		return
	}
	request, err := nodepki.ParseCSR(s.CSRPEM)
	if err != nil || !bytes.Equal(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: request.Raw}), s.CSRPEM) {
		return
	}
	block, rest := pem.Decode(s.CertificatePEM)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), s.CertificatePEM) {
		return
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+node ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, request.RawSubjectPublicKeyInfo) ||
		verifyUnder(nodepki.NodeTrustMember{Certificate: ca}, leaf) != nil {
		return
	}

	// GenerateAgentCSR creates an Ed25519 key in PKCS#8 format.
	key, rest := pem.Decode(s.KeyPEM)
	if key == nil {
		return
	}
	defer clear(key.Bytes)
	if key.Type != "PRIVATE KEY" || len(key.Headers) != 0 || len(rest) != 0 {
		return
	}
	encoded := pem.EncodeToMemory(key)
	defer clear(encoded)
	if !bytes.Equal(encoded, s.KeyPEM) {
		return
	}
	parsed, err := x509.ParsePKCS8PrivateKey(key.Bytes)
	private, isAgent := parsed.(ed25519.PrivateKey)
	defer clear(private)
	if err != nil || !isAgent {
		return
	}
	public, err := publicFromKey(private)
	if err != nil || !bytes.Equal(public, request.RawSubjectPublicKeyInfo) {
		return
	}
	return sha256.Sum256(leaf.Raw), sha256.Sum256(request.Raw), true
}
