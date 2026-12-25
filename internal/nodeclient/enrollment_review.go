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
	"math"
	"net/url"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// ReviewInitialIdentity checks the exact identity saved by an initial
// enrollment with one PEM issuer. The caller supplies the installation's
// trusted inputs, protects and clears raw, and compares both DER fingerprints
// with independent enrollment records. This does not check revocation.
func ReviewInitialIdentity(raw, caPEM []byte, node, serverURL, serverCAHash string) (certificate, csr [32]byte, ok bool) {
	return reviewIdentity(raw, caPEM, node, serverURL, serverCAHash, func(s *state) bool {
		return s.Qualification == nil && s.Sequence == 0
	})
}

// ReviewQualifiedIdentity describes historical Linux qualification under the
// original enrollment. The caller protects and clears raw, independently pins
// the helper provenance and compares the result with control-plane records.
// The saved sequence precedes delivery and does not prove acknowledgment.
func ReviewQualifiedIdentity(raw, caPEM []byte, node, serverURL, serverCAHash, provenanceSHA256 string) (teardownproof.QualifiedClient, bool) {
	var pin teardownproof.QualifiedClient
	if !qualificationHex64.MatchString(provenanceSHA256) || provenanceSHA256 == strings.Repeat("0", 64) {
		return pin, false
	}
	cert, csr, ok := reviewIdentity(raw, caPEM, node, serverURL, serverCAHash, func(s *state) bool {
		p := s.Qualification
		if s.Sequence <= 0 || p == nil || p.ProvenanceUnavailable || p.ProvenanceSHA256 != provenanceSHA256 ||
			p.Fence != nil || p.RetirementKey != "" || p.Retirement != nil ||
			!p.Started || p.Challenge == nil || p.Receipt == nil || p.Accepted == nil {
			return false
		}
		// The persistence validator also supports older smoke-only evidence.
		if (&Client{state: *s}).validateQualification() != nil || !p.Receipt.ValidQualificationEvidence() {
			return false
		}
		q, a := p.Challenge, p.Accepted
		if a.AcceptedAt.Before(q.IssuedAt) || !a.AcceptedAt.Before(q.ExpiresAt) ||
			p.Receipt.StartedAt.Before(q.IssuedAt) || p.Receipt.CompletedAt.After(q.ExpiresAt) ||
			p.Receipt.CompletedAt.After(a.AcceptedAt.Add(5*time.Second)) || p.Receipt.CompletedAt.Sub(p.Receipt.StartedAt) > 2*time.Minute {
			return false
		}
		for _, t := range [...]time.Time{q.IssuedAt, q.ExpiresAt, a.AcceptedAt, a.ValidUntil} {
			if !time.UnixMicro(t.UnixMicro()).Equal(t) {
				return false
			}
		}
		pin = teardownproof.QualifiedClient{
			NodeID: node, ChallengeID: q.ID, GenerationSHA256: p.Generation, ReceiptSHA256: a.ReceiptSHA256,
			RequestKeySHA256: sha256.Sum256([]byte(p.Key)), Sequence: s.Sequence, Epoch: q.Epoch,
			IssuedMicros: q.IssuedAt.UnixMicro(), ExpiresMicros: q.ExpiresAt.UnixMicro(),
			AcceptedMicros: a.AcceptedAt.UnixMicro(), ValidUntilMicros: a.ValidUntil.UnixMicro(),
		}
		return true
	})
	pin.Certificate, pin.CSR = cert, csr
	if !ok || !pin.Valid() {
		return teardownproof.QualifiedClient{}, false
	}
	return pin, true
}

func reviewIdentity(raw, caPEM []byte, node, serverURL, serverCAHash string, accept func(*state) bool) (certificate, csr [32]byte, ok bool) {
	certificate, csr, _, ok = reviewIdentityRecord(raw, caPEM, node, serverURL, serverCAHash, false, accept)
	return
}

// ReviewUpgradeIdentity checks a stopped agent's canonical state against the
// pinned installation and active node trust. The caller must hold the state
// lock, check for revocation, clear raw and independently compare the leaf
// fingerprint and expiry. The persisted sequence counts attempts, not replies.
func ReviewUpgradeIdentity(raw, caPEM []byte, node, serverURL, serverCAHash string) (sequence int64, certificate [32]byte, expires time.Time, ok bool) {
	certificate, _, expires, ok = reviewIdentityRecord(raw, caPEM, node, serverURL, serverCAHash, true, func(s *state) bool {
		sequence = s.Sequence
		return sequence >= 0 && sequence < math.MaxInt64 && (&Client{state: *s}).validateQualification() == nil
	})
	if !ok {
		return 0, [32]byte{}, time.Time{}, false
	}
	return
}

func reviewIdentityRecord(raw, caPEM []byte, node, serverURL, serverCAHash string, allowTrustSet bool, accept func(*state) bool) (certificate, csr [32]byte, expires time.Time, ok bool) {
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
	if err != nil || s.NodeID != node || s.NodeCAHash != hex.EncodeToString(caHash[:]) || s.ServerURL != serverURL || s.ServerCAHash != serverCAHash {
		return
	}
	canonical, err := json.Marshal(s)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) || !accept(&s) {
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
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, request.RawSubjectPublicKeyInfo) {
		return
	}
	var issuer nodepki.NodeTrustMember
	if allowTrustSet {
		trust, err := nodepki.ParseNodeTrust(caPEM)
		if err != nil {
			return
		}
		member, found := trust.IssuerOf(leaf)
		if !found || member.Role != nodepki.NodeTrustActive {
			return
		}
		issuer = member
	} else {
		// Enrollment reviews require their original single PEM issuer.
		issuer.Certificate, err = nodepki.ParseCA(caPEM)
		if err != nil {
			return
		}
	}
	if verifyUnder(issuer, leaf) != nil {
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
	return sha256.Sum256(leaf.Raw), sha256.Sum256(request.Raw), leaf.NotAfter.UTC(), true
}
