package nodeclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestReviewQualifiedIdentity(t *testing.T) {
	const node = "0123456789abcdef0123456789abcdef"
	const origin = "https://127.0.0.1:8443"
	serverHash, provenance := strings.Repeat("a", 64), strings.Repeat("b", 64)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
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
	caHash := sha256.Sum256(ca)
	otherKey, otherRequest, err := nodepki.GenerateAgentCSR()
	must(err)
	defer clear(otherKey)

	// A completed historical qualification remains reviewable after expiry.
	issued := time.Date(2025, 2, 3, 4, 5, 6, 123456000, time.UTC)
	g := testQualificationObservation()
	q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: node, Epoch: 7, GenerationSHA256: g.SHA256, IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute)}
	r := testQualificationReceipt(q, g)
	accepted := issued.Add(time.Second)
	a := qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: g.SHA256, ReceiptSHA256: receiptDigest(r), Scope: "linux_smoke_only", AcceptedAt: accepted, ValidUntil: accepted.Add(15 * time.Minute)}
	original := state{NodeID: node, KeyPEM: key, CSRPEM: request, CertificatePEM: cert, NodeCAHash: hex.EncodeToString(caHash[:]), ServerURL: origin, ServerCAHash: serverHash, Sequence: 12,
		Qualification: &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true, Receipt: &r, Accepted: &a, ProvenanceSHA256: provenance}}
	raw, err := json.Marshal(original)
	must(err)
	defer clear(raw)
	want := teardownproof.QualifiedClient{
		NodeID: node, ChallengeID: q.ID, GenerationSHA256: g.SHA256, ReceiptSHA256: a.ReceiptSHA256,
		Certificate: sha256.Sum256(leaf.Bytes), CSR: sha256.Sum256(csr.Raw),
		RequestKeySHA256: sha256.Sum256([]byte(original.Qualification.Key)), Sequence: original.Sequence, Epoch: q.Epoch,
		IssuedMicros: issued.UnixMicro(), ExpiresMicros: q.ExpiresAt.UnixMicro(),
		AcceptedMicros: accepted.UnixMicro(), ValidUntilMicros: a.ValidUntil.UnixMicro(),
	}
	before := sha256.Sum256(raw)
	got, ok := ReviewQualifiedIdentity(raw, ca, node, origin, serverHash, provenance)
	if !ok || got != want || sha256.Sum256(raw) != before {
		t.Fatal("expected exact qualified fingerprints and times, with unchanged input")
	}
	if _, _, ok := ReviewInitialIdentity(raw, ca, node, origin, serverHash); ok {
		t.Fatal("qualified state passed initial-only review")
	}

	for _, tc := range []struct {
		name                string
		completed, accepted time.Time
	}{
		{"exact clock allowance", accepted.Add(5 * time.Second), accepted},
		{"exact smoke duration", r.StartedAt.Add(2 * time.Minute), r.StartedAt.Add(2 * time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, progress, receipt, acceptance := original, *original.Qualification, r, a
			s.Qualification = &progress
			progress.Receipt, progress.Accepted = &receipt, &acceptance
			receipt.CompletedAt = tc.completed
			acceptance.AcceptedAt = tc.accepted
			acceptance.ReceiptSHA256 = receiptDigest(receipt)
			expected := want
			expected.AcceptedMicros = tc.accepted.UnixMicro()
			expected.ReceiptSHA256 = acceptance.ReceiptSHA256
			data, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(data)
			before := sha256.Sum256(data)
			pin, ok := ReviewQualifiedIdentity(data, ca, node, origin, serverHash, provenance)
			if !ok || pin != expected || sha256.Sum256(data) != before {
				t.Fatal("expected exact pins and unchanged input at inclusive time limit")
			}
		})
	}

	for _, name := range []string{
		"duplicate", "unknown", "trailing", "oversize", "pending rotation", "wrong key", "wrong CSR", "absent certificate", "other node", "other server", "other server CA", "other node CA",
		"negative sequence", "zero sequence", "missing progress", "missing challenge", "not started", "missing receipt", "missing acceptance", "fenced", "retiring", "retired",
		"unavailable", "missing provenance", "missing witness", "different witness", "both empty", "both zero", "both uppercase",
		"request key", "generation", "challenge node", "challenge epoch", "early start", "late finish", "late acceptance skew", "long smoke", "receipt operation", "unclean", "legacy smoke", "challenge binding", "acceptance epoch", "acceptance generation", "receipt hash", "scope", "ready",
		"before issue", "at expiry", "after expiry", "invalid validity", "issue precision", "expiry precision", "acceptance precision", "validity precision",
	} {
		t.Run(name, func(t *testing.T) {
			var s state
			if err := json.Unmarshal(raw, &s); err != nil {
				t.Fatal(err)
			}
			defer clear(s.KeyPEM)
			p := s.Qualification
			witness := provenance
			switch name {
			case "pending rotation":
				s.Pending = &pendingRotation{KeyPEM: otherKey}
			case "wrong key":
				s.KeyPEM = otherKey
			case "wrong CSR":
				s.CSRPEM = otherRequest
			case "absent certificate":
				s.CertificatePEM = nil
			case "other node":
				s.NodeID = strings.Repeat("f", 32)
			case "other server":
				s.ServerURL = "https://127.0.0.1:9443"
			case "other server CA":
				s.ServerCAHash = strings.Repeat("c", 64)
			case "other node CA":
				s.NodeCAHash = serverHash
			case "negative sequence":
				s.Sequence = -1
			case "zero sequence":
				s.Sequence = 0
			case "missing progress":
				s.Qualification = nil
			case "missing challenge":
				p.Challenge = nil
			case "not started":
				p.Started = false
			case "missing receipt":
				p.Receipt = nil
			case "missing acceptance":
				p.Accepted = nil
			case "fenced":
				p.Fence = &hostruntime.FenceReceipt{}
			case "retiring":
				p.RetirementKey = strings.Repeat("4", 32)
			case "retired":
				p.RetirementKey = strings.Repeat("4", 32)
				p.Retirement = &qualificationStatus{Found: true, RetiredAt: &accepted, RetirementKey: p.RetirementKey}
			case "unavailable":
				p.ProvenanceUnavailable = true
			case "missing provenance":
				p.ProvenanceSHA256 = ""
			case "missing witness":
				witness = ""
			case "different witness":
				witness = strings.Repeat("c", 64)
			case "both empty":
				witness, p.ProvenanceSHA256 = "", ""
			case "both zero":
				witness = strings.Repeat("0", 64)
				p.ProvenanceSHA256 = witness
			case "both uppercase":
				witness = strings.ToUpper(provenance)
				p.ProvenanceSHA256 = witness
			case "request key":
				p.Key = "bad"
			case "generation":
				p.Generation = serverHash
			case "challenge node":
				p.Challenge.NodeID = strings.Repeat("4", 32)
			case "challenge epoch":
				p.Challenge.Epoch, p.Accepted.Epoch = 0, 0
			case "early start", "late finish", "late acceptance skew", "long smoke":
				switch name {
				case "early start":
					p.Receipt.StartedAt = issued.Add(-time.Microsecond)
				case "late finish":
					p.Accepted.AcceptedAt = q.ExpiresAt.Add(-time.Millisecond)
					p.Receipt.StartedAt = p.Accepted.AcceptedAt
					p.Receipt.CompletedAt = q.ExpiresAt.Add(time.Millisecond)
				case "late acceptance skew":
					p.Receipt.CompletedAt = accepted.Add(5*time.Second + time.Millisecond)
				case "long smoke":
					p.Receipt.CompletedAt = p.Receipt.StartedAt.Add(2*time.Minute + time.Millisecond)
					p.Accepted.AcceptedAt = p.Receipt.CompletedAt
				}
				p.Accepted.ReceiptSHA256 = receiptDigest(*p.Receipt)
			case "receipt operation":
				p.Receipt.OperationID = strings.Repeat("4", 32)
				p.Accepted.ReceiptSHA256 = receiptDigest(*p.Receipt)
			case "unclean":
				p.Receipt.Evidence.CleanupVerified = false
				p.Accepted.ReceiptSHA256 = receiptDigest(*p.Receipt)
			case "legacy smoke":
				p.Receipt.HostGeneration.PreflightPolicySHA256 = ""
				p.Generation = p.Receipt.HostGeneration.SHA256()
				p.Receipt.GenerationSHA256, p.Challenge.GenerationSHA256, p.Accepted.GenerationSHA256 = p.Generation, p.Generation, p.Generation
				p.Accepted.ReceiptSHA256 = receiptDigest(*p.Receipt)
				if !p.Receipt.ValidSmokeEvidence() || p.Receipt.ValidQualificationEvidence() {
					t.Fatal("expected historical smoke only")
				}
			case "challenge binding":
				p.Accepted.ChallengeID = strings.Repeat("4", 32)
			case "acceptance epoch":
				p.Accepted.Epoch++
			case "acceptance generation":
				p.Accepted.GenerationSHA256 = serverHash
			case "receipt hash":
				p.Accepted.ReceiptSHA256 = serverHash
			case "scope":
				p.Accepted.Scope = "other"
			case "ready":
				p.Accepted.Ready = true
			case "before issue":
				p.Accepted.AcceptedAt = issued.Add(-time.Second)
				p.Accepted.ValidUntil = p.Accepted.AcceptedAt.Add(15 * time.Minute)
			case "at expiry":
				p.Accepted.AcceptedAt = q.ExpiresAt
				p.Accepted.ValidUntil = p.Accepted.AcceptedAt.Add(15 * time.Minute)
			case "after expiry":
				p.Accepted.AcceptedAt = q.ExpiresAt.Add(time.Second)
				p.Accepted.ValidUntil = p.Accepted.AcceptedAt.Add(15 * time.Minute)
			case "invalid validity":
				p.Accepted.ValidUntil = accepted
			case "issue precision":
				p.Challenge.IssuedAt = issued.Add(1)
			case "expiry precision":
				p.Challenge.ExpiresAt = q.ExpiresAt.Add(1)
			case "acceptance precision":
				p.Accepted.AcceptedAt = accepted.Add(1)
			case "validity precision":
				p.Accepted.ValidUntil = a.ValidUntil.Add(1)
			}
			b, e := json.Marshal(s)
			if e != nil {
				t.Fatal(e)
			}
			defer clear(b)
			switch name {
			case "duplicate":
				b = append([]byte(`{"sequence":12,`), b[1:]...)
			case "unknown":
				b = append([]byte(`{"extra":true,`), b[1:]...)
			case "trailing":
				b = append(bytes.Clone(b), '\n')
			case "oversize":
				b = make([]byte, 16385)
			}
			defer clear(b)
			before := sha256.Sum256(b)
			pin, accepted := ReviewQualifiedIdentity(b, ca, node, origin, serverHash, witness)
			if accepted || pin != (teardownproof.QualifiedClient{}) || sha256.Sum256(b) != before {
				t.Fatal("refusal must return no pins and preserve input")
			}
		})
	}
}
