package nodeclient

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestReviewUpgradeIdentity(t *testing.T) {
	const origin = "https://127.0.0.1:8443"
	serverHash := strings.Repeat("a", 64)
	first, second := newTrustCA(t), newTrustCA(t)
	defer clear(first.key)
	defer clear(second.key)
	set := &nodepki.NodeTrust{Format: 2, Members: []nodepki.NodeTrustMember{
		{Role: nodepki.NodeTrustActive, Certificate: first.issuer.Certificate(), ID: first.id},
		{Role: nodepki.NodeTrustRecoveryOnly, Certificate: second.issuer.Certificate(), ID: second.id},
	}}
	key, request, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	csr, err := nodepki.ParseCSR(request)
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := first.issuer.Issue(csr, trustNodeID, "lab")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cert)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	recovery, _, err := second.issuer.Issue(csr, trustNodeID, "lab")
	if err != nil {
		t.Fatal(err)
	}
	otherKey, otherCSR, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(otherKey)
	for _, name := range []string{
		"single", "trust_set", "zero", "last_usable", "progress",
		"negative", "exhausted", "overflow", "pending", "bad_progress", "recovery_only", "wrong_ca",
		"ca_hash", "node_id", "leaf_node", "server_url", "server_ca", "wrong_key", "wrong_csr",
		"duplicate", "unknown", "noncanonical", "oversize", "missing_sequence",
	} {
		t.Run(name, func(t *testing.T) {
			trust := first.pem
			s := state{NodeID: trustNodeID, KeyPEM: key, CSRPEM: request, CertificatePEM: cert,
				NodeCAHash: sha256Hex(trust), ServerURL: origin, ServerCAHash: serverHash, Sequence: 47}
			node := trustNodeID
			want := false
			switch name {
			case "single":
				want = true
			case "trust_set", "recovery_only":
				trust = set.Encode()
				s.NodeCAHash = sha256Hex(trust)
				if name == "recovery_only" {
					s.CertificatePEM = recovery
				} else {
					want = true
				}
			case "zero":
				s.Sequence, want = 0, true
			case "last_usable":
				s.Sequence, want = math.MaxInt64-1, true
			case "progress":
				s.Qualification = &qualificationProgress{Key: strings.Repeat("c", 32), Generation: strings.Repeat("d", 64)}
				want = true
			case "negative":
				s.Sequence = -1
			case "exhausted":
				s.Sequence = math.MaxInt64
			case "pending":
				s.Pending = &pendingRotation{KeyPEM: otherKey}
			case "bad_progress":
				s.Qualification = &qualificationProgress{}
			case "wrong_ca":
				trust = second.pem
				s.NodeCAHash = sha256Hex(trust)
			case "ca_hash":
				s.NodeCAHash = sha256Hex(second.pem)
			case "node_id":
				node = strings.Repeat("b", 32)
			case "leaf_node":
				node = strings.Repeat("b", 32)
				s.NodeID = node
			case "server_url":
				s.ServerURL = "https://other.invalid"
			case "server_ca":
				s.ServerCAHash = strings.Repeat("b", 64)
			case "wrong_key":
				s.KeyPEM = otherKey
			case "wrong_csr":
				s.CSRPEM = otherCSR
			}
			raw, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(raw)
			switch name {
			case "duplicate":
				raw = append([]byte(`{"sequence":47,`), raw[1:]...)
			case "unknown":
				raw = append([]byte(`{"extra":true,`), raw[1:]...)
			case "overflow":
				raw = bytes.Replace(raw, []byte(`"sequence":47`), []byte(`"sequence":9223372036854775808`), 1)
			case "missing_sequence":
				raw = bytes.Replace(raw, []byte(`"sequence":47,`), nil, 1)
			case "noncanonical":
				raw = append(raw, '\n')
			case "oversize":
				raw = make([]byte, 16385)
			}
			defer clear(raw)
			before := sha256.Sum256(raw)
			n, pin, expires, ok := ReviewUpgradeIdentity(raw, trust, node, origin, serverHash)
			if sha256.Sum256(raw) != before || ok != want {
				t.Fatalf("changed input or unexpected admission %t", ok)
			}
			if !want {
				if n != 0 || pin != [32]byte{} || expires != (time.Time{}) {
					t.Fatal("released partial identity")
				}
				return
			}
			if n != s.Sequence || pin != sha256.Sum256(leaf.Raw) || !expires.Equal(leaf.NotAfter) {
				t.Fatal("wrong upgrade identity")
			}
			if name == "trust_set" {
				s.Sequence = 0
				initial, err := json.Marshal(s)
				if err != nil {
					t.Fatal(err)
				}
				defer clear(initial)
				if _, _, accepted := ReviewInitialIdentity(initial, trust, node, origin, serverHash); accepted {
					t.Fatal("initial enrollment accepted a trust set")
				}
			}
		})
	}
}
