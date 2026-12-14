package serviceinstall

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/servicecredentials"
)

func publisherCertificate(t *testing.T, ca bool, usage x509.KeyUsage) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(1, 0), NotAfter: time.Unix(4102444800, 0), BasicConstraintsValid: true, IsCA: ca, KeyUsage: usage}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestPublicationCAAcceptsOnlyBoundedPublicAuthorities(t *testing.T) {
	ca := publisherCertificate(t, true, x509.KeyUsageCertSign)
	if !validPublicationCA(ca) || !validPublicationCA(bytes.Repeat(ca, 16)) {
		t.Fatal("valid bundle refused")
	}
	for name, b := range map[string][]byte{
		"empty":       nil,
		"oversized":   append(bytes.Repeat([]byte(" "), 16384), ca...),
		"too many":    bytes.Repeat(ca, 17),
		"leaf":        publisherCertificate(t, false, x509.KeyUsageDigitalSignature),
		"non-signing": publisherCertificate(t, true, x509.KeyUsageDigitalSignature),
		"key":         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("fixture")}),
		"malformed":   append([]byte("-----BEGIN CERTIFICATE-----\nbroken\n"), ca...),
		"junk":        append([]byte("junk\n"), ca...),
		"trailing":    append(bytes.Clone(ca), []byte("junk")...),
		"invalid der": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad")}),
	} {
		t.Run(name, func(t *testing.T) {
			if validPublicationCA(b) {
				t.Fatal("invalid CA input accepted")
			}
		})
	}
}

func publisherCAPlan(t *testing.T) Plan {
	t.Helper()
	p := publicationPlanFixture(t)
	f := &p.Publication.Source
	f.Destination.Scope = "independent_unqualified"
	f.Destination.Endpoint = "https://store.example"
	f.Destination.AllowLoopbackHTTP = false
	f.Role = "publisher"
	f.CAFile = "/etc/source/storage-ca.pem"
	b, _ := json.Marshal(f)
	_, id, err := publicationconfig.ParseFile(b)
	if err != nil {
		t.Fatal(err)
	}
	p.Publication.Backend.SHA256 = hash(b)
	p.Publication.Identity = id
	p.Publication.CA = &Pin{Path: f.CAFile, SHA256: hash(publisherCertificate(t, true, x509.KeyUsageCertSign))}
	return SealPlan(p)
}

func TestPublicationCAPlanReplayAndTeardown(t *testing.T) {
	p := publisherCAPlan(t)
	b, _ := json.Marshal(p)
	restored, err := ParsePlan(b)
	if err != nil || restored.Digest != p.Digest || *restored.Publication.CA != *p.Publication.CA {
		t.Fatal("plan round trip", err)
	}
	ca := p.Publication.CA
	backend, id, err := publicationconfig.ParseFile(generatedPublicationBackend(p.Publication))
	if err != nil || id != p.Publication.Identity || backend.CAFile != servicecredentials.PublicationCAPath || backend.ManagedCASHA256 != ca.SHA256 || backend.CredentialsFile != servicecredentials.PublicationCredentialsPath {
		t.Fatal("generated backend mismatch", err)
	}
	if strings.Count(p.NodeUnit, "LoadCredential=publication-ca.pem:"+publicationCAPath+"\n") != 1 || strings.Contains(p.HelperUnit, "publication-ca.pem") {
		t.Fatal("wrong credential namespace")
	}
	found := 0
	for _, f := range TeardownLayoutOf(p).Files {
		if f.Path != publicationCAPath {
			continue
		}
		found++
		if f.Secret || f.Derived || f.Mode != 0600 || f.SHA256 != ca.SHA256 {
			t.Fatal("unbound CA in teardown")
		}
	}
	r := record{Path: publicationCAPath, SHA256: ca.SHA256, Mode: 0600}
	if found != 1 || validateFileRecord(p, r) != nil || !expectedInstalledFiles(p)[r.Path] {
		t.Fatal("missing CA receipt")
	}
	old := publicationPlanFixture(t)
	oldJSON, _ := json.Marshal(old)
	if bytes.Contains(oldJSON, []byte(`"ca":`)) || bytes.Contains(oldJSON, []byte("managed_ca_sha256")) || strings.Contains(old.NodeUnit, "publication-ca.pem") || expectedInstalledFiles(old)[r.Path] || validateFileRecord(old, r) == nil {
		t.Fatal("changed legacy contract")
	}
	r.SHA256 = hash([]byte("drift"))
	if validateFileRecord(p, r) == nil {
		t.Fatal("replay accepted changed CA")
	}
	p.Publication.CA.SHA256 = r.SHA256
	if ValidatePlan(p) == nil || SealPlan(p).Digest == p.Digest {
		t.Fatal("CA digest not sealed")
	}
}

func TestPublicationCAPlanRefusals(t *testing.T) {
	for name, mutate := range map[string]func(*PublicationPlan){
		"missing pin":     func(p *PublicationPlan) { p.CA = nil },
		"missing source":  func(p *PublicationPlan) { p.Source.CAFile = "" },
		"bad hash":        func(p *PublicationPlan) { p.CA.SHA256 = "invalid" },
		"mismatched path": func(p *PublicationPlan) { p.CA.Path = "/etc/source/foreign.pem" },
		"secret alias":    func(p *PublicationPlan) { p.CA.Path = p.Source.CredentialsFile; p.Source.CAFile = p.CA.Path },
		"backend alias":   func(p *PublicationPlan) { p.CA.Path = p.Backend.Path; p.Source.CAFile = p.CA.Path },
		"service source": func(p *PublicationPlan) {
			p.CA.Path = servicecredentials.PublicationCAPath
			p.Source.CAFile = p.CA.Path
		},
		"installed source": func(p *PublicationPlan) { p.CA.Path = publicationCAPath; p.Source.CAFile = p.CA.Path },
	} {
		t.Run(name, func(t *testing.T) {
			p := publisherCAPlan(t)
			mutate(p.Publication)
			if ValidatePlan(SealPlan(p)) == nil {
				t.Fatal("invalid CA association accepted")
			}
		})
	}
}
