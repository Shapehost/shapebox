package main

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/ccycv/agents-cloud/internal/cprecovery"
	"github.com/ccycv/agents-cloud/internal/nodepki"
)

// OPS-05 (the #700 follow-up, K6 identity part): the startup gate refuses a
// CA re-signed with the source CA's key, as active or as verify-only, when
// the receipt records the source CA's key identity.
func TestRestoredAuthorityRefusesReSignedSourceCA(t *testing.T) {
	caPEM, keyPEM, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	old, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := key.(crypto.Signer)
	tmpl := &x509.Certificate{SerialNumber: new(big.Int).Add(old.SerialNumber, big.NewInt(1)), Subject: old.Subject, NotBefore: old.NotBefore, NotAfter: old.NotAfter.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: old.KeyUsage}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	resigned := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	source, target, next := newAuthority(t), newAuthority(t), newAuthority(t)
	certSum, spkiSum := sha256.Sum256(old.Raw), sha256.Sum256(old.RawSubjectPublicKeyInfo)
	src := cprecovery.KeyIdentity{NodeCACertSHA256: hex.EncodeToString(certSum[:]), NodeCASPKISHA256: hex.EncodeToString(spkiSum[:]), ExecutionSigningPublicKey: source.pub}
	receipt := &cprecovery.Receipt{Mode: cprecovery.ModeFenced, Keys: target.id, SourceKeys: &src, SourceExecutionKey: cprecovery.SourceExecutionKeyRetained}

	if _, err := restoredAuthority(receipt, target.caPEM, [][]byte{next.caPEM}, target.pub, nil); err != nil {
		t.Fatal("the target's own rotated CA set refused", err)
	}
	if _, err := restoredAuthority(receipt, target.caPEM, [][]byte{resigned}, target.pub, nil); err == nil {
		t.Fatal("re-signed source CA accepted as verify-only")
	}
	if _, err := restoredAuthority(receipt, resigned, [][]byte{target.caPEM}, target.pub, nil); err == nil {
		t.Fatal("re-signed source CA accepted as active")
	}
	// A receipt written before the field existed keeps the hash comparison:
	// the exact source CA is refused, the re-signed one is not recognised.
	oldSrc := src
	oldSrc.NodeCASPKISHA256 = ""
	oldReceipt := &cprecovery.Receipt{Mode: cprecovery.ModeFenced, Keys: target.id, SourceKeys: &oldSrc, SourceExecutionKey: cprecovery.SourceExecutionKeyRetained}
	if _, err := restoredAuthority(oldReceipt, target.caPEM, [][]byte{caPEM}, target.pub, nil); err == nil {
		t.Fatal("old receipt: source CA accepted as verify-only")
	}
	if _, err := restoredAuthority(oldReceipt, target.caPEM, [][]byte{resigned}, target.pub, nil); err != nil {
		t.Fatal("old receipt behaviour changed", err)
	}
}
