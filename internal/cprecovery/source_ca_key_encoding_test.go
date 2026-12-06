package cprecovery

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/nodepki"
)

// The CA key identity is computed from the parsed key, not from the
// certificate's raw SubjectPublicKeyInfo bytes. crypto/x509 and nodepki
// accept a SubjectPublicKeyInfo with trailing data (Ed25519 and P-256) and a
// P-256 algorithm identifier with trailing data. Hashing the raw bytes would
// let a holder of the source CA key re-sign a CA whose raw bytes, and so its
// identity, differ, and the startup gate would accept it (#710 review).

func derLength(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	default:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
}

func derTLV(tag byte, value []byte) []byte {
	return append(append([]byte{tag}, derLength(len(value))...), value...)
}

func derHeader(b []byte) int {
	if b[1] < 0x80 {
		return 2
	}
	return 2 + int(b[1]&0x7f)
}

// reencodeCA re-signs caPEM with signer after replacing its
// SubjectPublicKeyInfo with spki.
func reencodeCA(t *testing.T, caPEM []byte, spki []byte, signer crypto.Signer) []byte {
	t.Helper()
	cert, err := caCertificate(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	tbs := cert.RawTBSCertificate
	i := bytes.Index(tbs, cert.RawSubjectPublicKeyInfo)
	if i < 0 {
		t.Fatal("fixture: SubjectPublicKeyInfo not found")
	}
	var body []byte
	body = append(body, tbs[derHeader(tbs):i]...)
	body = append(body, spki...)
	body = append(body, tbs[i+len(cert.RawSubjectPublicKeyInfo):]...)
	newTBS := derTLV(0x30, body)
	var sigAlg, sig []byte
	switch k := signer.(type) {
	case ed25519.PrivateKey:
		sigAlg, sig = []byte{0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70}, ed25519.Sign(k, newTBS)
	case *ecdsa.PrivateKey:
		sigAlg = []byte{0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
		h := sha256.Sum256(newTBS)
		if sig, err = ecdsa.SignASN1(rand.Reader, k, h[:]); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("fixture: unsupported signer")
	}
	certDER := derTLV(0x30, append(append(newTBS, sigAlg...), derTLV(0x03, append([]byte{0}, sig...))...))
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
}

// spkiVariants are encodings of the key in caPEM that crypto/x509 accepts
// but whose raw bytes differ.
func spkiVariants(t *testing.T, caPEM []byte) map[string][]byte {
	t.Helper()
	cert, err := caCertificate(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	spki := cert.RawSubjectPublicKeyInfo
	inner := spki[derHeader(spki):]
	alg := inner[:derHeader(inner)+int(inner[1])]
	out := map[string][]byte{"trailing data in SubjectPublicKeyInfo": derTLV(0x30, append(append([]byte{}, inner...), 0x05, 0x00))}
	if _, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
		algInner := append(append([]byte{}, alg[derHeader(alg):]...), 0x05, 0x00)
		out["trailing data in the algorithm identifier"] = derTLV(0x30, append(derTLV(0x30, algInner), inner[len(alg):]...))
	}
	return out
}

func p256SourceCA(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "P-256 node CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}

func TestReceiptRefusesSourceCAKeyUnderAnotherEncoding(t *testing.T) {
	_, ed, _ := sourceKeys(t)
	p256Cert, p256Key := p256SourceCA(t)
	for keyType, src := range map[string]keyMaterial{
		"Ed25519": ed,
		"P-256":   {NodeCACertPEM: string(p256Cert), NodeCAKeyPEM: string(p256Key), ExecutionSigningKeyPEM: ed.ExecutionSigningKeyPEM},
	} {
		srcID, err := src.identity()
		if err != nil {
			t.Fatal(keyType, err)
		}
		tgt, tgtID, err := freshAuthority(srcID)
		if err != nil {
			t.Fatal(keyType, err)
		}
		r, err := LoadReceipt(writeReceipt(t, v2Receipt(tgtID, srcID, SourceExecutionKeyRetained)))
		if err != nil {
			t.Fatal(keyType, "valid v2 receipt refused", err)
		}
		tgtCA, exec := []byte(tgt.NodeCACertPEM), tgtID.ExecutionSigningPublicKey
		kb, _ := pem.Decode([]byte(src.NodeCAKeyPEM))
		key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		variants := spkiVariants(t, []byte(src.NodeCACertPEM))
		if keyType == "P-256" && len(variants) != 2 {
			t.Fatal("fixture: P-256 variants")
		}
		for name, spki := range variants {
			ca := reencodeCA(t, []byte(src.NodeCACertPEM), spki, key.(crypto.Signer))
			// The fixture is a CA the control plane would load: nodepki
			// accepts it as active and as verify-only, its raw
			// SubjectPublicKeyInfo differs, and its key is the source's.
			if _, err := nodepki.LoadIssuer(ca, []byte(src.NodeCAKeyPEM)); err != nil {
				t.Fatal(keyType, name, "fixture: not a usable issuer:", err)
			}
			if _, err := nodepki.ParseCA(ca); err != nil {
				t.Fatal(keyType, name, "fixture: not a usable verify-only CA:", err)
			}
			cert, _ := caCertificate(ca)
			if sha256Hex(cert.RawSubjectPublicKeyInfo) == srcID.NodeCASPKISHA256 || sha256Hex(cert.Raw) == srcID.NodeCACertSHA256 {
				t.Fatal(keyType, name, "fixture: the raw encoding must differ")
			}
			if id, err := loadedCA(ca); err != nil || id.NodeCASPKISHA256 != srcID.NodeCASPKISHA256 {
				t.Fatal(keyType, name, "the CA key identity depends on the encoding", id, err)
			}
			if r.CheckKeySet(tgtCA, [][]byte{ca}, exec) == nil {
				t.Fatal(keyType, name, "source CA key accepted as verify-only")
			}
			if r.CheckKeySet(ca, [][]byte{tgtCA}, exec) == nil {
				t.Fatal(keyType, name, "source CA key accepted as active")
			}
		}
	}
}

// A receipt's own CA key identity must be the loaded CA's.
func TestReceiptCAKeyIdentityMustMatchLoadedCA(t *testing.T) {
	f := newRestoredFixture(t)
	other := f.tgtID
	_, _, unrelated := sourceKeys(t)
	other.NodeCASPKISHA256 = unrelated.NodeCASPKISHA256
	r, err := LoadReceipt(writeReceipt(t, v2Receipt(other, f.srcID, SourceExecutionKeyRetained)))
	if err != nil {
		t.Fatal("fixture: the receipt loads", err)
	}
	if r.CheckKeys([]byte(f.tgt.NodeCACertPEM), f.tgtExec) == nil || r.CheckKeySet([]byte(f.tgt.NodeCACertPEM), [][]byte{f.next}, f.tgtExec) == nil {
		t.Fatal("receipt CA key identity not compared with the loaded CA")
	}
	ok, _ := LoadReceipt(writeReceipt(t, v2Receipt(f.tgtID, f.srcID, SourceExecutionKeyRetained)))
	if ok.CheckKeys([]byte(f.tgt.NodeCACertPEM), f.tgtExec) != nil {
		t.Fatal("matching receipt refused")
	}
}

// VerifyBackup applies LoadReceipt's well-formedness rule to the manifest's
// CA key identity, so a fenced restore cannot write a receipt the control
// plane would refuse.
func TestVerifyBackupRefusesMalformedCAKeyIdentity(t *testing.T) {
	_, _, id := sourceKeys(t)
	for name, tc := range map[string]struct {
		keys      KeyIdentity
		malformed bool
	}{
		"well formed":     {id, false},
		"absent":          {withoutCAKey(id), false},
		"not hex":         {KeyIdentity{NodeCACertSHA256: id.NodeCACertSHA256, NodeCASPKISHA256: strings.Repeat("x", 64)}, true},
		"without CA hash": {KeyIdentity{NodeCASPKISHA256: id.NodeCASPKISHA256, ExecutionSigningPublicKey: id.ExecutionSigningPublicKey}, true},
		"too long":        {KeyIdentity{NodeCACertSHA256: id.NodeCACertSHA256, NodeCASPKISHA256: id.NodeCASPKISHA256 + "00"}, true},
	} {
		dir := privateDir(t)
		raw, _ := json.Marshal(BackupManifest{Format: backupFormat, Source: SourceIdentity{Schema: "cp"}, Keys: tc.keys})
		writeSecret(t, filepath.Join(dir, manifestFile), raw)
		_, err := VerifyBackup(dir)
		if err == nil {
			t.Fatal(name, "fixture: an incomplete backup must be refused")
		}
		if got := strings.Contains(err.Error(), "manifest is malformed"); got != tc.malformed {
			t.Fatal(name, err)
		}
	}
}
