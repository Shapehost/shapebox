package cprecovery

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/nodepki"
)

// OPS-05 K6 (identity part only): the restore receipt records the source
// node CA's public-key identity, so the startup gate refuses a CA re-signed
// with the source CA's key, not only the source CA certificate itself.

// resignSourceCA issues a new self-signed CA certificate for the key of
// caPEM: a different certificate (serial, validity) for the same key.
func resignSourceCA(t *testing.T, caPEM, keyPEM []byte) []byte {
	t.Helper()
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
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if _, err = nodepki.LoadIssuer(out, keyPEM); err != nil {
		t.Fatal("re-signed CA is not a usable issuer:", err)
	}
	return out
}

func certIdentity(t *testing.T, caPEM []byte) (certSHA, spkiSHA string) {
	t.Helper()
	cert, err := caCertificate(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	a, b := sha256.Sum256(cert.Raw), sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(a[:]), hex.EncodeToString(b[:])
}

// withoutCAKey is an identity as a release before node_ca_spki_sha256 wrote it.
func withoutCAKey(k KeyIdentity) KeyIdentity {
	k.NodeCASPKISHA256 = ""
	return k
}

type restoredFixture struct {
	src, tgt       keyMaterial
	srcID, tgtID   KeyIdentity
	resigned       []byte // the source CA's key, a new certificate
	next           []byte // an unrelated successor CA
	tgtExec        string
	resignedCertID string
}

func newRestoredFixture(t *testing.T) restoredFixture {
	t.Helper()
	_, src, srcID := sourceKeys(t)
	tgt, tgtID, err := freshAuthority(srcID)
	if err != nil {
		t.Fatal(err)
	}
	f := restoredFixture{src: src, tgt: tgt, srcID: srcID, tgtID: tgtID, tgtExec: tgtID.ExecutionSigningPublicKey}
	f.resigned = resignSourceCA(t, []byte(src.NodeCACertPEM), []byte(src.NodeCAKeyPEM))
	f.next, _, err = nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var resignedSPKI string
	f.resignedCertID, resignedSPKI = certIdentity(t, f.resigned)
	if f.resignedCertID == srcID.NodeCACertSHA256 || resignedSPKI != srcID.NodeCASPKISHA256 {
		t.Fatal("fixture: the re-signed CA must be a new certificate for the source key")
	}
	return f
}

func TestKeyIdentityRecordsNodeCAKey(t *testing.T) {
	cfg, m, id := sourceKeys(t)
	certSHA, spkiSHA := certIdentity(t, []byte(m.NodeCACertPEM))
	if id.NodeCACertSHA256 != certSHA || id.NodeCASPKISHA256 != spkiSHA {
		t.Fatal("identity does not record the CA certificate and key", id)
	}
	_, tgtID, err := freshAuthority(id)
	if err != nil || tgtID.NodeCASPKISHA256 == "" || tgtID.NodeCASPKISHA256 == id.NodeCASPKISHA256 {
		t.Fatal("fresh CA key identity", tgtID, err)
	}
	// The bundle header and the manifest identity carry it too.
	custody := privateDir(t)
	wrap, bundle := filepath.Join(custody, "wrap.key"), filepath.Join(custody, "keys.bundle")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	exported, err := ExportKeys(cfg, wrap, bundle)
	if err != nil || exported != id {
		t.Fatal("exported identity", exported, err)
	}
	if _, h, err := openKeyBundle(bundle, wrap, id); err != nil || h.Keys.NodeCASPKISHA256 != spkiSHA {
		t.Fatal("bundle header CA key identity", h.Keys, err)
	}
	// Without a CA nothing is recorded for it.
	if (KeyIdentity{ExecutionSigningPublicKey: id.ExecutionSigningPublicKey}).sharesKey(KeyIdentity{NodeCASPKISHA256: spkiSHA}) {
		t.Fatal("an identity without a CA shares a CA key")
	}
}

// After a fenced restore whose receipt records the source CA key, a CA
// re-signed with that key is refused as the active CA and as verify-only.
func TestReceiptRefusesReSignedSourceCA(t *testing.T) {
	f := newRestoredFixture(t)
	r, err := LoadReceipt(writeReceipt(t, v2Receipt(f.tgtID, f.srcID, SourceExecutionKeyRetained)))
	if err != nil {
		t.Fatal("valid v2 receipt refused", err)
	}
	tgtCA := []byte(f.tgt.NodeCACertPEM)
	// The target's own keys and a rotated set still start.
	if r.CheckKeySet(tgtCA, nil, f.tgtExec) != nil || r.CheckKeySet(f.next, [][]byte{tgtCA}, f.tgtExec) != nil || r.CheckKeySet(tgtCA, [][]byte{f.next}, f.tgtExec) != nil {
		t.Fatal("the target's own CA set refused")
	}
	if r.CheckKeySet(tgtCA, [][]byte{f.resigned}, f.tgtExec) == nil {
		t.Fatal("a CA re-signed with the source CA key accepted as verify-only")
	}
	if r.CheckKeySet(f.resigned, [][]byte{tgtCA}, f.tgtExec) == nil {
		t.Fatal("a CA re-signed with the source CA key accepted as active")
	}
	// A receipt that names the re-signed CA as its own (forged, or edited)
	// is refused when loaded, and the comparison alone refuses it too.
	forgedKeys := KeyIdentity{NodeCACertSHA256: f.resignedCertID, NodeCASPKISHA256: f.srcID.NodeCASPKISHA256, ExecutionSigningPublicKey: f.tgtExec}
	if _, err := LoadReceipt(writeReceipt(t, v2Receipt(forgedKeys, f.srcID, SourceExecutionKeyRetained))); err == nil {
		t.Fatal("v2 receipt whose target CA has the source CA key accepted")
	}
	forged := v2Receipt(withoutCAKey(forgedKeys), f.srcID, SourceExecutionKeyRetained)
	if _, err := LoadReceipt(writeReceipt(t, forged)); err != nil {
		t.Fatal("fixture: a receipt that omits its target CA key identity loads", err)
	}
	if forged.CheckKeys(f.resigned, f.tgtExec) == nil || forged.CheckKeySet(f.resigned, nil, f.tgtExec) == nil || forged.CheckKeySet(f.resigned, [][]byte{f.next}, f.tgtExec) == nil {
		t.Fatal("the loaded CA's key was not compared with the source CA key")
	}
	// A fresh authority is refused if its CA key were the source's.
	if !(KeyIdentity{NodeCACertSHA256: f.resignedCertID, NodeCASPKISHA256: f.srcID.NodeCASPKISHA256}).sharesKey(f.srcID) {
		t.Fatal("a CA certificate for the source key does not share it")
	}
}

// A receipt written before node_ca_spki_sha256 existed still loads and
// keeps the certificate-hash comparison. The residual it carries: a CA
// re-signed with the source CA key is not recognised.
func TestReceiptWithoutCAKeyIdentityKeepsHashCheck(t *testing.T) {
	f := newRestoredFixture(t)
	old := v2Receipt(withoutCAKey(f.tgtID), withoutCAKey(f.srcID), SourceExecutionKeyRetained)
	path := writeReceipt(t, old)
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("node_ca_spki_sha256")) {
		t.Fatal("fixture: the old receipt must not carry the CA key identity")
	}
	r, err := LoadReceipt(path)
	if err != nil {
		t.Fatal("receipt without the CA key identity refused", err)
	}
	tgtCA, srcCA := []byte(f.tgt.NodeCACertPEM), []byte(f.src.NodeCACertPEM)
	if r.CheckKeySet(tgtCA, nil, f.tgtExec) != nil || r.CheckKeySet(f.next, [][]byte{tgtCA}, f.tgtExec) != nil {
		t.Fatal("old receipt: the target's CA set refused")
	}
	if r.CheckKeySet(tgtCA, [][]byte{srcCA}, f.tgtExec) == nil || r.CheckKeySet(srcCA, [][]byte{tgtCA}, f.tgtExec) == nil || r.CheckKeys(srcCA, f.tgtExec) == nil {
		t.Fatal("old receipt: the source CA certificate accepted")
	}
	// Documented residual (OPS-05): without the source CA key identity the
	// re-signed CA is a CA the receipt never saw.
	if r.CheckKeySet(tgtCA, [][]byte{f.resigned}, f.tgtExec) != nil {
		t.Fatal("old receipt behaviour changed: expected the hash-only comparison")
	}
	// Mixed: a new target identity against an old source identity, as a
	// restore by this release of a backup taken by an older one writes.
	mixed, err := LoadReceipt(writeReceipt(t, v2Receipt(f.tgtID, withoutCAKey(f.srcID), SourceExecutionKeyRetained)))
	if err != nil || mixed.CheckKeySet(tgtCA, [][]byte{f.next}, f.tgtExec) != nil || mixed.CheckKeySet(tgtCA, [][]byte{srcCA}, f.tgtExec) == nil {
		t.Fatal("receipt with an old source identity", err)
	}
}

// A takeover (v1 receipt) is unchanged: it names the source keys as its own,
// with or without the CA key identity.
func TestTakeoverReceiptUnchangedByCAKeyIdentity(t *testing.T) {
	f := newRestoredFixture(t)
	srcCA := []byte(f.src.NodeCACertPEM)
	for name, keys := range map[string]KeyIdentity{"with CA key identity": f.srcID, "without": withoutCAKey(f.srcID)} {
		v1 := v2Receipt(keys, keys, "")
		v1.Format, v1.Mode, v1.AttestationSHA256, v1.SourceKeys = receiptFormat, ModeTakeover, strings.Repeat("b", 64), nil
		r, err := LoadReceipt(writeReceipt(t, v1))
		if err != nil {
			t.Fatal(name, "takeover receipt refused", err)
		}
		if r.CheckKeys(srcCA, f.srcID.ExecutionSigningPublicKey) != nil || r.CheckKeySet(srcCA, [][]byte{f.next}, f.srcID.ExecutionSigningPublicKey) != nil || r.CheckKeySet(f.next, [][]byte{srcCA}, f.srcID.ExecutionSigningPublicKey) != nil {
			t.Fatal(name, "takeover keys refused")
		}
		if r.CheckKeys(f.resigned, f.srcID.ExecutionSigningPublicKey) == nil || r.CheckKeys([]byte(f.tgt.NodeCACertPEM), f.srcID.ExecutionSigningPublicKey) == nil {
			t.Fatal(name, "takeover accepted a CA other than the receipt's")
		}
	}
}

func TestReceiptRefusesMalformedCAKeyIdentity(t *testing.T) {
	f := newRestoredFixture(t)
	for name, edit := range map[string]func(*Receipt){
		"target not hex":         func(r *Receipt) { r.Keys.NodeCASPKISHA256 = strings.Repeat("g", 64) },
		"target short":           func(r *Receipt) { r.Keys.NodeCASPKISHA256 = "ab" },
		"source not hex":         func(r *Receipt) { r.SourceKeys.NodeCASPKISHA256 = strings.Repeat("Z", 64) },
		"source without CA hash": func(r *Receipt) {
			// Both sides without a CA certificate, so only the source's
			// stray CA key identity is wrong.
			r.SourceKeys.NodeCACertSHA256, r.Keys.NodeCACertSHA256, r.Keys.NodeCASPKISHA256 = "", "", ""
		},
		"source shares CA key":   func(r *Receipt) { r.Keys.NodeCASPKISHA256 = f.srcID.NodeCASPKISHA256 },
		"v1 key without CA hash": func(r *Receipt) {
			r.Format, r.SourceKeys, r.SourceExecutionKey = receiptFormat, nil, ""
			r.Keys.NodeCACertSHA256 = ""
		},
	} {
		src := f.srcID
		bad := v2Receipt(f.tgtID, src, SourceExecutionKeyRetained)
		edit(&bad)
		if _, err := LoadReceipt(writeReceipt(t, bad)); err == nil {
			t.Fatal(name, "accepted")
		}
	}
}

// sealBundle writes a bundle with the given public header, as an older or a
// tampering exporter would.
func sealBundle(t *testing.T, wrap string, h bundleHeader, m keyMaterial) string {
	t.Helper()
	key, keyID, err := readWrappingKey(wrap)
	if err != nil {
		t.Fatal(err)
	}
	h.WrappingKeyID, h.Format, h.Cipher = keyID, bundleFormat, "AES-256-GCM"
	header, _ := json.Marshal(h)
	plain, _ := json.Marshal(m)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	out, _ := json.Marshal(bundleFile{Header: base64.StdEncoding.EncodeToString(header), Public: h, Nonce: base64.StdEncoding.EncodeToString(nonce), Ciphertext: base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plain, header))})
	p := filepath.Join(privateDir(t), "keys.bundle")
	writeSecret(t, p, out)
	return p
}

// A bundle exported before the CA key identity existed still opens; a
// header that records a CA key identity must match its material.
func TestKeyBundleCAKeyIdentityCompatibility(t *testing.T) {
	_, m, id := sourceKeys(t)
	wrap := filepath.Join(privateDir(t), "wrap.key")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	h := bundleHeader{CreatedAt: time.Now().UTC(), SourceOrigin: "https://original.example"}
	h.Keys = withoutCAKey(id)
	old := sealBundle(t, wrap, h, m)
	raw, _ := os.ReadFile(old)
	if bytes.Contains(raw, []byte("node_ca_spki_sha256")) {
		t.Fatal("fixture: the old bundle must not carry the CA key identity")
	}
	for name, want := range map[string]KeyIdentity{"new manifest": id, "old manifest": withoutCAKey(id)} {
		if _, got, err := openKeyBundle(old, wrap, want); err != nil || got.Keys != withoutCAKey(id) {
			t.Fatal(name, "bundle without the CA key identity refused", err)
		}
	}
	h.Keys = id
	if _, _, err := openKeyBundle(sealBundle(t, wrap, h, m), wrap, id); err != nil {
		t.Fatal("bundle with the CA key identity refused", err)
	}
	_, _, other := sourceKeys(t)
	h.Keys.NodeCASPKISHA256 = other.NodeCASPKISHA256
	if _, _, err := openKeyBundle(sealBundle(t, wrap, h, m), wrap, id); err == nil || !strings.Contains(err.Error(), "does not match its header") {
		t.Fatal("bundle whose header names another CA key accepted", err)
	}
	// The execution key needs no such field: its identity is the public key.
	s, _ := executiongrant.NewSigner([]byte(m.ExecutionSigningKeyPEM))
	if id.ExecutionSigningPublicKey != s.PublicKey() {
		t.Fatal("execution key identity is not its public key")
	}
}
