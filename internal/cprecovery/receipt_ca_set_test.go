package cprecovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

func caPEMAndHash(t *testing.T) ([]byte, string) {
	t.Helper()
	ca, _, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(ca)
	sum := sha256.Sum256(b.Bytes)
	return ca, hex.EncodeToString(sum[:])
}

// OPS-05 K2: a restored installation starts with a rotated node CA set when
// the receipt's CA is in the set, and only then.
func TestReceiptCheckKeySetIsRotationAware(t *testing.T) {
	receiptCA, receiptHash := caPEMAndHash(t)
	next, _ := caPEMAndHash(t)
	other, _ := caPEMAndHash(t)
	const exec = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	r := Receipt{Keys: KeyIdentity{NodeCACertSHA256: receiptHash, ExecutionSigningPublicKey: exec}}

	// Without a verify-only CA it is exactly CheckKeys.
	if r.CheckKeySet(receiptCA, nil, exec) != nil {
		t.Fatal("the receipt's CA alone")
	}
	if r.CheckKeySet(next, nil, exec) == nil {
		t.Fatal("a new active CA without the receipt's CA")
	}
	// R1: the receipt's CA active, a successor staged as verify-only.
	if r.CheckKeySet(receiptCA, [][]byte{next}, exec) != nil {
		t.Fatal("successor staged as verify-only")
	}
	// R2-R3: the successor active, the receipt's CA verify-only.
	if r.CheckKeySet(next, [][]byte{receiptCA}, exec) != nil {
		t.Fatal("receipt CA kept as verify-only")
	}
	noCA := Receipt{Keys: KeyIdentity{ExecutionSigningPublicKey: exec}}
	refused := map[string]func() error{
		"receipt CA absent from the set":   func() error { return r.CheckKeySet(next, [][]byte{other}, exec) },
		"receipt CA listed twice":          func() error { return r.CheckKeySet(receiptCA, [][]byte{receiptCA}, exec) },
		"execution key differs":            func() error { return r.CheckKeySet(next, [][]byte{receiptCA}, "B"+exec[1:]) },
		"execution key missing":            func() error { return r.CheckKeySet(next, [][]byte{receiptCA}, "") },
		"no active CA":                     func() error { return r.CheckKeySet(nil, [][]byte{receiptCA}, exec) },
		"verify-only PEM invalid":          func() error { return r.CheckKeySet(receiptCA, [][]byte{[]byte("x")}, exec) },
		"active PEM invalid":               func() error { return r.CheckKeySet([]byte("x"), [][]byte{receiptCA}, exec) },
		"receipt without CA, verify-only":  func() error { return noCA.CheckKeySet(next, [][]byte{receiptCA}, exec) },
		"receipt without CA, active given": func() error { return noCA.CheckKeySet(next, nil, exec) },
	}
	for name, f := range refused {
		if f() == nil {
			t.Fatal("accepted:", name)
		}
	}
}

// After a fenced restore (v2 receipt) the source installation's CA is never
// loaded, as active or as verify-only, and the rotation-aware check still
// holds for the target's own CA.
func TestReceiptCheckKeySetRefusesSourceCA(t *testing.T) {
	targetCA, targetHash := caPEMAndHash(t)
	sourceCA, sourceHash := caPEMAndHash(t)
	next, _ := caPEMAndHash(t)
	const exec = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const sourceExec = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	r := Receipt{Format: receiptFormatV2, Mode: ModeFenced, Keys: KeyIdentity{NodeCACertSHA256: targetHash, ExecutionSigningPublicKey: exec}, SourceKeys: &KeyIdentity{NodeCACertSHA256: sourceHash, ExecutionSigningPublicKey: sourceExec}, SourceExecutionKey: SourceExecutionKeyRetained}
	if r.CheckKeySet(next, [][]byte{targetCA}, exec) != nil || r.CheckKeySet(targetCA, [][]byte{next}, exec) != nil {
		t.Fatal("a rotated target CA set")
	}
	if r.CheckKeySet(targetCA, [][]byte{sourceCA}, exec) == nil {
		t.Fatal("the source CA accepted as verify-only")
	}
	if r.CheckKeySet(sourceCA, [][]byte{targetCA}, exec) == nil {
		t.Fatal("the source CA accepted as active")
	}
	if r.CheckKeySet(next, [][]byte{targetCA}, sourceExec) == nil {
		t.Fatal("the source execution key accepted")
	}
}
