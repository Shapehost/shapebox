package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
)

type authority struct {
	caPEM []byte
	pub   string
	id    cprecovery.KeyIdentity
}

func newAuthority(t *testing.T) authority {
	t.Helper()
	ca, _, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(ca)
	sum := sha256.Sum256(block.Bytes)
	return authority{ca, s.PublicKey(), cprecovery.KeyIdentity{NodeCACertSHA256: hex.EncodeToString(sum[:]), ExecutionSigningPublicKey: s.PublicKey()}}
}

// OPS-05 K1: the control plane's startup gate on a restored installation.
func TestRestoredAuthorityGate(t *testing.T) {
	source, target, other := newAuthority(t), newAuthority(t), newAuthority(t)
	fenced := func(disposition string) *cprecovery.Receipt {
		src := source.id
		return &cprecovery.Receipt{Mode: cprecovery.ModeFenced, Keys: target.id, SourceKeys: &src, SourceExecutionKey: disposition}
	}
	configured := []string{other.pub}

	if got, err := restoredAuthority(nil, source.caPEM, nil, source.pub, configured); err != nil || !reflect.DeepEqual(got, configured) {
		t.Fatal("ordinary installation changed", got, err)
	}
	takeover := &cprecovery.Receipt{Mode: cprecovery.ModeTakeover, Keys: source.id}
	if got, err := restoredAuthority(takeover, source.caPEM, nil, source.pub, configured); err != nil || !reflect.DeepEqual(got, configured) {
		t.Fatal("takeover (v1) behaviour changed", got, err)
	}
	if _, err := restoredAuthority(takeover, target.caPEM, nil, target.pub, configured); err == nil {
		t.Fatal("takeover accepted keys other than the receipt's")
	}

	got, err := restoredAuthority(fenced(cprecovery.SourceExecutionKeyRetained), target.caPEM, nil, target.pub, configured)
	if err != nil || !reflect.DeepEqual(got, []string{other.pub, source.pub}) {
		t.Fatal("retained source key not loaded as verification-only", got, err)
	}
	for name, loaded := range map[string]authority{
		"source keys":          source,
		"source CA":            {caPEM: source.caPEM, pub: target.pub},
		"source execution key": {caPEM: target.caPEM, pub: source.pub},
		"other keys":           other,
	} {
		for _, d := range []string{cprecovery.SourceExecutionKeyRetained, cprecovery.SourceExecutionKeyCompromised} {
			if _, err := restoredAuthority(fenced(d), loaded.caPEM, nil, loaded.pub, nil); err == nil {
				t.Fatal(name, d, "accepted at startup")
			}
		}
	}
	// A receipt that names the source keys as the target's is refused too.
	copied := fenced(cprecovery.SourceExecutionKeyRetained)
	copied.Keys = source.id
	if _, err := restoredAuthority(copied, source.caPEM, nil, source.pub, nil); err == nil {
		t.Fatal("source keys accepted through a receipt that names them")
	}

	// OPS-05 K2: a rotated node CA set starts when the receipt's (target)
	// CA is one member, and never with the source CA in it.
	if _, err := restoredAuthority(fenced(cprecovery.SourceExecutionKeyRetained), other.caPEM, [][]byte{target.caPEM}, target.pub, nil); err != nil {
		t.Fatal("rotated CA set with the receipt's CA verify-only", err)
	}
	if _, err := restoredAuthority(fenced(cprecovery.SourceExecutionKeyRetained), target.caPEM, [][]byte{source.caPEM}, target.pub, nil); err == nil {
		t.Fatal("source CA accepted as verify-only")
	}

	compromised := fenced(cprecovery.SourceExecutionKeyCompromised)
	if got, err := restoredAuthority(compromised, target.caPEM, nil, target.pub, configured); err != nil || !reflect.DeepEqual(got, configured) {
		t.Fatal("compromised source key added to the retired keys", got, err)
	}
	if _, err := restoredAuthority(compromised, target.caPEM, nil, target.pub, []string{source.pub}); err == nil {
		t.Fatal("startup accepted the compromised source key as a retired key")
	}
}
