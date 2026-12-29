package cprecovery

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestVerificationIdentityCanonical(t *testing.T) {
	_, _, active := sourceKeys(t)
	_, other, id := sourceKeys(t)
	keys := otherPublicKeys(t, maxRetiredExecutionKeys)
	slices.Sort(keys)
	want := VerificationIdentity{
		VerifyCACertSHA256:   id.NodeCACertSHA256,
		VerifyCASPKISHA256:   id.NodeCASPKISHA256,
		RetiredExecutionKeys: strings.Join(keys, ","),
	}
	ca := [][]byte{[]byte(other.NodeCACertPEM)}
	for range 2 {
		slices.Reverse(keys)
		before := slices.Clone(keys)
		got, err := verificationIdentity(active, ca, keys)
		if err != nil || got != want || !slices.Equal(keys, before) {
			t.Fatalf("verification identity mismatch or input mutated: %v", err)
		}
	}
	legacy, err := json.Marshal(active)
	if err != nil || !active.validVerification() || strings.Contains(string(legacy), "verify_") || strings.Contains(string(legacy), "retired") {
		t.Fatal("legacy representation changed", err)
	}
	active.VerificationIdentity = want
	b, err := json.Marshal(active)
	if err != nil || strings.Contains(string(b), "-----BEGIN") {
		t.Fatal("public identity contains PEM or cannot be encoded", err)
	}
	var decoded KeyIdentity
	if err := json.Unmarshal(b, &decoded); err != nil || decoded != active || !decoded.validVerification() {
		t.Fatal("public identity did not round-trip", err)
	}
}

func TestVerificationIdentityRefusals(t *testing.T) {
	_, material, active := sourceKeys(t)
	_, other, id := sourceKeys(t)
	ca := []byte(other.NodeCACertPEM)
	alias := resignSourceCA(t, []byte(material.NodeCACertPEM), []byte(material.NodeCAKeyPEM))
	caSigner, err := executiongrant.NewSigner([]byte(other.NodeCAKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	keys := otherPublicKeys(t, maxRetiredExecutionKeys+1)
	slices.Sort(keys)
	for name, tc := range map[string]struct {
		certs [][]byte
		keys  []string
	}{
		"invalid CA":          {certs: [][]byte{[]byte("bad")}},
		"extra PEM":           {certs: [][]byte{append(slices.Clone(ca), ca...)}},
		"multiple CAs":        {certs: [][]byte{ca, ca}},
		"active CA":           {certs: [][]byte{[]byte(material.NodeCACertPEM)}},
		"same CA key":         {certs: [][]byte{alias}},
		"active signer":       {keys: []string{active.ExecutionSigningPublicKey}},
		"CA as retired":       {certs: [][]byte{ca}, keys: []string{caSigner.PublicKey()}},
		"duplicate":           {keys: []string{keys[0], keys[0]}},
		"empty key":           {keys: []string{""}},
		"joined keys":         {keys: []string{strings.Join(keys[:2], ",")}},
		"noncanonical base64": {keys: []string{strings.Repeat("B", 43)}},
		"overflow":            {keys: keys},
	} {
		t.Run(name, func(t *testing.T) {
			if v, err := verificationIdentity(active, tc.certs, tc.keys); err == nil || v != (VerificationIdentity{}) {
				t.Fatal("accepted invalid authority or returned partial identity")
			}
		})
	}
	for name, v := range map[string]VerificationIdentity{
		"missing key hash":   {VerifyCACertSHA256: id.NodeCACertSHA256},
		"missing cert hash":  {VerifyCASPKISHA256: id.NodeCASPKISHA256},
		"invalid key hash":   {VerifyCACertSHA256: id.NodeCACertSHA256, VerifyCASPKISHA256: "bad"},
		"unordered":          {RetiredExecutionKeys: keys[1] + "," + keys[0]},
		"trailing separator": {RetiredExecutionKeys: keys[0] + ","},
		"too many stored":    {RetiredExecutionKeys: strings.Join(keys, ",")},
	} {
		k := active
		k.VerificationIdentity = v
		if k.validVerification() {
			t.Errorf("accepted stored identity with %s", name)
		}
	}
}
