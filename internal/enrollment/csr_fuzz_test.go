package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
)

func fuzzCSR(f *testing.F, key any) []byte {
	der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agents-cloud-node"}}, key)
	if e != nil {
		f.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// FuzzParseCSR feeds certificate requests to parseCSR, which both redeem
// routes run before the enrollment or recovery token is looked up: any
// client that reaches the route chooses these bytes (SEC-14). An accepted
// input is at most 16 KiB, is exactly one CERTIFICATE REQUEST block with
// nothing but whitespace after it, carries a signature that verifies, and
// round-trips through its canonical PEM. A second block or a changed
// signature byte is refused.
func FuzzParseCSR(f *testing.F) {
	ed := fuzzCSR(f, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2a}, ed25519.SeedSize)))
	ec, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		f.Fatal(e)
	}
	p256 := fuzzCSR(f, ec)
	f.Add(ed)
	f.Add(p256)
	f.Add(append(append([]byte{}, ed...), " \n\t"...))
	f.Add(append(append([]byte{}, ed...), p256...))
	f.Add(bytes.Replace(ed, []byte("CERTIFICATE REQUEST"), []byte("CERTIFICATE"), 2))
	f.Add(append(append([]byte{}, ed...), bytes.Repeat([]byte(" "), 16385-len(ed))...))
	f.Add(append(append([]byte{}, ed...), bytes.Repeat([]byte(" "), 16384-len(ed))...))
	f.Add([]byte("-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		csr, err := parseCSR(in)
		if err != nil {
			if csr != nil || err != ErrInvalid {
				t.Fatalf("refusal returned %v, %v", csr, err)
			}
			return
		}
		if len(in) > 16384 {
			t.Fatalf("accepted a %d-byte request", len(in))
		}
		block, rest := pem.Decode(in)
		if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(block.Bytes, csr.Raw) {
			t.Fatal("accepted bytes other than exactly one request block")
		}
		if csr.CheckSignature() != nil {
			t.Fatal("accepted a request whose signature does not verify")
		}
		canonical := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
		if len(canonical) <= 16384 {
			again, e := parseCSR(canonical)
			if e != nil || !bytes.Equal(again.Raw, csr.Raw) {
				t.Fatalf("canonical request does not round trip: %v", e)
			}
		}
		if second := append(append([]byte{}, in...), canonical...); len(second) <= 16384 {
			if _, e := parseCSR(second); e == nil {
				t.Fatal("accepted a second block after the request")
			}
		}
		// The last DER byte is inside the signature: changing it must break
		// the signature, or the DER, but never be accepted.
		tampered := append([]byte{}, csr.Raw...)
		tampered[len(tampered)-1] ^= 0x01
		if _, e := parseCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tampered})); e == nil {
			t.Fatal("accepted a request with a changed signature")
		}
	})
}
