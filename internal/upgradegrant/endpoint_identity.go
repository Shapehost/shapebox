package upgradegrant

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"reflect"
	"slices"
	"time"
)

var errEndpointIdentity = errors.New("invalid upgrade endpoint identity")

// EndpointIdentity takes a private copy of the public certificate data for
// one TLS role. The caller retains its signer and must keep it stable. The
// peer still verifies the chain, role and independently provisioned pin.
func EndpointIdentity(id tls.Certificate, role x509.ExtKeyUsage) (tls.Certificate, error) {
	var zero tls.Certificate
	if role != x509.ExtKeyUsageClientAuth && role != x509.ExtKeyUsageServerAuth || len(id.Certificate) == 0 {
		return zero, errEndpointIdentity
	}
	id.Certificate = slices.Clone(id.Certificate)
	for i, raw := range id.Certificate {
		id.Certificate[i] = bytes.Clone(raw)
		cert, err := x509.ParseCertificate(id.Certificate[i])
		now := time.Now()
		if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return zero, errEndpointIdentity
		}
		if i == 0 {
			id.Leaf = cert
		}
	}
	leaf := id.Leaf
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, role) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) ||
		!endpointSignerMatches(id.PrivateKey, leaf.RawSubjectPublicKeyInfo) {
		return zero, errEndpointIdentity
	}
	id.SupportedSignatureAlgorithms = slices.Clone(id.SupportedSignatureAlgorithms)
	id.OCSPStaple = bytes.Clone(id.OCSPStaple)
	id.SignedCertificateTimestamps = slices.Clone(id.SignedCertificateTimestamps)
	for i, raw := range id.SignedCertificateTimestamps {
		id.SignedCertificateTimestamps[i] = bytes.Clone(raw)
	}
	return id, nil
}

func endpointSignerMatches(key crypto.PrivateKey, expected []byte) (matches bool) {
	signer, ok := key.(crypto.Signer)
	if !ok || reflect.ValueOf(signer).Kind() == reflect.Pointer && reflect.ValueOf(signer).IsNil() {
		return false
	}
	// A malformed or unavailable signer can panic when asked for its public
	// key. Limit recovery to key inspection and discard any provider detail.
	defer func() {
		if recover() != nil {
			matches = false
		}
	}()
	switch k := signer.(type) {
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return false
		}
	case *ed25519.PrivateKey:
		if len(*k) != ed25519.PrivateKeySize {
			return false
		}
	case *rsa.PrivateKey:
		if k.N == nil || k.D == nil || k.D.Sign() <= 0 {
			return false
		}
	case *ecdsa.PrivateKey:
		if k.Curve == nil || k.X == nil || k.Y == nil || k.D == nil || k.D.Sign() <= 0 {
			return false
		}
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	return err == nil && bytes.Equal(public, expected)
}
