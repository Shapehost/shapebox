package upgradegrant

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"reflect"
	"testing"
	"time"
)

type unavailableEndpointKey struct{ crypto.Signer }

func (unavailableEndpointKey) Public() crypto.PublicKey { panic("unavailable signer") }

func TestEndpointIdentity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, server, client, other := streamTestCertificates(t, now)
	_, _, expired, _ := streamTestCertificates(t, now.Add(-time.Hour))
	_, _, future, _ := streamTestCertificates(t, now.Add(time.Hour))
	for _, name := range []string{"client", "server", "snapshot", "client_as_server", "server_as_client", "invalid_role", "missing_chain", "bad_der", "bad_intermediate", "expired", "future", "expired_intermediate", "no_key", "wrong_key", "short_key", "nil_key", "short_pointer", "malformed_rsa", "malformed_ecdsa", "unavailable"} {
		t.Run(name, func(t *testing.T) {
			id := client
			role := x509.ExtKeyUsageClientAuth
			switch name {
			case "server":
				id, role = server, x509.ExtKeyUsageServerAuth
			case "snapshot":
				id.Certificate = [][]byte{bytes.Clone(id.Certificate[0])}
				id.Leaf = &x509.Certificate{Raw: []byte("untrusted cache")}
				id.OCSPStaple = []byte{1}
				id.SignedCertificateTimestamps = [][]byte{{2}}
				id.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.Ed25519}
			case "client_as_server":
				role = x509.ExtKeyUsageServerAuth
			case "server_as_client":
				id = server
			case "invalid_role":
				role = x509.ExtKeyUsageAny
			case "missing_chain":
				id.Certificate = nil
			case "bad_der":
				id.Certificate = [][]byte{{0}}
			case "bad_intermediate":
				id.Certificate = [][]byte{id.Certificate[0], {0}}
			case "expired":
				id = expired
			case "future":
				id = future
			case "expired_intermediate":
				id.Certificate = [][]byte{id.Certificate[0], expired.Certificate[0]}
			case "no_key":
				id.PrivateKey = nil
			case "wrong_key":
				id.PrivateKey = other.PrivateKey
			case "short_key":
				id.PrivateKey = ed25519.PrivateKey{1}
			case "nil_key":
				id.PrivateKey = (*ed25519.PrivateKey)(nil)
			case "short_pointer":
				id.PrivateKey = &ed25519.PrivateKey{1}
			case "malformed_rsa":
				id.PrivateKey = &rsa.PrivateKey{}
			case "malformed_ecdsa":
				id.PrivateKey = &ecdsa.PrivateKey{}
			case "unavailable":
				id.PrivateKey = unavailableEndpointKey{}
			}
			got, err := EndpointIdentity(id, role)
			if name != "client" && name != "server" && name != "snapshot" {
				if err != errEndpointIdentity || !reflect.DeepEqual(got, tls.Certificate{}) {
					t.Fatal("released invalid identity", err)
				}
				return
			}
			if err != nil || got.Leaf == nil || !bytes.Equal(got.Leaf.Raw, id.Certificate[0]) || !reflect.DeepEqual(got.PrivateKey, id.PrivateKey) {
				t.Fatal("lost endpoint identity", err)
			}
			if name == "snapshot" {
				id.Certificate[0][0] ^= 1
				id.OCSPStaple[0] = 0
				id.SignedCertificateTimestamps[0][0] = 0
				id.SupportedSignatureAlgorithms[0] = 0
				if !bytes.Equal(got.Certificate[0], client.Certificate[0]) || !bytes.Equal(got.Leaf.Raw, client.Certificate[0]) || got.OCSPStaple[0] != 1 || got.SignedCertificateTimestamps[0][0] != 2 || got.SupportedSignatureAlgorithms[0] != tls.Ed25519 {
					t.Fatal("identity data changed after review")
				}
			}
		})
	}
}
