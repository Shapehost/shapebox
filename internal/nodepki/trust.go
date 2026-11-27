package nodepki

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
)

// MaxVerifyOnlyCAs bounds the verify-only node CAs a control plane loads
// (OPS-05 K2, docs/design/authority-key-rotation.md §2.3). Two live
// predecessors would mean a rotation started before the last one finished.
const MaxVerifyOnlyCAs = 1

// TrustSet is the node CAs a control plane verifies node client certificates
// under: exactly one active CA, the Issuer, which is the only one that signs,
// and at most one verify-only CA, for which no key is loaded. A verify-only
// CA can therefore never authorize a new node certificate: it only keeps
// certificates it signed earlier verifiable at the TLS layer while they last
// (design §2.1 rule 1). The database check of every node certificate
// (fingerprint, serial, status, revocation) is unchanged.
type TrustSet struct {
	active *Issuer
	verify []*x509.Certificate
}

// NewTrustSet checks each verify-only CA certificate (one PEM block, a
// self-signed CA with certificate-signing usage and an Ed25519 or P-256 key)
// and refuses the active CA itself, a CA with the active CA's key, and a
// duplicate. Validity is not checked: an expired verify-only CA verifies
// nothing, and a restored installation may have to keep its receipt's CA
// listed (cprecovery.Receipt.CheckKeySet).
func NewTrustSet(active *Issuer, verifyOnlyPEMs [][]byte) (*TrustSet, error) {
	if active == nil {
		return nil, errors.New("trust set requires an active node CA")
	}
	if len(verifyOnlyPEMs) > MaxVerifyOnlyCAs {
		return nil, errors.New("too many verify-only node CAs")
	}
	activeKey, err := x509.MarshalPKIXPublicKey(active.certificate.PublicKey)
	if err != nil {
		return nil, err
	}
	t := &TrustSet{active: active}
	seen := map[string]bool{hex.EncodeToString(sha256Of(active.certificate.Raw)): true}
	for _, p := range verifyOnlyPEMs {
		cert, err := ParseCA(p)
		if err != nil {
			return nil, err
		}
		key, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err != nil {
			return nil, err
		}
		id := hex.EncodeToString(sha256Of(cert.Raw))
		if seen[id] || bytes.Equal(key, activeKey) {
			return nil, errors.New("verify-only node CA must differ from the active CA and its key")
		}
		seen[id] = true
		t.verify = append(t.verify, cert)
	}
	return t, nil
}

// ParseCA parses one node CA certificate PEM with the checks NewIssuer applies
// to the certificate, without a key.
func ParseCA(certPEM []byte) (*x509.Certificate, error) {
	der, err := onePEM(certPEM, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if !supported(cert.PublicKey) || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("invalid node CA certificate")
	}
	if err = cert.CheckSignatureFrom(cert); err != nil {
		return nil, errors.New("CA must be self-signed")
	}
	return cert, nil
}

// Issuer is the active CA, the only member that signs.
func (t *TrustSet) Issuer() *Issuer { return t.active }

// VerifyOnly returns the verify-only CA certificates.
func (t *TrustSet) VerifyOnly() []*x509.Certificate {
	return append([]*x509.Certificate(nil), t.verify...)
}

// Pool is the TLS ClientCAs pool: the active CA and every verify-only CA.
func (t *TrustSet) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(t.active.certificate)
	for _, c := range t.verify {
		pool.AddCert(c)
	}
	return pool
}

// Certificate is the issuer's CA certificate. enrollment.Store uses it to
// require that every certificate it records was signed by this CA.
func (i *Issuer) Certificate() *x509.Certificate {
	if i == nil {
		return nil
	}
	return i.certificate
}

func sha256Of(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// CAIdentity is the public identity of a node CA (OPS-05 K2b): CertSHA256 is
// the SHA-256 of the certificate's DER, the value node_certificates
// .issuer_sha256 holds; SPKISHA256 is the SHA-256 of the SubjectPublicKeyInfo
// re-encoded from the parsed key (x509.MarshalPKIXPublicKey), the key
// identity of cprecovery (node_ca_spki_sha256). A CA re-signed with the same
// key has another CertSHA256 and the same SPKISHA256, so retirement compares
// SPKISHA256.
type CAIdentity struct {
	CertSHA256 [32]byte
	SPKISHA256 [32]byte
}

// IdentityOf returns the identity of a node CA certificate.
func IdentityOf(cert *x509.Certificate) (CAIdentity, error) {
	if cert == nil {
		return CAIdentity{}, errors.New("no node CA certificate")
	}
	key, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return CAIdentity{}, err
	}
	return CAIdentity{CertSHA256: sha256.Sum256(cert.Raw), SPKISHA256: sha256.Sum256(key)}, nil
}

// Identities returns the identities of the active CA and of each verify-only
// CA, in that order.
func (t *TrustSet) Identities() (CAIdentity, []CAIdentity, error) {
	active, err := IdentityOf(t.active.certificate)
	if err != nil {
		return CAIdentity{}, nil, err
	}
	var verify []CAIdentity
	for _, c := range t.verify {
		id, err := IdentityOf(c)
		if err != nil {
			return CAIdentity{}, nil, err
		}
		verify = append(verify, id)
	}
	return active, verify, nil
}
