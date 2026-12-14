// Package nodepki issues short-lived node client identities from agent-owned CSRs.
package nodepki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/url"
	"os"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

const MaxPEMBytes = 16384

// CertificateLifetime is the validity of every issued node certificate. The
// issuer refuses to issue once the CA cannot cover a whole one (CanCover).
const CertificateLifetime = time.Hour

// Node CA validity in calendar years from creation (OPS-05 K3, OPS-36; owner
// decision 2026-12-05). The default applies only to CAs created from now on:
// an existing CA keeps the NotAfter in its certificate file, which nothing
// rewrites. The bounds are what shapebox node-ca-init --validity-years accepts.
const (
	DefaultCAValidityYears = 3
	MinCAValidityYears     = 1
	MaxCAValidityYears     = 3
)

var nodeIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

type Issuer struct {
	certificate *x509.Certificate
	key         crypto.Signer
	caPEM       []byte
}

func onePEM(data []byte, kind string) ([]byte, error) {
	if len(data) == 0 || len(data) > MaxPEMBytes {
		return nil, errors.New("PEM size outside bounds")
	}
	// pem.Decode skips non-PEM text and malformed blocks. A damaged
	// predecessor must not let a later block become the selected identity.
	if !bytes.HasPrefix(data, []byte("-----BEGIN ")) || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil, errors.New("invalid PEM envelope")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(rest) != 0 {
		return nil, errors.New("invalid PEM envelope")
	}
	return block.Bytes, nil
}
func supported(key any) bool {
	switch k := key.(type) {
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() && k.X != nil && k.Y != nil && k.Curve.IsOnCurve(k.X, k.Y)
	}
	return false
}
func ParseCSR(data []byte) (*x509.CertificateRequest, error) {
	der, err := onePEM(data, "CERTIFICATE REQUEST")
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if err = csr.CheckSignature(); err != nil {
		return nil, err
	}
	if !supported(csr.PublicKey) {
		return nil, errors.New("CSR requires Ed25519 or P-256")
	}
	return csr, nil
}

// GenerateAgentCSR returns a PKCS8 private key and CSR. The private key belongs
// only on the agent; never transmit it to the enrollment endpoint.
func GenerateAgentCSR() (keyPEM, csrPEM []byte, err error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), nil
}
func serial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err == nil && n.Sign() == 0 {
		n = big.NewInt(1)
	}
	return n, err
}

// CreateCA makes a node CA valid DefaultCAValidityYears from now.
func CreateCA(now time.Time) (certPEM, keyPEM []byte, err error) {
	return CreateCAValidFor(now, DefaultCAValidityYears)
}

// CreateCAValidFor makes a node CA valid the given number of calendar years
// from now, within MinCAValidityYears..MaxCAValidityYears.
func CreateCAValidFor(now time.Time, years int) (certPEM, keyPEM []byte, err error) {
	if years < MinCAValidityYears || years > MaxCAValidityYears {
		return nil, nil, errors.New("node CA validity must be 1 to 3 years")
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	id, err := serial()
	if err != nil {
		return nil, nil, err
	}
	cert := &x509.Certificate{SerialNumber: id, Subject: pkix.Name{CommonName: "Shapebox node CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(years, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, key)
	if err != nil {
		return nil, nil, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), nil
}
func NewIssuer(certPEM, keyPEM []byte) (*Issuer, error) {
	der, err := onePEM(certPEM, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	raw, err := onePEM(keyPEM, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	private, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		return nil, err
	}
	key, ok := private.(crypto.Signer)
	if !ok || !supported(key.Public()) {
		return nil, errors.New("unsupported CA key")
	}
	a, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	b, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	if string(a) != string(b) || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("invalid CA certificate/key")
	}
	if err = cert.CheckSignatureFrom(cert); err != nil {
		return nil, errors.New("CA must be self-signed")
	}
	return &Issuer{cert, key, append([]byte(nil), certPEM...)}, nil
}
func Load(certPath, keyPath string) (*Issuer, error) {
	key, err := config.ReadSecret(keyPath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(certPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxPEMBytes+1))
	if err != nil {
		return nil, err
	}
	return NewIssuer(data, key)
}
func (i *Issuer) Issue(csr *x509.CertificateRequest, nodeID, pool string) ([]byte, []byte, error) {
	return i.issueAt(csr, nodeID, pool, time.Now())
}
func (i *Issuer) issueAt(csr *x509.CertificateRequest, nodeID, pool string, now time.Time) ([]byte, []byte, error) {
	if csr == nil || len(csr.Raw) == 0 || len(csr.Raw) > MaxPEMBytes || !nodeIDPattern.MatchString(nodeID) || pool == "" || len(pool) > 128 {
		return nil, nil, errors.New("invalid node identity")
	}
	// Reparse raw bytes: exported CSR fields must not substitute a different key.
	checked, err := x509.ParseCertificateRequest(csr.Raw)
	if err != nil {
		return nil, nil, err
	}
	if err = checked.CheckSignature(); err != nil {
		return nil, nil, err
	}
	if !supported(checked.PublicKey) {
		return nil, nil, errors.New("unsupported CSR key")
	}
	if !i.CanCover(now) {
		return nil, nil, errors.New("CA validity cannot cover node certificate")
	}
	id, err := serial()
	if err != nil {
		return nil, nil, err
	}
	identity := &url.URL{Scheme: "spiffe", Host: "shapebox", Path: "/nodes/" + nodeID}
	cert := &x509.Certificate{SerialNumber: id, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(CertificateLifetime), URIs: []*url.URL{identity}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, i.certificate, checked.PublicKey, i.key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), append([]byte(nil), i.caPEM...), nil
}

// CanCover reports whether the CA is valid at now and still valid when a node
// certificate issued at now expires: the rule issueAt enforces. Once it is
// false, enrollment, rotation and expired-certificate recovery all fail.
func (i *Issuer) CanCover(now time.Time) bool {
	return !now.Before(i.certificate.NotBefore) && now.Add(CertificateLifetime).Before(i.certificate.NotAfter)
}

// NotBefore and NotAfter are the CA certificate's validity bounds.
func (i *Issuer) NotBefore() time.Time { return i.certificate.NotBefore }
func (i *Issuer) NotAfter() time.Time  { return i.certificate.NotAfter }

// Convenience APIs keep key generation on the agent and CA loading on the server.
func LoadIssuer(certPEM, keyPEM []byte) (*Issuer, error) { return NewIssuer(certPEM, keyPEM) }
func GenerateCA() (certPEM, keyPEM []byte, err error)    { return CreateCA(time.Now()) }
func GenerateKeyCSR() (keyPEM, csrPEM []byte, err error) { return GenerateAgentCSR() }
func (i *Issuer) CAPEM() []byte                          { return append([]byte(nil), i.caPEM...) }
