package cprecovery

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/nodepki"
)

// KeyIdentity is the public identity of the authority keys an installation
// needs: the node enrollment CA (issues/validates node identities) and the
// execution grant signer (nodes verify every execution grant with it). It is
// recorded in the backup manifest and in the wrapped bundle header so a
// restore refuses keys that do not belong to the backed-up metadata.
//
// The product has no snapshot/data encryption key today (D-05 open); TLS
// server, preview TLS and OIDC client secrets are installation-replaceable and
// deliberately not exported.
//
// NodeCASPKISHA256 is the SHA-256 of the node CA certificate's
// SubjectPublicKeyInfo, DER re-encoded from the parsed key (caKeyIdentity):
// the identity of the CA key, which a certificate re-signed with that key
// shares (OPS-05 K6, the public-key part of the
// planned KeyIdentity v2, docs/design/authority-key-rotation.md §4.4). It is
// optional: manifests, bundle headers and receipts written before it existed
// omit it, and every comparison then falls back to the certificate hash.
type KeyIdentity struct {
	NodeCACertSHA256          string `json:"node_ca_cert_sha256,omitempty"`
	NodeCASPKISHA256          string `json:"node_ca_spki_sha256,omitempty"`
	NodeCANotAfter            string `json:"node_ca_not_after,omitempty"`
	ExecutionSigningPublicKey string `json:"execution_signing_public_key,omitempty"`
}

func (k KeyIdentity) empty() bool { return k == KeyIdentity{} }

// keyMaterial is the plaintext inside a wrapped bundle. It exists only in memory.
type keyMaterial struct {
	NodeCACertPEM          string `json:"node_ca_cert_pem,omitempty"`
	NodeCAKeyPEM           string `json:"node_ca_key_pem,omitempty"`
	ExecutionSigningKeyPEM string `json:"execution_signing_key_pem,omitempty"`
}

const bundleFormat = "agents-cloud-control-plane-keys-v1"

type bundleHeader struct {
	Format        string      `json:"format"`
	CreatedAt     time.Time   `json:"created_at"`
	SourceOrigin  string      `json:"source_external_origin"`
	Keys          KeyIdentity `json:"keys"`
	WrappingKeyID string      `json:"wrapping_key_id"`
	Cipher        string      `json:"cipher"`
}

// bundleFile carries the exact authenticated header bytes as base64 so
// reformatting the JSON container cannot change the GCM additional data.
type bundleFile struct {
	Header     string       `json:"header"`
	Public     bundleHeader `json:"public"`
	Nonce      string       `json:"nonce"`
	Ciphertext string       `json:"ciphertext"`
}

// GenerateWrappingKey writes 32 random bytes as hex into a new private file.
// Store it separately from both the database backup and the key bundle.
func GenerateWrappingKey(path string) error {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	return createPrivateFile(path, []byte(hex.EncodeToString(key[:])+"\n"))
}

func readWrappingKey(path string) ([]byte, string, error) {
	raw, err := config.ReadSecret(path)
	if err != nil {
		return nil, "", errors.New("wrapping key must be a protected private file")
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, "", errors.New("wrapping key must be 32 hex-encoded bytes")
	}
	return key, sha256Hex(append([]byte("agents-cloud-wrapping-key-id\x00"), key...))[:32], nil
}

// loadInstallationKeys reads the configured authority keys through the same
// protected-file checks as the control plane and derives their public identity.
func loadInstallationKeys(cfg config.Config) (keyMaterial, KeyIdentity, error) {
	var m keyMaterial
	if cfg.NodeCACertFile != "" {
		cert, err := readPublicFile(cfg.NodeCACertFile)
		if err != nil {
			return m, KeyIdentity{}, errors.New("node CA certificate unavailable")
		}
		key, err := config.ReadSecret(cfg.NodeCAKeyFile)
		if err != nil {
			return m, KeyIdentity{}, errors.New("node CA key must be a protected private file")
		}
		m.NodeCACertPEM, m.NodeCAKeyPEM = string(cert), string(key)
	}
	if cfg.ExecutionSigningKeyFile != "" {
		key, err := config.ReadSecret(cfg.ExecutionSigningKeyFile)
		if err != nil {
			return m, KeyIdentity{}, errors.New("execution signing key must be a protected private file")
		}
		m.ExecutionSigningKeyPEM = string(key)
	}
	id, err := m.identity()
	return m, id, err
}

func readPublicFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, nodepki.MaxPEMBytes+1))
	if err != nil || len(raw) > nodepki.MaxPEMBytes {
		return nil, errors.New("public file exceeds bound")
	}
	return raw, nil
}

// identity validates the material exactly as the control plane loads it and
// derives only public values.
func (m keyMaterial) identity() (KeyIdentity, error) {
	var id KeyIdentity
	if (m.NodeCACertPEM == "") != (m.NodeCAKeyPEM == "") {
		return id, errors.New("node CA certificate and key must be supplied together")
	}
	if m.NodeCACertPEM != "" {
		if _, err := nodepki.LoadIssuer([]byte(m.NodeCACertPEM), []byte(m.NodeCAKeyPEM)); err != nil {
			return id, errors.New("node CA certificate and key do not form a valid issuer")
		}
		cert, err := caCertificate([]byte(m.NodeCACertPEM))
		if err != nil {
			return id, err
		}
		id.NodeCACertSHA256 = sha256Hex(cert.Raw)
		if id.NodeCASPKISHA256, err = caKeyIdentity(cert); err != nil {
			return id, err
		}
		id.NodeCANotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	}
	if m.ExecutionSigningKeyPEM != "" {
		s, err := executiongrant.NewSigner([]byte(m.ExecutionSigningKeyPEM))
		if err != nil {
			return id, errors.New("execution signing key is invalid")
		}
		id.ExecutionSigningPublicKey = s.PublicKey()
		if m.NodeCAKeyPEM != "" {
			if ca, e := executiongrant.NewSigner([]byte(m.NodeCAKeyPEM)); e == nil && ca.PublicKey() == id.ExecutionSigningPublicKey {
				return id, errors.New("execution signing key must not reuse the node CA key")
			}
		}
	}
	return id, nil
}

// caKeyIdentity is the SHA-256 of the CA's SubjectPublicKeyInfo as
// crypto/x509 encodes the parsed public key. The certificate's raw
// SubjectPublicKeyInfo bytes are not used: crypto/x509 and nodepki accept a
// certificate whose SubjectPublicKeyInfo (or, for P-256, its algorithm
// identifier) carries trailing data, so the same key can appear under
// different raw bytes. Re-encoding gives every certificate for one key the
// same identity. For a certificate crypto/x509 wrote, the two are equal.
func caKeyIdentity(cert *x509.Certificate) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return "", errors.New("node CA public key is unsupported")
	}
	return sha256Hex(der), nil
}

func caCertificate(raw []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("node CA certificate PEM is invalid")
	}
	return x509.ParseCertificate(block.Bytes)
}

// ExportKeys wraps the configured authority keys with AES-256-GCM under a
// separately held wrapping key. The public header is authenticated data, so
// any header change fails decryption. The output is created exclusively 0600.
func ExportKeys(cfg config.Config, wrappingKeyPath, output string) (KeyIdentity, error) {
	if err := guardOutputParent(output); err != nil {
		return KeyIdentity{}, refuse("export_keys", err.Error())
	}
	key, keyID, err := readWrappingKey(wrappingKeyPath)
	if err != nil {
		return KeyIdentity{}, refuse("export_keys", err.Error())
	}
	m, id, err := loadInstallationKeys(cfg)
	if err != nil {
		return KeyIdentity{}, refuse("export_keys", err.Error())
	}
	if id.empty() {
		return KeyIdentity{}, refuse("export_keys", "installation configures no authority keys")
	}
	publicHeader := bundleHeader{Format: bundleFormat, CreatedAt: time.Now().UTC(), SourceOrigin: cfg.ExternalOrigin, Keys: id, WrappingKeyID: keyID, Cipher: "AES-256-GCM"}
	header, err := json.Marshal(publicHeader)
	if err != nil {
		return KeyIdentity{}, err
	}
	plain, err := json.Marshal(m)
	if err != nil {
		return KeyIdentity{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return KeyIdentity{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return KeyIdentity{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return KeyIdentity{}, err
	}
	sealed := gcm.Seal(nil, nonce, plain, header)
	clear(plain)
	if err = createPrivateJSON(output, bundleFile{Header: base64.StdEncoding.EncodeToString(header), Public: publicHeader, Nonce: base64.StdEncoding.EncodeToString(nonce), Ciphertext: base64.StdEncoding.EncodeToString(sealed)}); err != nil {
		return KeyIdentity{}, refuse("export_keys", err.Error())
	}
	return id, nil
}

// openKeyBundle authenticates and decrypts a bundle, then requires its
// decrypted material to match both its header and the expected identity.
func openKeyBundle(path, wrappingKeyPath string, want KeyIdentity) (keyMaterial, bundleHeader, error) {
	var m keyMaterial
	var h bundleHeader
	key, keyID, err := readWrappingKey(wrappingKeyPath)
	if err != nil {
		return m, h, err
	}
	raw, err := readProtected(path, 1<<20)
	if err != nil {
		return m, h, errors.New("key bundle must be a protected private file")
	}
	var f bundleFile
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&f) != nil {
		return m, h, errors.New("key bundle is malformed")
	}
	header, err := base64.StdEncoding.DecodeString(f.Header)
	if err != nil {
		return m, h, errors.New("key bundle header is malformed")
	}
	hd := json.NewDecoder(bytes.NewReader(header))
	hd.DisallowUnknownFields()
	if hd.Decode(&h) != nil || h.Format != bundleFormat || h.Cipher != "AES-256-GCM" {
		return m, h, errors.New("key bundle header is malformed")
	}
	if h.WrappingKeyID != keyID {
		return m, h, errors.New("key bundle was wrapped with a different wrapping key")
	}
	nonce, e1 := base64.StdEncoding.DecodeString(f.Nonce)
	sealed, e2 := base64.StdEncoding.DecodeString(f.Ciphertext)
	block, err := aes.NewCipher(key)
	if e1 != nil || e2 != nil || err != nil {
		return m, h, errors.New("key bundle is malformed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(nonce) != gcm.NonceSize() {
		return m, h, errors.New("key bundle is malformed")
	}
	plain, err := gcm.Open(nil, nonce, sealed, header)
	if err != nil {
		return m, h, errors.New("key bundle authentication failed")
	}
	pd := json.NewDecoder(bytes.NewReader(plain))
	pd.DisallowUnknownFields()
	err = pd.Decode(&m)
	clear(plain)
	if err != nil {
		return keyMaterial{}, h, errors.New("key bundle material is malformed")
	}
	got, err := m.identity()
	if err != nil {
		return keyMaterial{}, h, err
	}
	if h.Keys.NodeCASPKISHA256 == "" {
		// A bundle exported before the CA key identity existed. Its header
		// is authenticated as written, so compare the rest of it.
		got.NodeCASPKISHA256 = ""
	}
	if got != h.Keys || !f.Public.CreatedAt.Equal(h.CreatedAt) || f.Public.Keys != h.Keys || f.Public.SourceOrigin != h.SourceOrigin || f.Public.WrappingKeyID != h.WrappingKeyID {
		return keyMaterial{}, h, errors.New("key bundle material does not match its header")
	}
	if got.NodeCACertSHA256 != want.NodeCACertSHA256 || got.ExecutionSigningPublicKey != want.ExecutionSigningPublicKey {
		return keyMaterial{}, h, errors.New("key bundle does not contain the keys recorded by the backup")
	}
	return m, h, nil
}

// VerifyKeyBundle proves, inside custody, that a wrapped bundle opens under
// its wrapping key and holds exactly the keys a backup records. It installs
// and writes nothing. A fenced restore no longer opens the bundle, so this is
// how a drill shows the bundle could still serve a takeover (OPS-05 K1).
func VerifyKeyBundle(backup, bundle, wrappingKey string) (KeyIdentity, error) {
	v, err := VerifyBackup(backup)
	if err != nil {
		return KeyIdentity{}, err
	}
	if v.Manifest.Keys.empty() {
		return KeyIdentity{}, refuse("keys", "backup records no authority keys")
	}
	_, h, err := openKeyBundle(bundle, wrappingKey, v.Manifest.Keys)
	if err != nil {
		return KeyIdentity{}, refuse("keys", err.Error())
	}
	return h.Keys, nil
}
