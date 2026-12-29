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

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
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
	VerificationIdentity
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
	return ExportKeysWithIdentity(cfg, wrappingKeyPath, output, "")
}

// ExportKeysWithIdentity is ExportKeys that, when identityOutput is set, also
// writes the bundle's public custody identity there (custody-identity.json,
// OPS-05 K6, docs/design/authority-key-rotation.md §4.4). The identity file
// is created exclusively, mode 0644, only after the bundle is durable, so an
// identity file never names a bundle that was not written. Both paths are
// checked before anything is written.
func ExportKeysWithIdentity(cfg config.Config, wrappingKeyPath, output, identityOutput string) (KeyIdentity, error) {
	if err := guardOutputParent(output); err != nil {
		return KeyIdentity{}, refuse("export_keys", err.Error())
	}
	if identityOutput != "" {
		if identityOutput == output {
			return KeyIdentity{}, refuse("export_keys", "custody identity output must differ from the bundle output")
		}
		if err := guardOutputParent(identityOutput); err != nil {
			return KeyIdentity{}, refuse("export_keys", "custody identity "+err.Error())
		}
		if _, err := os.Lstat(identityOutput); !errors.Is(err, os.ErrNotExist) {
			return KeyIdentity{}, refuse("export_keys", "custody identity output already exists or cannot be checked")
		}
	}
	key, keyID, err := readWrappingKey(wrappingKeyPath)
	if err != nil {
		return KeyIdentity{}, refuse("export_keys", err.Error())
	}
	m, id, err := loadInstallationAuthority(cfg)
	if err != nil {
		return KeyIdentity{}, refuse("export_keys", err.Error())
	}
	if id.empty() {
		return KeyIdentity{}, refuse("export_keys", "installation configures no authority keys")
	}
	publicHeader := bundleHeader{Format: id.bundleFormat(), CreatedAt: time.Now().UTC(), SourceOrigin: cfg.ExternalOrigin, Keys: id, WrappingKeyID: keyID, Cipher: "AES-256-GCM"}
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
	raw, err := json.MarshalIndent(bundleFile{Header: base64.StdEncoding.EncodeToString(header), Public: publicHeader, Nonce: base64.StdEncoding.EncodeToString(nonce), Ciphertext: base64.StdEncoding.EncodeToString(sealed)}, "", "  ")
	if err != nil {
		return KeyIdentity{}, err
	}
	raw = append(raw, '\n')
	if err = createPrivateFile(output, raw); err != nil {
		return KeyIdentity{}, refuse("export_keys", err.Error())
	}
	if identityOutput != "" {
		beforeIdentityWrite()
		ci := CustodyIdentity{Format: id.custodyFormat(), BundleCreatedAt: publicHeader.CreatedAt, SourceOrigin: publicHeader.SourceOrigin, WrappingKeyID: keyID, BundleSHA256: sha256Hex(raw), Keys: id}
		out, err := json.MarshalIndent(ci, "", "  ")
		if err != nil {
			return KeyIdentity{}, err
		}
		if err = createFile(identityOutput, append(out, '\n'), 0o644); err != nil {
			return id, refuse("export_keys", "the key bundle was written but its custody identity was not: "+err.Error())
		}
	}
	return id, nil
}

// beforeIdentityWrite is a test hook between the durable bundle and the
// custody identity write.
var beforeIdentityWrite = func() {}

const custodyIdentityFormat = "agents-cloud-control-plane-custody-identity-v1"

// CustodyIdentity is the public description of one exported key bundle:
// which authority keys it wraps, when, for which origin, under which
// wrapping key, and the SHA-256 of the bundle file. It holds no key material
// and is meant to be copied next to the scheduled backup, which compares the
// installation's live key identity with it on every run (OPS-05 K6).
type CustodyIdentity struct {
	Format          string      `json:"format"`
	BundleCreatedAt time.Time   `json:"bundle_created_at"`
	SourceOrigin    string      `json:"source_external_origin"`
	WrappingKeyID   string      `json:"wrapping_key_id"`
	BundleSHA256    string      `json:"bundle_sha256"`
	Keys            KeyIdentity `json:"keys"`
}

// LoadCustodyIdentity reads a custody identity written by export-keys. It is
// public, but it decides whether the operator is told that the bundle no
// longer matches, so it must not be writable by anyone but its owner.
func LoadCustodyIdentity(path string) (CustodyIdentity, error) {
	var c CustodyIdentity
	raw, err := readTrustedFile(path, 64<<10)
	if err != nil {
		return c, errors.New("custody identity: " + err.Error())
	}
	if strictJSON(raw, &c) != nil || c.Format != c.Keys.custodyFormat() || !c.Keys.validVerification() {
		return CustodyIdentity{}, errors.New("custody identity is malformed")
	}
	if c.Keys.empty() {
		return CustodyIdentity{}, errors.New("custody identity names no authority keys")
	}
	return c, nil
}

// Covers reports whether the bundle this identity describes holds the keys a
// backup records: the comparison a takeover restore makes when it opens the
// bundle for that backup (openKeyBundle calls the same bundleHolds).
func (c CustodyIdentity) Covers(backup KeyIdentity) bool { return bundleHolds(c.Keys, backup) }

// bundleHolds is the one comparison deciding whether a bundle whose keys are
// bundle can serve a takeover of backup, including verification-only keys. openKeyBundle and
// the scheduled backup's custody identity check (Covers) both use it, so the
// check cannot drift from what a takeover accepts.
func bundleHolds(bundle, backup KeyIdentity) bool {
	if bundle.hasVerification() || backup.hasVerification() {
		return bundle.validVerification() && bundle == backup
	}
	return bundle.NodeCACertSHA256 == backup.NodeCACertSHA256 && bundle.ExecutionSigningPublicKey == backup.ExecutionSigningPublicKey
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
	if strictJSON(raw, &f) != nil {
		return m, h, errors.New("key bundle is malformed")
	}
	header, err := base64.StdEncoding.DecodeString(f.Header)
	if err != nil {
		return m, h, errors.New("key bundle header is malformed")
	}
	if strictJSON(header, &h) != nil || h.Format != h.Keys.bundleFormat() || !h.Keys.validVerification() || h.Cipher != "AES-256-GCM" {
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
	err = strictJSON(plain, &m)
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
	// Verification-only identities live in the authenticated header. The
	// plaintext contains only the active authority material.
	got.VerificationIdentity = h.Keys.VerificationIdentity
	if got != h.Keys || f.Public.Format != h.Format || f.Public.Cipher != h.Cipher || !f.Public.CreatedAt.Equal(h.CreatedAt) || f.Public.Keys != h.Keys || f.Public.SourceOrigin != h.SourceOrigin || f.Public.WrappingKeyID != h.WrappingKeyID {
		return keyMaterial{}, h, errors.New("key bundle material does not match its header")
	}
	if !bundleHolds(got, want) {
		return keyMaterial{}, h, errors.New("key bundle does not contain the keys recorded by the backup")
	}
	return m, h, nil
}

// VerifyKeyBundle proves, inside custody, that a wrapped bundle opens under
// its wrapping key and holds exactly the keys a backup records. It installs
// and writes nothing. A fenced restore no longer opens the bundle, so this is
// how a drill shows the bundle could still serve a takeover (OPS-05 K1).
func VerifyKeyBundle(backup, bundle, wrappingKey string) (KeyIdentity, error) {
	keys, _, err := VerifyKeyBundlePinned(backup, bundle, wrappingKey, "")
	return keys, err
}

// VerifyKeyBundlePinned returns the bundle's public identity and the digest
// of the exact manifest used for the comparison. As in VerifyBackupPinned,
// an empty expected digest selects legacy unpinned verification.
func VerifyKeyBundlePinned(backup, bundle, wrappingKey, wantManifest string) (KeyIdentity, string, error) {
	v, err := VerifyBackupPinned(backup, wantManifest)
	if err != nil {
		return KeyIdentity{}, "", err
	}
	if v.Manifest.Keys.empty() {
		return KeyIdentity{}, "", refuse("keys", "backup records no authority keys")
	}
	_, h, err := openKeyBundle(bundle, wrappingKey, v.Manifest.Keys)
	if err != nil {
		return KeyIdentity{}, "", refuse("keys", err.Error())
	}
	return h.Keys, v.ManifestSHA256, nil
}
