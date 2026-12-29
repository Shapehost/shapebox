package cprecovery

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"slices"
	"strings"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
)

const encodedExecutionKeySize = 43 // 32 bytes, unpadded base64url

// VerificationIdentity records only public material. A canonical comma-separated
// list keeps KeyIdentity comparable. Unpadded base64url never contains commas.
type VerificationIdentity struct {
	ExcludedSignerSPKIs  string `json:"excluded_execution_spki_sha256,omitempty"`
	VerifyCACertSHA256   string `json:"node_ca_verify_cert_sha256,omitempty"`
	VerifyCASPKISHA256   string `json:"node_ca_verify_spki_sha256,omitempty"`
	RetiredExecutionKeys string `json:"execution_retired_public_keys,omitempty"`
}

func verificationIdentity(active KeyIdentity, verifyPEMs [][]byte, retired []string) (VerificationIdentity, error) {
	v := VerificationIdentity{ExcludedSignerSPKIs: active.ExcludedSignerSPKIs}
	if len(verifyPEMs) > nodepki.MaxVerifyOnlyCAs || len(retired) > maxRetiredExecutionKeys {
		return v, errors.New("too many verification-only authorities")
	}
	if len(verifyPEMs) != 0 {
		cert, err := nodepki.ParseCA(verifyPEMs[0])
		if err != nil {
			return v, errors.New("invalid verification-only node CA")
		}
		spki, err := caKeyIdentity(cert)
		if err != nil {
			return v, err
		}
		v.VerifyCACertSHA256, v.VerifyCASPKISHA256 = sha256Hex(cert.Raw), spki
	}
	for _, key := range retired {
		// Reject empty entries and embedded separators before joining.
		if len(key) != encodedExecutionKeySize || strings.Contains(key, ",") {
			return VerificationIdentity{}, errors.New("invalid retired execution public key")
		}
	}
	keys := slices.Clone(retired)
	slices.Sort(keys)
	v.RetiredExecutionKeys = strings.Join(keys, ",")
	active.VerificationIdentity = v
	if !active.validVerification() {
		return VerificationIdentity{}, errors.New("invalid verification-only authority identity")
	}
	return v, nil
}

func (k KeyIdentity) validVerification() bool {
	if k.VerificationIdentity == (VerificationIdentity{}) {
		return true // Legacy active-only identity.
	}
	if (k.ExcludedSignerSPKIs != "" && k.ExecutionSigningPublicKey == "") || !k.acceptsExclusions(k.ExcludedSignerSPKIs) {
		return false
	}
	if k.NodeCACertSHA256 != "" || k.NodeCASPKISHA256 != "" {
		if !hex64.MatchString(k.NodeCACertSHA256) || !hex64.MatchString(k.NodeCASPKISHA256) {
			return false
		}
	}
	if k.VerifyCACertSHA256 != "" || k.VerifyCASPKISHA256 != "" {
		if k.NodeCACertSHA256 == "" || !hex64.MatchString(k.VerifyCACertSHA256) || !hex64.MatchString(k.VerifyCASPKISHA256) ||
			k.VerifyCACertSHA256 == k.NodeCACertSHA256 || k.VerifyCASPKISHA256 == k.NodeCASPKISHA256 {
			return false
		}
	}
	if k.ExecutionSigningPublicKey == "" {
		return k.RetiredExecutionKeys == ""
	}
	if !k.distinctExecutionKey(k.ExecutionSigningPublicKey) {
		return false
	}
	if k.RetiredExecutionKeys == "" {
		return true
	}
	if len(k.RetiredExecutionKeys) > maxRetiredExecutionKeys*(encodedExecutionKeySize+1)-1 {
		return false
	}
	var previous string
	for key := range strings.SplitSeq(k.RetiredExecutionKeys, ",") {
		if key <= previous || key == k.ExecutionSigningPublicKey || !k.distinctExecutionKey(key) {
			return false
		}
		previous = key
	}
	return true
}

// Compare canonical SPKIs so a CA key cannot double as an execution key.
func (k KeyIdentity) distinctExecutionKey(key string) bool {
	spki := executionSPKI(key)
	return spki != "" && spki != k.NodeCASPKISHA256 && spki != k.VerifyCASPKISHA256
}

func executionSPKI(key string) string {
	if len(key) != encodedExecutionKeySize || executiongrant.KeyIDFor(key) == "" {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(raw))
	if err != nil {
		return ""
	}
	return sha256Hex(der)
}
