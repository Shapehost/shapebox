package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"os"

	"github.com/ccycv/agents-cloud/internal/nodepki"
)

// loadNodeCATrust builds the control plane's node CA trust set (OPS-05 K2,
// docs/design/authority-key-rotation.md §2.3): the active issuer, which alone
// signs, and the verify-only CA certificates of node_ca_verify_cert_files,
// whose keys are never loaded. It returns the verify-only PEMs for the
// restored-installation key check (cprecovery.Receipt.CheckKeySet).
func loadNodeCATrust(issuer *nodepki.Issuer, paths []string) (*nodepki.TrustSet, [][]byte, error) {
	invalid := errors.New("invalid verify-only node CA certificate")
	var pems [][]byte
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, nil, invalid
		}
		raw, err := io.ReadAll(io.LimitReader(f, nodepki.MaxPEMBytes+1))
		f.Close()
		if err != nil || len(raw) > nodepki.MaxPEMBytes {
			return nil, nil, invalid
		}
		pems = append(pems, raw)
	}
	trust, err := nodepki.NewTrustSet(issuer, pems)
	if err != nil {
		return nil, nil, invalid
	}
	return trust, pems, nil
}

// verifyOnlyCASharesKey reports whether a verify-only node CA has the
// execution signing key, the rule the active CA already follows.
func verifyOnlyCASharesKey(trust *nodepki.TrustSet, executionPublicKey string) bool {
	if trust == nil || executionPublicKey == "" {
		return false
	}
	for _, c := range trust.VerifyOnly() {
		if k, ok := c.PublicKey.(ed25519.PublicKey); ok && base64.RawURLEncoding.EncodeToString(k) == executionPublicKey {
			return true
		}
	}
	return false
}
