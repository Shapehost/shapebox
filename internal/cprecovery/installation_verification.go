package cprecovery

import (
	"errors"

	"github.com/shapehost/shapebox/internal/config"
)

// loadInstallationAuthority records the effective public trust set for both
// backup and export. Only the active keys contribute to the private payload.
func loadInstallationAuthority(cfg config.Config) (keyMaterial, KeyIdentity, error) {
	m, id, err := loadInstallationKeys(cfg)
	if err != nil {
		return keyMaterial{}, KeyIdentity{}, err
	}
	id.VerificationIdentity, err = installationVerification(cfg, id, []byte(m.NodeCACertPEM))
	if err != nil {
		return keyMaterial{}, KeyIdentity{}, err
	}
	return m, id, nil
}

func readVerificationCAs(cfg config.Config) ([][]byte, error) {
	if len(cfg.NodeCAVerifyCertFiles) == 0 {
		return nil, nil
	}
	if len(cfg.NodeCAVerifyCertFiles) != 1 || cfg.NodeCACertFile == "" {
		return nil, errors.New("invalid verify-only node CA configuration")
	}
	cert, err := readPublicFile(cfg.NodeCAVerifyCertFiles[0])
	if err != nil {
		return nil, errors.New("verify-only node CA certificate unavailable")
	}
	return [][]byte{cert}, nil
}

// Match the startup key checks using the same CA bytes as the export.
// A fenced restore can retain a verification key only in its receipt.
func installationVerification(cfg config.Config, active KeyIdentity, activePEM []byte) (VerificationIdentity, error) {
	verify, err := readVerificationCAs(cfg)
	if err != nil {
		return VerificationIdentity{}, err
	}
	retired := cfg.ExecutionRetiredPublicKeys
	if cfg.RecoveryReceiptFile != "" || cfg.RecoveryReceiptSHA256 != "" {
		r, err := LoadConfiguredReceipt(cfg)
		if err != nil || r.CheckKeySet(activePEM, verify, active.ExecutionSigningPublicKey) != nil {
			return VerificationIdentity{}, errStartup
		}
		active.ExcludedSignerSPKIs, err = r.excludedSigners()
		if err != nil {
			return VerificationIdentity{}, err
		}
		retired, err = r.ExecutionRetiredKeys(retired)
		if err != nil {
			return VerificationIdentity{}, err
		}
	}
	return verificationIdentity(active, verify, retired)
}
