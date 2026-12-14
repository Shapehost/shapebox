package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// SignUpgrade signs only a class (ii) node-service authorization. The issuer
// must authenticate the administrator, lock and assess the node and policy,
// and bind the actual release pair and database clock before signing. Keep
// the signed bytes private until the issuance and audit transaction commits.
func (s *Signer) SignUpgrade(p upgradegrant.Payload) (upgradegrant.Envelope, error) {
	// Keep the signed count within machines.MaxMaintenancePlanMachines.
	const maxStopped = 1000
	var zero upgradegrant.Envelope
	if s == nil || len(s.key) != ed25519.PrivateKeySize || p.KeyID != s.KeyID() ||
		p.Version != 1 || p.Class != "ii" || !hex32.MatchString(p.ID) || !hex32.MatchString(p.NodeID) || !hex32.MatchString(p.PolicyID) ||
		!hex64.MatchString(p.GenerationSHA256) || !hex64.MatchString(p.ManifestSHA256) || !p.Artifacts.Valid() ||
		p.MaintenanceMode != "cordoned" || !p.UpgradeAllowed || p.StoppedMachines < 0 || p.StoppedMachines > maxStopped ||
		p.CPSchemaVersion < 1 || p.CPSchemaVersion > 9999 ||
		!upgradeTime(p.IssuedAt) || !upgradeTime(p.ExpiresAt) || !p.ExpiresAt.After(p.IssuedAt) || p.ExpiresAt.Sub(p.IssuedAt) > 30*time.Minute {
		return zero, ErrInvalid
	}
	if p.PreviousRelease != "" {
		if order, err := release.CompareVersions(p.PreviousRelease, p.CPRelease); err != nil || order >= 0 {
			return zero, ErrInvalid
		}
	} else if _, err := release.CompareVersions(p.CPRelease, p.CPRelease); err != nil {
		return zero, ErrInvalid
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return zero, ErrInvalid
	}
	sig := ed25519.Sign(s.key, append([]byte(upgradegrant.Domain), raw...))
	return upgradegrant.Envelope{Payload: p, Signature: base64.RawURLEncoding.EncodeToString(sig)}, nil
}

// Preserve the signed timestamp exactly across PostgreSQL timestamptz storage.
func upgradeTime(t time.Time) bool {
	return !t.IsZero() && t.Year() > 0 && t.Year() <= 9999 && t.Location() == time.UTC && t.Nanosecond()%1000 == 0
}
