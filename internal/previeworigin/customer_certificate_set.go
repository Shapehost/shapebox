package previeworigin

import (
	"crypto/x509"
	"time"
)

// checkCertificateSet compares a single offline snapshot at a caller-supplied
// time. It does not check chain trust, revocation, key possession or what a
// running listener serves. Repeat the entire comparison after renewal.
func (s customerSites) checkCertificateSet(dashboardDER []byte, byProject map[string][]byte, now time.Time) error {
	if now.IsZero() || len(s.byProject) == 0 || len(byProject) != len(s.byProject) {
		return ErrInvalid
	}
	seen := make(map[string]bool, len(byProject)+1)
	parseUnique := func(der []byte) (*x509.Certificate, error) {
		if len(der) == 0 || len(der) > 65536 {
			return nil, ErrInvalid
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return nil, ErrInvalid
		}
		// Compare canonical public keys even when certificates have different
		// issuers, serials, names or encodings.
		key, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
		if err != nil || seen[string(key)] {
			return nil, ErrInvalid
		}
		seen[string(key)] = true
		return leaf, nil
	}
	dashboard, err := parseUnique(dashboardDER)
	if err != nil {
		return err
	}
	leaves := make(map[string]*x509.Certificate, len(byProject))
	for project, policy := range s.byProject {
		origin, err := canonical(policy.dashboard)
		if err != nil || dashboard.VerifyHostname(origin.Hostname()) != nil {
			return ErrInvalid
		}
		leaf, err := parseUnique(byProject[project])
		if err != nil {
			return err
		}
		leaves[project] = leaf
	}
	return s.checkCertificateNames(leaves)
}
