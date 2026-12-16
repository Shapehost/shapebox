package previeworigin

import (
	"crypto/x509"
	"slices"
)

// checkCertificateNames compares parsed leaves against one reviewed set of
// customer bases. It does not establish key separation, validity or trust.
// The gateway must still check each key pair at startup and on renewal.
func (s customerSites) checkCertificateNames(leaves map[string]*x509.Certificate) error {
	if len(s.byProject) == 0 || len(leaves) != len(s.byProject) {
		return ErrInvalid
	}
	for project, policy := range s.byProject {
		leaf := leaves[project]
		// Match the control plane's wildcard check. A literal probe SAN
		// can satisfy VerifyHostname without covering generated routes.
		wildcard := "*." + policy.hostname
		if leaf == nil || !slices.Contains(leaf.DNSNames, wildcard) ||
			leaf.VerifyHostname("probe."+policy.hostname) != nil ||
			policy.CheckCertificateNames(leaf.DNSNames, leaf.VerifyHostname) != nil {
			return ErrInvalid
		}
		// A separate customer certificate can name its own base and
		// generated routes. It cannot cover other namespaces or IPs.
		if len(leaf.IPAddresses) != 0 {
			return ErrInvalid
		}
		for _, name := range leaf.DNSNames {
			if name != wildcard && name != policy.hostname && !policy.IsRouteHost(name) {
				return ErrInvalid
			}
		}
	}
	return nil
}
