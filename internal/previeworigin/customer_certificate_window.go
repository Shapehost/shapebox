package previeworigin

import (
	"bytes"
	"crypto/x509"
	"time"
)

// checkCertificateWindow reviews one leaf-first snapshot for [start, end).
// Supply a dedicated pool built with x509.NewCertPool and reviewed anchors.
// The comparison cannot prove key possession, revocation status, continued
// trust or what an installed gateway will serve during the window.
func (s customerSites) checkCertificateWindow(dashboard [][]byte, byProject map[string][][]byte, dashboardRoots, roots *x509.CertPool, start, end time.Time) error {
	if dashboardRoots == nil || roots == nil || start.IsZero() || end.IsZero() || !start.Before(end) ||
		len(s.byProject) == 0 || len(s.byProject) > 256 || len(byProject) != len(s.byProject) || len(dashboard) == 0 {
		return ErrInvalid
	}
	leaves := make(map[string][]byte, len(byProject))
	var dashboardHost string
	for project, policy := range s.byProject {
		chain := byProject[project]
		origin, err := canonical(policy.dashboard)
		if len(chain) == 0 || err != nil || (dashboardHost != "" && dashboardHost != origin.Hostname()) {
			return ErrInvalid
		}
		dashboardHost = origin.Hostname()
		leaves[project] = chain[0]
	}
	if err := s.checkCertificateSet(dashboard[0], leaves, start); err != nil {
		return err
	}
	if !coversCertificateWindow(dashboard, dashboardHost, dashboardRoots, start, end) {
		return ErrInvalid
	}
	for project, policy := range s.byProject {
		if !coversCertificateWindow(byProject[project], "probe."+policy.hostname, roots, start, end) {
			return ErrInvalid
		}
	}
	return nil
}

func coversCertificateWindow(chain [][]byte, host string, roots *x509.CertPool, start, end time.Time) bool {
	if len(chain) == 0 || len(chain) > 10 {
		return false
	}
	opts := x509.VerifyOptions{
		DNSName: host, Roots: roots, Intermediates: x509.NewCertPool(),
		CurrentTime: start, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var leaf *x509.Certificate
	for i, der := range chain {
		if len(der) == 0 || len(der) > 65536 {
			return false
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || cert.IsCA != (i != 0) {
			return false
		}
		if i == 0 {
			// TLS 1.3 requires digitalSignature when Key Usage is present
			// (RFC 8446 section 4.4.2.2). Verify checks extended usage.
			for _, ext := range cert.Extensions {
				if ext.Id.Equal([]int{2, 5, 29, 15}) && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
					return false
				}
			}
			leaf = cert
		} else {
			opts.Intermediates.AddCert(cert)
		}
	}
	paths, err := leaf.Verify(opts)
	if err != nil {
		return false
	}
	// A verifier can reorder or ignore supplied intermediates. Require the
	// exact sequence, with only the final trust anchor optionally omitted.
	// One path must cover the entire window, including its root.
paths:
	for _, path := range paths {
		if len(path) < 2 || len(path) < len(chain) || len(path) > len(chain)+1 {
			continue
		}
		for i, cert := range path {
			if (i < len(chain) && !bytes.Equal(chain[i], cert.Raw)) ||
				(i > 0 && !cert.IsCA) || start.Before(cert.NotBefore) || end.After(cert.NotAfter) {
				continue paths
			}
		}
		return true
	}
	return false
}
