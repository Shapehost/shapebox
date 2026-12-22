package previeworigin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"time"
)

// CustomerCertificates describes one independently reviewed site and its
// certificate window. Dedicated covers the entire registration. ReviewedSite
// is the browser site, which can differ from the registration.
type CustomerCertificates struct {
	ReviewedSite           string
	Dedicated              bool
	Dashboard              [][]byte
	CertificatePEM, KeyPEM []byte
	Roots                  *x509.CertPool
	// DashboardRoots, when supplied, exclusively verifies the dashboard.
	// Older reviews use the same explicit roots for both chains.
	DashboardRoots *x509.CertPool
	Start, End     time.Time
}

// CustomerTLSConfig creates a single immutable publication. The supplied
// check must confirm current domain control for the exact project, origin
// and generation. It is called concurrently with handshake contexts.
func (p Policy) CustomerTLSConfig(ctx context.Context, project string, generation int64, m CustomerCertificates, current func(context.Context, string, string, int64) bool) (*tls.Config, error) {
	if ctx == nil || ctx.Err() != nil || generation <= 0 || current == nil || !m.Dedicated || !routeLabel.MatchString(project) || p.base == "" {
		return nil, ErrInvalid
	}
	review := customerReview{origin: p.base, site: m.ReviewedSite, dedicated: m.Dedicated, controlVerified: current(ctx, project, p.base, generation)}
	sites, err := reviewCustomerSites(p.dashboard, []customerBase{{project, p.base}}, map[string]customerReview{project: review})
	if err != nil || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	listener := &customerTLS{now: time.Now, current: current}
	pairs := map[string]customerKeyPair{project: {certPEM: m.CertificatePEM, keyPEM: m.KeyPEM, generation: generation}}
	dashboardRoots := m.DashboardRoots
	if dashboardRoots == nil {
		dashboardRoots = m.Roots
	}
	if err := listener.publish(ctx, 1, sites, m.Dashboard, pairs, dashboardRoots, m.Roots, m.Start, m.End); err != nil || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	return listener.config(), nil
}
