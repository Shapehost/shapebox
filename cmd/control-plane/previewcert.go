package main

import (
	"fmt"
	"io"
	"math"
	"sync/atomic"
	"time"

	"github.com/ccycv/agents-cloud/internal/metrics"
	"github.com/ccycv/agents-cloud/internal/previewgateway"
)

// Preview certificate expiry and reload (SEC-74). The gateway re-reads its
// certificate and key every minute; these gauges show what it serves, when it
// last loaded a pair and whether a renewal on disk is being refused. The
// alert rules use the same thresholds (AgentsCloudPreviewCertificateExpiring,
// AgentsCloudPreviewCertificateExpiryCritical).
const (
	previewCertWarnRemaining     = 21 * 24 * time.Hour
	previewCertCriticalRemaining = 7 * 24 * time.Hour
)

// previewCertMetrics reads the served certificate at scrape time, so the
// remaining validity follows the clock and a reload is visible at once.
type previewCertMetrics struct {
	certs atomic.Pointer[previewgateway.Certificates]
	now   func() time.Time
}

func registerPreviewCertMetrics(r *metrics.Registry, now func() time.Time) (*previewCertMetrics, error) {
	m := &previewCertMetrics{now: now}
	// NaN while the preview gateway is disabled: it never compares below a
	// threshold, so no preview alert fires on an installation without one.
	status := func(f func(previewgateway.CertificateStatus, time.Time) float64) func() float64 {
		return func() float64 {
			c := m.certs.Load()
			if c == nil {
				return math.NaN()
			}
			return f(c.Status(), m.now())
		}
	}
	unix := func(t time.Time) float64 {
		if t.IsZero() {
			return 0
		}
		return float64(t.Unix())
	}
	families := []struct {
		name, help string
		f          func(previewgateway.CertificateStatus, time.Time) float64
	}{
		{"agents_cloud_preview_certificate_not_after_timestamp_seconds", "Unix time at which the preview gateway's served TLS certificate expires; NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, _ time.Time) float64 { return unix(s.NotAfter) }},
		{"agents_cloud_preview_certificate_remaining_seconds", "Seconds until the preview gateway's served TLS certificate expires, negative once expired; NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, now time.Time) float64 { return s.NotAfter.Sub(now).Seconds() }},
		{"agents_cloud_preview_certificate_last_reload_success_timestamp_seconds", "Unix time the served preview TLS certificate and key were loaded (startup or reload); NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, _ time.Time) float64 { return unix(s.LastSuccess) }},
		{"agents_cloud_preview_certificate_last_reload_failure_timestamp_seconds", "Unix time changed preview TLS files were last refused (the old pair stays served); 0 when none since startup, NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, _ time.Time) float64 { return unix(s.LastFailure) }},
		{"agents_cloud_preview_certificate_reload_failing", "1 while the preview TLS files on disk differ from the served pair and cannot be loaded (a renewal is not served), else 0; NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, _ time.Time) float64 {
			if s.Failing {
				return 1
			}
			return 0
		}},
	}
	for _, f := range families {
		if err := r.NewGaugeFunc(f.name, f.help, status(f.f)); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// previewCertWarnings returns the startup warnings for the served preview
// certificate: under 21 days, and a sharper one under 7 days or expired.
func previewCertWarnings(s previewgateway.CertificateStatus, now time.Time) []string {
	if s.NotAfter.IsZero() {
		return nil
	}
	notAfter := s.NotAfter.UTC().Format(time.RFC3339)
	remaining := s.NotAfter.Sub(now)
	switch {
	case remaining <= 0:
		return []string{fmt.Sprintf("Warning: preview TLS certificate expired at %s: browsers refuse every preview; see docs/runbooks/alerts.md#agentscloudpreviewcertificateexpiring", notAfter)}
	case remaining < previewCertCriticalRemaining:
		return []string{fmt.Sprintf("Warning: preview TLS certificate expires in %d days (not after %s); every preview stops when it does; see docs/runbooks/alerts.md#agentscloudpreviewcertificateexpiring", int(remaining/(24*time.Hour)), notAfter)}
	case remaining < previewCertWarnRemaining:
		return []string{fmt.Sprintf("Warning: preview TLS certificate expires in %d days (not after %s); renew it, the gateway reloads it within a minute; see docs/runbooks/alerts.md#agentscloudpreviewcertificateexpiring", int(remaining/(24*time.Hour)), notAfter)}
	}
	return nil
}

// reportPreviewCertificate logs the startup warnings and, when metrics are
// enabled, exports the served certificate. certs is nil without --preview.
func reportPreviewCertificate(w io.Writer, m *controlPlaneMetrics, certs *previewgateway.Certificates, now time.Time) {
	if certs == nil {
		return
	}
	for _, line := range previewCertWarnings(certs.Status(), now) {
		fmt.Fprintln(w, line)
	}
	if m != nil {
		m.previewCert.certs.Store(certs)
	}
}
