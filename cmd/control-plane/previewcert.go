package main

import (
	"fmt"
	"io"
	"math"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/previewgateway"
)

// Preview certificate expiry and reload (SEC-74). The gateway re-reads its
// certificate and key every minute; these gauges show what it serves, when it
// last loaded a pair and whether a renewal on disk is being refused. The
// alert rules use the same thresholds (ShapeboxPreviewCertificateExpiring,
// ShapeboxPreviewCertificateExpiryCritical).
const (
	previewCertWarnRemaining     = 21 * 24 * time.Hour
	previewCertCriticalRemaining = 7 * 24 * time.Hour
)

// previewCertMetrics reads the served certificate at scrape time, so the
// remaining validity follows the clock and a reload is visible at once.
type previewCertMetrics struct {
	certs    atomic.Pointer[previewgateway.Certificates]
	customer atomic.Pointer[customerPublicationStatus]
	now      func() time.Time
}

// A customer publication is immutable. Keep its reviewed deadline after
// expiry so operators can distinguish expiry from a disabled listener.
type customerPublicationStatus struct {
	end, notAfter   time.Time
	failed, retired atomic.Bool
}

func (s *customerPublicationStatus) active(now time.Time) bool {
	return !s.failed.Load() && !s.retired.Load() && now.Before(s.end)
}

func registerPreviewCertMetrics(r *metrics.Registry, now func() time.Time) (*previewCertMetrics, error) {
	m := &previewCertMetrics{now: now}
	// NaN while the preview gateway is disabled: it never compares below a
	// threshold, so no preview alert fires on an installation without one.
	status := func(name string, f func(previewgateway.CertificateStatus, time.Time) float64) func() float64 {
		return func() float64 {
			c := m.certs.Load()
			now := m.now()
			if c != nil {
				return f(c.Status(), now)
			}
			// Customer certificates have no file reload loop.
			switch name {
			case "shapebox_preview_certificate_remaining_seconds", "shapebox_preview_certificate_not_after_timestamp_seconds":
				if s := m.customer.Load(); s != nil && s.active(now) {
					return f(previewgateway.CertificateStatus{NotAfter: s.notAfter}, now)
				}
			}
			return math.NaN()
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
		{"shapebox_preview_certificate_not_after_timestamp_seconds", "Unix time at which the preview gateway's served TLS certificate expires; NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, _ time.Time) float64 { return unix(s.NotAfter) }},
		{"shapebox_preview_certificate_remaining_seconds", "Seconds until the preview gateway's served TLS certificate expires, negative once expired; NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, now time.Time) float64 { return s.NotAfter.Sub(now).Seconds() }},
		{"shapebox_preview_certificate_last_reload_success_timestamp_seconds", "Unix time the served preview TLS certificate and key were loaded (startup or reload); NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, _ time.Time) float64 { return unix(s.LastSuccess) }},
		{"shapebox_preview_certificate_last_reload_failure_timestamp_seconds", "Unix time changed preview TLS files were last refused (the old pair stays served); 0 when none since startup, NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, _ time.Time) float64 { return unix(s.LastFailure) }},
		{"shapebox_preview_certificate_reload_failing", "1 while the preview TLS files on disk differ from the served pair and cannot be loaded (a renewal is not served), else 0; NaN when the preview gateway is disabled.", func(s previewgateway.CertificateStatus, _ time.Time) float64 {
			if s.Failing {
				return 1
			}
			return 0
		}},
	}
	for _, f := range families {
		if err := r.NewGaugeFunc(f.name, f.help, status(f.name, f.f)); err != nil {
			return nil, err
		}
	}
	for _, g := range []struct {
		name, help string
		value      func(*customerPublicationStatus) float64
	}{
		{"shapebox_customer_preview_end_timestamp_seconds", "Reviewed customer preview cutoff in Unix seconds. NaN without a customer publication.", func(s *customerPublicationStatus) float64 { return unix(s.end) }},
		{"shapebox_customer_preview_listener_failed", "1 after an unexpected customer listener failure, 0 otherwise. NaN without a customer publication.", func(s *customerPublicationStatus) float64 {
			if s.failed.Load() {
				return 1
			}
			return 0
		}},
	} {
		if err := r.NewGaugeFunc(g.name, g.help, func() float64 {
			if s := m.customer.Load(); s != nil {
				return g.value(s)
			}
			return math.NaN()
		}); err != nil {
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
		return []string{fmt.Sprintf("Warning: preview TLS certificate expired at %s: browsers refuse every preview; see docs/runbooks/alerts.md#shapeboxpreviewcertificateexpiring", notAfter)}
	case remaining < previewCertCriticalRemaining:
		return []string{fmt.Sprintf("Warning: preview TLS certificate expires in %d days (not after %s); every preview stops when it does; see docs/runbooks/alerts.md#shapeboxpreviewcertificateexpiring", int(remaining/(24*time.Hour)), notAfter)}
	case remaining < previewCertWarnRemaining:
		return []string{fmt.Sprintf("Warning: preview TLS certificate expires in %d days (not after %s); renew it, the gateway reloads it within a minute; see docs/runbooks/alerts.md#shapeboxpreviewcertificateexpiring", int(remaining/(24*time.Hour)), notAfter)}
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
