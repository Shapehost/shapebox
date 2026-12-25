package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

var errCustomerStartup = errors.New("customer preview startup refused")

// The installer supplies this independent, byte-pinned review. No database
// or assignment field can select the operator, withdrawal floor or trust root.
type customerReview struct {
	Version               int
	Dashboard             string
	Shared                string
	Preview               config.PreviewConfig
	Installation          string
	Project               string
	Binding               string
	Generation            uint64
	Assignment            string
	AssignmentSHA256      string
	OperatorSocket        string
	OperatorKey           string
	MinimumInvalidThrough int64
	ReviewedSite          string
	Dedicated             bool
	RootDER               []byte
	DashboardRootDER      []byte `json:",omitempty"`
	Start                 time.Time
	End                   time.Time
	roots, dashboardRoots *x509.CertPool
}

func reviewedPool(raw []byte) *x509.CertPool {
	root, err := x509.ParseCertificate(raw)
	if err != nil || !root.IsCA || !root.BasicConstraintsValid {
		return nil
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return pool
}

func customerPin(s string) (out [32]byte) {
	if len(s) != 64 {
		return
	}
	if _, err := hex.Decode(out[:], []byte(s)); err != nil || hex.EncodeToString(out[:]) != s {
		return [32]byte{}
	}
	return
}

var customerID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func loadCustomerReview(cfg config.Config, path, digest string) (*customerReview, error) {
	if path == "" && digest == "" {
		return nil, nil
	}
	if cfg.Preview != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || customerPin(digest) == [32]byte{} {
		return nil, errCustomerStartup
	}
	raw, err := config.ReadSecret(path)
	defer clear(raw)
	if err != nil || sha256.Sum256(raw) != customerPin(digest) {
		return nil, errCustomerStartup
	}
	var r customerReview
	if json.Unmarshal(raw, &r) != nil {
		return nil, errCustomerStartup
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) || r.Version != 1 || !r.Dedicated || r.ReviewedSite == "" ||
		!customerID.MatchString(r.Project) || !customerID.MatchString(r.Binding) ||
		r.Dashboard != cfg.ExternalOrigin || r.MinimumInvalidThrough < 0 || r.Generation <= uint64(r.MinimumInvalidThrough) || r.Generation > 1<<53-1 ||
		customerPin(r.OperatorKey) == [32]byte{} || customerPin(r.AssignmentSHA256) == [32]byte{} || customerPin(r.Installation) == [32]byte{} ||
		r.Start.Location() != time.UTC || r.End.Location() != time.UTC || !r.Start.Before(r.End) || time.Now().Before(r.Start) || !time.Now().Before(r.End) {
		return nil, errCustomerStartup
	}
	for _, name := range []string{r.Assignment, r.OperatorSocket} {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name || name == path {
			return nil, errCustomerStartup
		}
	}
	r.roots = reviewedPool(r.RootDER)
	r.dashboardRoots = r.roots
	if r.DashboardRootDER != nil {
		r.dashboardRoots = reviewedPool(r.DashboardRootDER)
	}
	if r.roots == nil || r.dashboardRoots == nil {
		return nil, errCustomerStartup
	}
	cfg.Preview = &r.Preview
	if cfg.Validate() != nil {
		return nil, errCustomerStartup
	}
	if err := previeworigin.CheckCustomerReview(r.Dashboard, r.Shared, r.Preview.BaseOrigin, r.ReviewedSite); err != nil {
		return nil, errCustomerStartup
	}
	return &r, nil
}

func (r *customerReview) prepare(ctx context.Context, h http.Handler, store *machines.Store, dashboard *tls.Certificate, limits config.PreviewLimits, observability *controlPlaneMetrics, listen func(string, string) (net.Listener, error)) (*httpapi.CustomerPublication, error) {
	if dashboard == nil || len(dashboard.Certificate) == 0 || store == nil || ctx == nil || ctx.Err() != nil {
		return nil, errCustomerStartup
	}
	if r.roots == nil || r.dashboardRoots == nil {
		return nil, errCustomerStartup
	}
	policy, err := previeworigin.New(r.Dashboard, r.Preview.BaseOrigin)
	if err != nil {
		return nil, errCustomerStartup
	}
	binding, err := r.loadAssignment(ctx, store)
	if err != nil {
		return nil, errCustomerStartup
	}
	cert, key, err := readPreviewTLS(r.Preview)
	if err != nil {
		return nil, errCustomerStartup
	}
	defer clear(key)
	// Read the first certificate from the same immutable bytes passed to TLS.
	// Never reopen a path for metrics after publication.
	var status *customerPublicationStatus
	if observability != nil {
		for rest := cert; len(rest) > 0; {
			block, tail := pem.Decode(rest)
			if block == nil {
				break
			}
			rest = tail
			if block.Type != "CERTIFICATE" {
				continue
			}
			leaf, parseErr := x509.ParseCertificate(block.Bytes)
			if parseErr != nil {
				return nil, errCustomerStartup
			}
			status = &customerPublicationStatus{end: r.End, notAfter: leaf.NotAfter}
			break
		}
		if status == nil {
			return nil, errCustomerStartup
		}
	}
	material := previeworigin.CustomerCertificates{ReviewedSite: r.ReviewedSite, Dedicated: r.Dedicated, Dashboard: dashboard.Certificate, CertificatePEM: cert, KeyPEM: key, Roots: r.roots, DashboardRoots: r.dashboardRoots, Start: r.Start, End: r.End}
	raw, err := listen("tcp", r.Preview.Listen)
	if err != nil {
		return nil, errCustomerStartup
	}
	pub, err := httpapi.PrepareCustomerPreview(ctx, h, raw, policy, binding, material, limits)
	if err != nil {
		return nil, errCustomerStartup
	}
	if status != nil {
		observability.previewCert.customer.Store(status)
	}
	return pub, nil
}

// Serve returns nil for parent cancellation or the reviewed cutoff.
// Only an unexpected listener failure should latch the failure gauge.
func serveCustomer(customer *httpapi.CustomerPublication, observability *controlPlaneMetrics, log io.Writer) {
	if customer.Serve() == nil {
		if customer.ApprovalLost() {
			io.WriteString(log, "customer preview retired after repeated approval check failures\n")
		}
		if observability != nil {
			observability.previewCert.customer.Load().retired.Store(true)
		}
		return
	}
	if observability != nil {
		observability.previewCert.customer.Load().failed.Store(true)
	}
	io.WriteString(log, "customer preview listener failed\n")
}
