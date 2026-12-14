package config

import (
	"errors"
	"net"
	"path/filepath"
	"strconv"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// PreviewConfig is optional and inert without the explicit --preview flag.
type PreviewConfig struct {
	Listen      string `json:"listen"`
	BaseOrigin  string `json:"base_origin"`
	TLSCertFile string `json:"tls_cert_file"`
	TLSKeyFile  string `json:"tls_key_file"`
}

func (c Config) validatePreview() error {
	if c.Preview == nil {
		return nil
	}
	p := c.Preview
	if c.DevLoopback || c.ExecutionSigningKeyFile == "" || c.NodeCACertFile == "" || c.NodeCAKeyFile == "" {
		return errors.New("preview requires enrolled node TLS and execution signing")
	}
	_, port, e := net.SplitHostPort(p.Listen)
	_, dashboardPort, de := net.SplitHostPort(c.Listen)
	n, ne := strconv.Atoi(port)
	if e != nil || de != nil || ne != nil || n < 1 || n > 65535 || port == dashboardPort {
		return errors.New("preview requires a distinct valid listener port")
	}
	if _, e = previeworigin.New(c.ExternalOrigin, p.BaseOrigin); e != nil {
		return &previewOriginError{reason: e}
	}
	for _, path := range []string{p.TLSCertFile, p.TLSKeyFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errors.New("preview TLS paths must be clean absolute paths")
		}
	}
	if p.TLSKeyFile == c.NodeCAKeyFile || p.TLSKeyFile == c.ExecutionSigningKeyFile {
		return errors.New("preview TLS key must be separate from authority keys")
	}
	// The preview listener serves tenant-controlled content, so it must not
	// hold the dashboard's TLS key or certificate file (SEC-08).
	if p.TLSKeyFile == c.TLSKeyFile || p.TLSCertFile == c.TLSCertFile {
		return errors.New("preview TLS key and certificate must be separate from the dashboard's")
	}
	return nil
}

type previewOriginError struct{ reason error }

func (e *previewOriginError) Error() string {
	return "Check external_origin and preview.base_origin. " + previeworigin.RejectionHint(e.reason) +
		". To disable previews, omit the preview block and --preview"
}

// RedactLoadError exposes only fixed preview origin guidance. Other Load
// errors can contain private paths, unknown JSON keys or supplied values.
func RedactLoadError(err error, fallback string) error {
	if err == nil {
		return nil
	}
	var issue *previewOriginError
	if errors.As(err, &issue) {
		return issue
	}
	return errors.New(fallback)
}
