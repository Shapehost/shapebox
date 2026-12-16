package config

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
)

type OIDCConfig struct {
	Issuer           string `json:"issuer"`
	ClientID         string `json:"client_id"`
	ClientSecretFile string `json:"client_secret_file"`
}

func (c OIDCConfig) Validate() error {
	// Binding preserves the exact issuer string. Refuse spellings the local
	// identity store would reject instead of rewriting the deployment's issuer.
	issuer, ok := parseOIDCHTTPSURL(c.Issuer)
	if !ok || issuer.String() != c.Issuer ||
		len(c.ClientID) == 0 || len(c.ClientID) > 256 || strings.TrimSpace(c.ClientID) != c.ClientID ||
		strings.ContainsAny(c.ClientID, "\r\n\x00") || !filepath.IsAbs(c.ClientSecretFile) || filepath.Clean(c.ClientSecretFile) != c.ClientSecretFile {
		return errors.New("invalid OIDC configuration")
	}
	return nil
}

// OIDCHTTPSURL accepts an explicit HTTPS endpoint without credential or query input.
func OIDCHTTPSURL(raw string) bool {
	_, ok := parseOIDCHTTPSURL(raw)
	return ok
}

func parseOIDCHTTPSURL(raw string) (*url.URL, bool) {
	u, e := url.Parse(raw)
	return u, e == nil && len(raw) > 0 && len(raw) <= 2048 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" && !strings.HasSuffix(u.Host, ":")
}

func (c Config) validateOIDC() error {
	if c.OIDC == nil {
		return nil
	}
	if c.DevLoopback || c.TLSCertFile == "" || c.TLSKeyFile == "" {
		return errors.New("OIDC requires HTTPS")
	}
	return c.OIDC.Validate()
}
