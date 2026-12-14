// Package previeworigin keeps tenant HTTP origins separate from dashboard authority.
package previeworigin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

var ErrInvalid = errors.New("invalid preview origin policy")

// These diagnostic reasons never include the supplied origins.
var ErrSameSite = fmt.Errorf("%w: shared browser site", ErrInvalid)
var ErrPublicSuffix = fmt.Errorf("%w: unsupported public suffix", ErrInvalid)
var ErrNested = fmt.Errorf("%w: nested hosts", ErrInvalid)

var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var routeLabel = regexp.MustCompile(`^[0-9a-f]{32}$`)

// A numeric final label triggers the browser URL parser's IPv4 rules,
// including shortened, octal and hexadecimal address forms.
var numericEnd = regexp.MustCompile(`[.](?:[0-9]+|0x[0-9a-f]*)$`)

type Policy struct{ dashboard, base, hostname, port string }

func canonical(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Host == "" || u.String() != raw {
		return nil, ErrInvalid
	}
	h := u.Hostname()
	if len(h) > 220 || numericEnd.MatchString(h) || !strings.Contains(h, ".") {
		return nil, ErrInvalid
	}
	for _, part := range strings.Split(h, ".") {
		if !label.MatchString(part) {
			return nil, ErrInvalid
		}
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p || p == "443" {
			return nil, ErrInvalid
		}
	}
	if u.Host != h && (u.Port() == "" || u.Host != net.JoinHostPort(h, u.Port())) {
		return nil, ErrInvalid
	}
	return u, nil
}
func New(dashboardOrigin, baseOrigin string) (Policy, error) {
	d, e := canonical(dashboardOrigin)
	if e != nil {
		return Policy{}, e
	}
	b, e := canonical(baseOrigin)
	if e != nil {
		return Policy{}, e
	}
	de, e := publicsuffix.EffectiveTLDPlusOne(d.Hostname())
	if e != nil {
		return Policy{}, ErrPublicSuffix
	}
	be, e := previewSite(b.Hostname())
	if e != nil {
		return Policy{}, ErrPublicSuffix
	}
	if de == be {
		return Policy{}, ErrSameSite
	}
	if within(d.Hostname(), b.Hostname()) || within(b.Hostname(), d.Hostname()) {
		return Policy{}, ErrNested
	}
	return Policy{dashboardOrigin, baseOrigin, b.Hostname(), b.Port()}, nil
}

// previewSite is the registrable domain that holds the preview route hosts.
// A preview base listed in the private section of the Public Suffix List
// (docs/runbooks/preview-domain.md) has no eTLD+1 of its own: every route
// host <label>.<base> is then its own site, which separates tenant previews'
// cookies from each other (SEC-08). An ICANN suffix is never a valid base.
func previewSite(base string) (string, error) {
	if site, e := publicsuffix.EffectiveTLDPlusOne(base); e == nil {
		return site, nil
	}
	if suffix, icann := publicsuffix.PublicSuffix(base); suffix == base && !icann && strings.Contains(base, ".") {
		return base, nil
	}
	return "", ErrInvalid
}

// within reports whether host is name or a subdomain of name.
func within(host, name string) bool { return host == name || strings.HasSuffix(host, "."+name) }

// BaseIsPublicSuffix reports whether the compiled Public Suffix List lists
// the preview base itself, so browsers treat each route host as its own
// site. The list is compiled into the binary (golang.org/x/net/publicsuffix):
// a newly registered entry is not seen until that module is updated.
func (p Policy) BaseIsPublicSuffix() bool {
	if p.hostname == "" {
		return false
	}
	suffix, _ := publicsuffix.PublicSuffix(p.hostname)
	return suffix == p.hostname
}

// IsRouteHost reports whether name is exactly one route host of this policy:
// one 32-hex label directly under the preview base, lowercase, without port
// or trailing dot. It is the TLS server-name and HTTP host gate (SEC-08).
func (p Policy) IsRouteHost(name string) bool {
	suffix := "." + p.hostname
	return p.base != "" && strings.HasSuffix(name, suffix) && routeLabel.MatchString(strings.TrimSuffix(name, suffix))
}

// CheckCertificateNames refuses a preview certificate whose names reach the
// dashboard's site: a name equal to or covering the dashboard host, or any
// DNS name inside the dashboard's registrable domain. The preview key is held
// by the listener that serves tenant-controlled content; it must not be able
// to authenticate as the dashboard or a sibling of it (SEC-08).
func (p Policy) CheckCertificateNames(dnsNames []string, verifyDashboard func(string) error) error {
	d, e := url.Parse(p.dashboard)
	if e != nil || d.Hostname() == "" {
		return ErrInvalid
	}
	dashboard := d.Hostname()
	if verifyDashboard != nil && verifyDashboard(dashboard) == nil {
		return ErrInvalid
	}
	site, e := publicsuffix.EffectiveTLDPlusOne(dashboard)
	if e != nil {
		return ErrInvalid
	}
	for _, raw := range dnsNames {
		name := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(raw), "."), "*.")
		if within(dashboard, name) {
			return ErrInvalid
		}
		if other, e := previewSite(name); e == nil && other == site {
			return ErrInvalid
		}
	}
	return nil
}
func (p Policy) DashboardOrigin() string { return p.dashboard }
func (p Policy) BaseOrigin() string      { return p.base }
func (p Policy) RouteHost(project, machine, key string) (string, error) {
	if p.base == "" || !routeLabel.MatchString(project) || !routeLabel.MatchString(machine) || len(key) < 1 || len(key) > 256 {
		return "", ErrInvalid
	}
	raw, _ := json.Marshal([]string{"agents-cloud-preview-origin-v1", project, machine, key})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:16]) + "." + p.hostname, nil
}

// OriginForHost accepts the stored DNS hostname or exact configured HTTP authority.
func (p Policy) OriginForHost(host string) (string, error) {
	h := host
	if p.port != "" && strings.HasSuffix(host, ":"+p.port) {
		h = strings.TrimSuffix(host, ":"+p.port)
	}
	if !p.IsRouteHost(h) {
		return "", ErrInvalid
	}
	authority := h
	if p.port != "" {
		authority = net.JoinHostPort(h, p.port)
	}
	return "https://" + authority, nil
}
func (p Policy) RequestHost(authority string) (string, error) {
	origin, e := p.OriginForHost(authority)
	if e != nil || origin != "https://"+authority {
		return "", ErrInvalid
	}
	u, _ := url.Parse(origin)
	return u.Hostname(), nil
}
