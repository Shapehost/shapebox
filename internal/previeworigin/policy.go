// Package previeworigin keeps tenant HTTP origins separate from dashboard authority.
package previeworigin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/net/publicsuffix"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var ErrInvalid = errors.New("invalid preview origin policy")
var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var routeLabel = regexp.MustCompile(`^[0-9a-f]{32}$`)

type Policy struct{ dashboard, base, hostname, port string }

func canonical(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Host == "" || u.String() != raw {
		return nil, ErrInvalid
	}
	h := u.Hostname()
	if len(h) > 220 || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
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
	if u.Host != h && u.Host != net.JoinHostPort(h, u.Port()) {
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
		return Policy{}, ErrInvalid
	}
	be, e := publicsuffix.EffectiveTLDPlusOne(b.Hostname())
	if e != nil || de == be {
		return Policy{}, ErrInvalid
	}
	return Policy{dashboardOrigin, baseOrigin, b.Hostname(), b.Port()}, nil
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
	suffix := "." + p.hostname
	if p.base == "" || !strings.HasSuffix(h, suffix) || !routeLabel.MatchString(strings.TrimSuffix(h, suffix)) {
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
