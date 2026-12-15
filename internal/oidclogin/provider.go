// Package oidclogin verifies one configured OIDC issuer. It never maps email to users.
package oidclogin

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/shapehost/shapebox/internal/authpolicy"
	"github.com/shapehost/shapebox/internal/config"
	"golang.org/x/oauth2"
)

var ErrProvider = errors.New("OIDC provider unavailable")
var ErrIdentity = errors.New("OIDC identity rejected")

const responseLimit = 1 << 20
const requestTimeout = 10 * time.Second

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

type Provider struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	maxAge   int64
}

// Identity is a verified subject with its authentication-strength claims.
// The claims are evaluated by internal/authpolicy; without a policy they are
// ignored, so verification accepts exactly the tokens it accepted before.
type Identity struct {
	Subject string
	Claims  authpolicy.Claims
}

// Options are optional authorization-request parameters. The zero value
// sends exactly the parameters sent before these options existed.
type Options struct {
	// MaxAgeSeconds, when positive, adds the OIDC max_age parameter so the
	// provider re-authenticates older sessions and returns auth_time.
	MaxAgeSeconds int64
}

func New(ctx context.Context, c config.OIDCConfig, origin string, secret []byte) (*Provider, error) {
	return newProvider(ctx, c, origin, secret, http.DefaultTransport.(*http.Transport).Clone())
}

func NewWithOptions(ctx context.Context, c config.OIDCConfig, origin string, secret []byte, o Options) (*Provider, error) {
	return newProviderOptions(ctx, c, origin, secret, http.DefaultTransport.(*http.Transport).Clone(), o)
}

func newProviderOptions(ctx context.Context, c config.OIDCConfig, origin string, secret []byte, transport http.RoundTripper, o Options) (*Provider, error) {
	// Bounds are checked before any network discovery.
	if o.MaxAgeSeconds < 0 || o.MaxAgeSeconds > config.MaxMaxAuthAgeSeconds {
		return nil, ErrProvider
	}
	p, e := newProvider(ctx, c, origin, secret, transport)
	if e != nil {
		return nil, e
	}
	p.maxAge = o.MaxAgeSeconds
	return p, nil
}

type boundedTransport struct{ base http.RoundTripper }

func (t boundedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.User != nil {
		return nil, ErrProvider
	}
	resp, e := t.base.RoundTrip(r)
	if e != nil {
		return nil, ErrProvider
	}
	defer resp.Body.Close()
	data, e := io.ReadAll(io.LimitReader(resp.Body, responseLimit+1))
	if e != nil || len(data) > responseLimit {
		return nil, ErrProvider
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	return resp, nil
}
func newProvider(ctx context.Context, c config.OIDCConfig, origin string, secret []byte, transport http.RoundTripper) (*Provider, error) {
	u, e := url.Parse(origin)
	if c.Validate() != nil || e != nil || !config.OIDCHTTPSURL(origin) || u.Path != "" || len(secret) == 0 || len(secret) > 16384 {
		return nil, ErrProvider
	}
	client := &http.Client{Transport: boundedTransport{transport}, Timeout: requestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrProvider }}
	discoveryCtx, cancel := context.WithTimeout(oidc.ClientContext(ctx, client), requestTimeout)
	defer cancel()
	p, e := oidc.NewProvider(discoveryCtx, c.Issuer)
	if e != nil {
		return nil, ErrProvider
	}
	var metadata struct {
		Issuer string `json:"issuer"`
		Auth   string `json:"authorization_endpoint"`
		Token  string `json:"token_endpoint"`
		Keys   string `json:"jwks_uri"`
	}
	if p.Claims(&metadata) != nil || metadata.Issuer != c.Issuer || !config.OIDCHTTPSURL(metadata.Auth) || !config.OIDCHTTPSURL(metadata.Token) || !config.OIDCHTTPSURL(metadata.Keys) {
		return nil, ErrProvider
	}
	endpoint := p.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	return &Provider{oauth: oauth2.Config{ClientID: c.ClientID, ClientSecret: string(secret), Endpoint: endpoint, RedirectURL: origin + "/v1/oidc/callback", Scopes: []string{oidc.ScopeOpenID}}, verifier: p.Verifier(&oidc.Config{ClientID: c.ClientID, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256}}), client: client}, nil
}
func (p *Provider) AuthURL(state, nonce, verifier string) string {
	if !tokenPattern.MatchString(state) || !tokenPattern.MatchString(nonce) || !verifierPattern.MatchString(verifier) {
		return ""
	}
	options := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if p.maxAge > 0 {
		options = append(options, oauth2.SetAuthURLParam("max_age", strconv.FormatInt(p.maxAge, 10)))
	}
	return p.oauth.AuthCodeURL(state, options...)
}

// strengthClaims interprets acr/amr/auth_time without ever rejecting the
// token itself: a malformed claim is reported as present but invalid.
func strengthClaims(acr, amr, authTime json.RawMessage) authpolicy.Claims {
	var c authpolicy.Claims
	present := func(raw json.RawMessage) bool { return len(raw) > 0 && string(raw) != "null" }
	if c.ACRPresent = present(acr); c.ACRPresent {
		c.ACRValid = json.Unmarshal(acr, &c.ACR) == nil && c.ACR != "" && len(c.ACR) <= 256
		if !c.ACRValid {
			c.ACR = ""
		}
	}
	if c.AMRPresent = present(amr); c.AMRPresent {
		c.AMRValid = json.Unmarshal(amr, &c.AMR) == nil && len(c.AMR) <= 32
		for _, v := range c.AMR {
			if v == "" || len(v) > 256 {
				c.AMRValid = false
			}
		}
		if !c.AMRValid {
			c.AMR = nil
		}
	}
	if c.AuthTimePresent = present(authTime); c.AuthTimePresent {
		var seconds float64
		if json.Unmarshal(authTime, &seconds) == nil && seconds >= 0 && seconds <= 1e11 && seconds == math.Trunc(seconds) {
			c.AuthTimeValid = true
			c.AuthTime = time.Unix(int64(seconds), 0).UTC()
		}
	}
	return c
}

// VerifyCode returns only the subject, as before strength claims existed.
func (p *Provider) VerifyCode(ctx context.Context, code, nonce, verifier string) (string, error) {
	id, e := p.VerifyIdentity(ctx, code, nonce, verifier)
	return id.Subject, e
}

// VerifyIdentity accepts and rejects exactly the tokens VerifyCode does and
// additionally reports the token's authentication-strength claims.
func (p *Provider) VerifyIdentity(ctx context.Context, code, nonce, verifier string) (Identity, error) {
	if len(code) == 0 || len(code) > 4096 || !tokenPattern.MatchString(nonce) || !verifierPattern.MatchString(verifier) {
		return Identity{}, ErrIdentity
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, p.client), requestTimeout)
	defer cancel()
	token, e := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if e != nil {
		return Identity{}, ErrIdentity
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || len(raw) > 65536 {
		return Identity{}, ErrIdentity
	}
	id, e := p.verifier.Verify(ctx, raw)
	if e != nil {
		return Identity{}, ErrIdentity
	}
	// OIDC claim names are case-sensitive. Decoding into a tagged struct
	// with encoding/json would also match unrelated names such as "ACR".
	var claims map[string]json.RawMessage
	if id.Claims(&claims) != nil || subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 || id.Subject == "" || len(id.Subject) > 255 || !utf8.ValidString(id.Subject) {
		return Identity{}, ErrIdentity
	}
	if raw, present := claims["azp"]; present || len(id.Audience) > 1 {
		var party string
		if json.Unmarshal(raw, &party) != nil || party != p.oauth.ClientID {
			return Identity{}, ErrIdentity
		}
	}
	for _, r := range id.Subject {
		if unicode.IsControl(r) {
			return Identity{}, ErrIdentity
		}
	}
	return Identity{Subject: id.Subject, Claims: strengthClaims(claims["acr"], claims["amr"], claims["auth_time"])}, nil
}
