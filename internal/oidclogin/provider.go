// Package oidclogin verifies one configured OIDC issuer. It never maps email to users.
package oidclogin

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/coreos/go-oidc/v3/oidc"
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
}

func New(ctx context.Context, c config.OIDCConfig, origin string, secret []byte) (*Provider, error) {
	return newProvider(ctx, c, origin, secret, http.DefaultTransport.(*http.Transport).Clone())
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
	return p.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
}
func (p *Provider) VerifyCode(ctx context.Context, code, nonce, verifier string) (string, error) {
	if len(code) == 0 || len(code) > 4096 || !tokenPattern.MatchString(nonce) || !verifierPattern.MatchString(verifier) {
		return "", ErrIdentity
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, p.client), requestTimeout)
	defer cancel()
	token, e := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if e != nil {
		return "", ErrIdentity
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || len(raw) > 65536 {
		return "", ErrIdentity
	}
	id, e := p.verifier.Verify(ctx, raw)
	if e != nil {
		return "", ErrIdentity
	}
	var claims struct {
		AuthorizedParty string `json:"azp"`
	}
	if id.Claims(&claims) != nil || (len(id.Audience) > 1 && claims.AuthorizedParty == "") || (claims.AuthorizedParty != "" && claims.AuthorizedParty != p.oauth.ClientID) || subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 || id.Subject == "" || len(id.Subject) > 255 || !utf8.ValidString(id.Subject) {
		return "", ErrIdentity
	}
	for _, r := range id.Subject {
		if unicode.IsControl(r) {
			return "", ErrIdentity
		}
	}
	return id.Subject, nil
}
