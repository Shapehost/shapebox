package oidclogin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/shapehost/shapebox/internal/authpolicy"
	"github.com/shapehost/shapebox/internal/config"
)

// Verify signed claims before evaluating the base and additional administrator
// requirements. The HTTP tests check which local account needs the latter.
func TestOIDCAccessMatrixSignedClaims(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	nonce, verifier := strings.Repeat("a", 43), strings.Repeat("b", 43)
	now := time.Now().Unix()
	tests := []struct {
		code, acr     string
		amr, authTime any
		base, admin   authpolicy.Reason
	}{
		{"ordinary", "urn:test:mfa", []string{"pwd", "mfa"}, now, "", "platform_admin_acr_not_accepted"},
		{"no-key", "urn:test:phr", []string{"mfa"}, now, "", "platform_admin_amr_incomplete"},
		{"no-base", "urn:test:phr", []string{"hwk"}, now, authpolicy.AMRIncomplete, ""},
		{"both", "urn:test:phr", []string{"hwk", "mfa"}, now, "", ""},
		{"malformed", "urn:test:phr", "mfa", now, authpolicy.AMRMalformed, "platform_admin_amr_malformed"},
		{"missing-time", "urn:test:phr", []string{"hwk", "mfa"}, nil, authpolicy.AuthTimeMissing, ""},
		{"stale", "urn:test:phr", []string{"hwk", "mfa"}, now - 3600, "", ""},
	}
	// A deployment can share a provider host with other tenants. Discovery,
	// signed issuer and endpoint paths must preserve the configured tenant.
	const tenant = "/realms/Team"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host + tenant
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case tenant + "/.well-known/openid-configuration":
			enc.Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"ES256"}})
		case tenant + "/keys":
			enc.Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Algorithm: "ES256", Use: "sig"}}})
		case tenant + "/token":
			user, secret, ok := r.BasicAuth()
			if !ok || user != "client" || secret != "secret" || r.PostFormValue("code_verifier") != verifier {
				w.WriteHeader(401)
				return
			}
			code := r.PostFormValue("code")
			if code == "other-tenant" {
				issuer = "https://" + r.Host + "/realms/Other"
				code = "both"
			}
			for _, tc := range tests {
				if tc.code != code {
					continue
				}
				raw, err := jwt.Signed(signer).Claims(map[string]any{
					"iss": issuer, "sub": "subject", "aud": "client", "nonce": nonce,
					"iat": now, "exp": now + 300, "auth_time": tc.authTime, "acr": tc.acr, "amr": tc.amr,
				}).Serialize()
				if err != nil {
					t.Error(err)
					w.WriteHeader(500)
					return
				}
				enc.Encode(map[string]string{"access_token": "unused", "token_type": "Bearer", "id_token": raw})
				return
			}
			w.WriteHeader(400)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	policy := authpolicy.New(&config.AuthenticationPolicyConfig{
		AuthenticationStrength: config.AuthenticationStrength{AcceptedACR: []string{"urn:test:mfa", "urn:test:phr"}, RequiredAMR: []string{"mfa"}},
		PlatformAdmin:          &config.AuthenticationStrength{AcceptedACR: []string{"urn:test:phr"}, RequiredAMR: []string{"hwk"}},
		PasswordSessions:       config.PasswordSessionsRefusePlatformAdmin,
		MaxAuthAgeSeconds:      900,
	})
	cfg := config.OIDCConfig{Issuer: srv.URL + tenant, ClientID: "client", ClientSecretFile: "/secret"}
	wrong := cfg
	wrong.Issuer += "/"
	if _, err := newProvider(t.Context(), wrong, "https://dashboard.test", []byte("secret"), srv.Client().Transport); err != ErrProvider {
		t.Fatal("discovery accepted an issuer with different trailing slash")
	}
	p, err := newProviderOptions(t.Context(), cfg, "https://dashboard.test", []byte("secret"), srv.Client().Transport, Options{MaxAgeSeconds: 900})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(p.AuthURL(nonce, nonce, verifier))
	if err != nil || u.Scheme+"://"+u.Host+u.Path != cfg.Issuer+"/auth" ||
		u.Query().Get("max_age") != "900" || u.Query().Get("redirect_uri") != "https://dashboard.test/v1/oidc/callback" {
		t.Fatal("incorrect tenant authorization URL, max_age or dashboard callback")
	}
	if id, err := p.VerifyIdentity(t.Context(), "other-tenant", nonce, verifier); err != ErrIdentity || id.Subject != "" {
		t.Fatal("accepted a different tenant on the same host with the same signing key")
	}
	for _, tc := range tests {
		t.Run(tc.code, func(t *testing.T) {
			id, err := p.VerifyIdentity(t.Context(), tc.code, nonce, verifier)
			if err != nil || id.Subject != "subject" {
				t.Fatal("token verification", err)
			}
			base, admin := policy.CheckOIDC(id.Claims), policy.CheckPlatformAdmin(id.Claims)
			if base != tc.base || admin != tc.admin {
				t.Fatalf("base %q, admin %q, want %q and %q", base, admin, tc.base, tc.admin)
			}
			if tc.authTime != nil && id.Claims.AuthTime.Unix() != tc.authTime {
				t.Fatal("auth_time changed during verification")
			}
		})
	}
}
