package oidclogin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/config"
	jose "github.com/go-jose/go-jose/v4"
)

func TestProviderTLSCodeAndClaims(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	nonce := strings.Repeat("a", 43)
	verifier := strings.Repeat("b", 43)
	var issuer string
	claims := map[string]any{}
	var tokenRequests int
	algorithm := jose.RS256
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			tokenRequests++
			user, pass, ok := r.BasicAuth()
			if !ok || user != "client" || pass != "secret" {
				t.Error("missing client authentication")
			}
			r.ParseForm()
			if r.Form.Get("code_verifier") != verifier || r.Form.Get("redirect_uri") != "https://dashboard.example/v1/oidc/callback" {
				t.Error("missing PKCE or redirect binding")
			}
			signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
			payload, _ := json.Marshal(claims)
			signed, _ := signer.Sign(payload)
			raw, _ := signed.CompactSerialize()
			json.NewEncoder(w).Encode(map[string]any{"access_token": "unused", "token_type": "Bearer", "id_token": raw})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	issuer = srv.URL
	p, e := newProvider(context.Background(), config.OIDCConfig{Issuer: issuer, ClientID: "client", ClientSecretFile: "/secret"}, "https://dashboard.example", []byte("secret"), srv.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	auth := p.AuthURL(nonce, nonce, verifier)
	if !strings.Contains(auth, "code_challenge_method=S256") || strings.Contains(auth, verifier) {
		t.Fatal("PKCE missing or verifier exposed")
	}
	valid := func() map[string]any {
		return map[string]any{"iss": issuer, "sub": "subject", "aud": "client", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": nonce}
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"valid", func(map[string]any) {}},
		{"issuer", func(c map[string]any) { c["iss"] = "https://foreign.example" }},
		{"audience", func(c map[string]any) { c["aud"] = "other" }},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }},
		{"nonce", func(c map[string]any) { c["nonce"] = "other" }},
		{"algorithm", func(c map[string]any) { algorithm = jose.RS512 }},
		{"azp", func(c map[string]any) { c["azp"] = "other" }},
		{"multi audience without azp", func(c map[string]any) { c["aud"] = []string{"client", "other"} }},
		{"subject", func(c map[string]any) { c["sub"] = "bad\nsubject" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			algorithm = jose.RS256
			claims = valid()
			tc.mutate(claims)
			sub, e := p.VerifyCode(context.Background(), "code", nonce, verifier)
			if tc.name == "valid" {
				if e != nil || sub != "subject" {
					t.Fatal(sub, e)
				}
			} else if e != ErrIdentity || sub != "" {
				t.Fatal("invalid identity accepted")
			}
		})
	}
	if tokenRequests != 9 {
		t.Fatal(tokenRequests)
	}
}

func TestDiscoveryNetworkBounds(t *testing.T) {
	for _, mode := range []string{"oversize", "redirect", "http_endpoint", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			var issuer string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "oversize":
					w.Write([]byte(strings.Repeat("x", responseLimit+1)))
				case "redirect":
					http.Redirect(w, r, issuer+"/elsewhere", 302)
				case "timeout":
					<-r.Context().Done()
				default:
					json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": "http://unsafe.example/auth", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"})
				}
			}))
			defer srv.Close()
			issuer = srv.URL
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			_, e := newProvider(ctx, config.OIDCConfig{Issuer: issuer, ClientID: "client", ClientSecretFile: "/secret"}, "https://dashboard.example", []byte("secret"), srv.Client().Transport)
			if e != ErrProvider {
				t.Fatal("unsafe discovery accepted", e)
			}
		})
	}
}
