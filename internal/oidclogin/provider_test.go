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
	signingKey := key
	publishedKey := key
	keyID := "test"
	keysUnavailable := false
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
			if keysUnavailable {
				http.Error(w, "unavailable", 503)
				return
			}
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &publishedKey.PublicKey, KeyID: keyID, Algorithm: "RS256", Use: "sig"}}})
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
			signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: signingKey}, (&jose.SignerOptions{}).WithHeader("kid", keyID))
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
	discoveryContext, cancelDiscovery := context.WithCancel(context.Background())
	p, e := newProvider(discoveryContext, config.OIDCConfig{Issuer: issuer, ClientID: "client", ClientSecretFile: "/secret"}, "https://dashboard.example", []byte("secret"), srv.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	cancelDiscovery() // Subsequent JWKS access must not inherit discovery cancellation.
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
	secondKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	algorithm = jose.RS256
	claims = valid()
	signingKey = secondKey
	if sub, err := p.VerifyCode(context.Background(), "code", nonce, verifier); err != ErrIdentity || sub != "" {
		t.Fatal("wrong signature accepted")
	}
	publishedKey = secondKey
	keyID = "rotated"
	if sub, err := p.VerifyCode(context.Background(), "code", nonce, verifier); err != nil || sub != "subject" {
		t.Fatal("key rotation failed", err)
	}
	keysUnavailable = true
	keyID = "unknown-during-outage"
	if sub, err := p.VerifyCode(context.Background(), "code", nonce, verifier); err != ErrIdentity || sub != "" {
		t.Fatal("unknown key accepted during outage")
	}
	keyID = "rotated"
	if sub, err := p.VerifyCode(context.Background(), "code", nonce, verifier); err != nil || sub != "subject" {
		t.Fatal("verified cached key unavailable", err)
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
