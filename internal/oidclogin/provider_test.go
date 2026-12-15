package oidclogin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/shapehost/shapebox/internal/authpolicy"
	"github.com/shapehost/shapebox/internal/config"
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
	tokenUnavailable := false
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
			if tokenUnavailable {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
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
	tokenCases := []struct {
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
		{"empty azp", func(c map[string]any) { c["azp"] = "" }},
		{"null azp", func(c map[string]any) { c["azp"] = nil }},
		{"multi audience with case variant", func(c map[string]any) {
			c["aud"] = []string{"client", "other"}
			c["AZP"] = "client"
		}},
		{"multi audience with azp", func(c map[string]any) {
			c["aud"] = []string{"client", "other"}
			c["azp"] = "client"
		}},
		{"multi audience without azp", func(c map[string]any) { c["aud"] = []string{"client", "other"} }},
		{"subject", func(c map[string]any) { c["sub"] = "bad\nsubject" }},
	}
	for _, tc := range tokenCases {
		t.Run(tc.name, func(t *testing.T) {
			algorithm = jose.RS256
			claims = valid()
			tc.mutate(claims)
			sub, e := p.VerifyCode(context.Background(), "code", nonce, verifier)
			if tc.name == "valid" || tc.name == "multi audience with azp" {
				if e != nil || sub != "subject" {
					t.Fatal(sub, e)
				}
			} else if e != ErrIdentity || sub != "" {
				t.Fatal("invalid identity accepted")
			}
		})
	}
	if tokenRequests != len(tokenCases) {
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

	// Strength claims are reported, never used to reject the token: without a
	// policy, verification accepts exactly what it accepted before (INS-02).
	authTime := time.Now().Add(-10 * time.Minute).Unix()
	for _, tc := range []struct {
		name  string
		extra map[string]any
		check func(authpolicy.Claims) bool
	}{
		{"absent", map[string]any{}, func(c authpolicy.Claims) bool {
			return !c.ACRPresent && !c.AMRPresent && !c.AuthTimePresent
		}},
		{"well formed", map[string]any{"acr": "urn:example:mfa", "amr": []string{"pwd", "mfa"}, "auth_time": authTime}, func(c authpolicy.Claims) bool {
			return c.ACRPresent && c.ACRValid && c.ACR == "urn:example:mfa" && c.AMRPresent && c.AMRValid && len(c.AMR) == 2 && c.AMR[1] == "mfa" && c.AuthTimePresent && c.AuthTimeValid && c.AuthTime.Unix() == authTime
		}},
		{"case variants are separate claims", map[string]any{"ACR": "urn:example:mfa", "AMR": []string{"mfa"}, "AUTH_TIME": authTime}, func(c authpolicy.Claims) bool {
			policy := authpolicy.New(&config.AuthenticationPolicyConfig{
				AuthenticationStrength: config.AuthenticationStrength{RequiredAMR: []string{"mfa"}},
				PlatformAdmin:          &config.AuthenticationStrength{AcceptedACR: []string{"urn:example:mfa"}},
				PasswordSessions:       config.PasswordSessionsRefusePlatformAdmin,
			})
			return !c.ACRPresent && !c.AMRPresent && !c.AuthTimePresent &&
				policy.CheckOIDC(c) == authpolicy.AMRMissing &&
				policy.CheckPlatformAdmin(c) == authpolicy.PlatformAdminPrefix+authpolicy.ACRMissing
		}},
		{"case variants cannot override strength", map[string]any{
			"acr": "urn:example:password", "amr": []string{"pwd"}, "auth_time": authTime,
			"acR": "urn:example:mfa", "amR": []string{"mfa"}, "auth_timE": authTime + 1,
		}, func(c authpolicy.Claims) bool {
			return c.ACRValid && c.ACR == "urn:example:password" && c.AMRValid &&
				reflect.DeepEqual(c.AMR, []string{"pwd"}) && c.AuthTimeValid && c.AuthTime.Unix() == authTime
		}},
		{"json null is absent", map[string]any{"acr": nil, "amr": nil, "auth_time": nil}, func(c authpolicy.Claims) bool {
			return !c.ACRPresent && !c.AMRPresent && !c.AuthTimePresent
		}},
		{"wrong types", map[string]any{"acr": 2, "amr": "mfa", "auth_time": "yesterday"}, func(c authpolicy.Claims) bool {
			return c.ACRPresent && !c.ACRValid && c.ACR == "" && c.AMRPresent && !c.AMRValid && c.AMR == nil && c.AuthTimePresent && !c.AuthTimeValid
		}},
		{"empty acr and amr entry", map[string]any{"acr": "", "amr": []string{"mfa", ""}, "auth_time": 1.5}, func(c authpolicy.Claims) bool {
			return c.ACRPresent && !c.ACRValid && c.AMRPresent && !c.AMRValid && c.AuthTimePresent && !c.AuthTimeValid
		}},
		{"negative auth_time", map[string]any{"auth_time": -1}, func(c authpolicy.Claims) bool {
			return c.AuthTimePresent && !c.AuthTimeValid
		}},
		{"oversized amr", map[string]any{"amr": strings.Split(strings.Repeat("x,", 33), ",")}, func(c authpolicy.Claims) bool {
			return c.AMRPresent && !c.AMRValid
		}},
	} {
		t.Run("claims "+tc.name, func(t *testing.T) {
			claims = valid()
			for k, v := range tc.extra {
				claims[k] = v
			}
			id, err := p.VerifyIdentity(context.Background(), "code", nonce, verifier)
			if err != nil || id.Subject != "subject" || !tc.check(id.Claims) {
				t.Fatalf("%+v %v", id, err)
			}
			if sub, err := p.VerifyCode(context.Background(), "code", nonce, verifier); err != nil || sub != "subject" {
				t.Fatal("VerifyCode changed", err)
			}
		})
	}

	// max_age is sent only when configured, and only within bounds.
	if strings.Contains(p.AuthURL(nonce, nonce, verifier), "max_age") {
		t.Fatal("max_age sent without step-up")
	}
	cfg := config.OIDCConfig{Issuer: issuer, ClientID: "client", ClientSecretFile: "/secret"}
	stepUp, err := newProviderOptions(context.Background(), cfg, "https://dashboard.example", []byte("secret"), srv.Client().Transport, Options{MaxAgeSeconds: 900})
	if err != nil {
		t.Fatal(err)
	}
	if u := stepUp.AuthURL(nonce, nonce, verifier); !strings.Contains(u, "max_age=900") || !strings.Contains(u, "code_challenge_method=S256") {
		t.Fatal("max_age missing", u)
	}
	for _, age := range []int64{-1, 43201} {
		if _, err := newProviderOptions(context.Background(), cfg, "https://dashboard.example", []byte("secret"), srv.Client().Transport, Options{MaxAgeSeconds: age}); err != ErrProvider {
			t.Fatal("out of range max_age accepted", age)
		}
	}
	if zero, err := newProviderOptions(context.Background(), cfg, "https://dashboard.example", []byte("secret"), srv.Client().Transport, Options{}); err != nil || strings.Contains(zero.AuthURL(nonce, nonce, verifier), "max_age") {
		t.Fatal("zero options changed the authorization request", err)
	}

	// Discovery succeeded for both providers, but only p has cached the rotated
	// key. Keep the same kid across replacement so signature checks drive refresh.
	t.Run("step-up during signing key replacement", func(t *testing.T) {
		claims = valid()
		claims["acr"] = "urn:test:phr"
		claims["amr"] = []string{"mfa", "hwk"}
		claims["auth_time"] = authTime
		check := func(stage string, provider *Provider, accept bool) {
			t.Helper()
			id, err := provider.VerifyIdentity(t.Context(), "code", nonce, verifier)
			if !accept {
				if err != ErrIdentity || !reflect.DeepEqual(id, Identity{}) {
					t.Fatalf("%s: expected identity rejection with no claims", stage)
				}
				return
			}
			if err != nil || id.Subject != "subject" ||
				!id.Claims.ACRValid || id.Claims.ACR != "urn:test:phr" ||
				!id.Claims.AMRValid || !reflect.DeepEqual(id.Claims.AMR, []string{"mfa", "hwk"}) ||
				!id.Claims.AuthTimeValid || id.Claims.AuthTime.Unix() != authTime {
				t.Fatalf("%s: expected verified identity and strength claims", stage)
			}
		}

		keysUnavailable = true
		check("warm verifier", p, true)
		check("cold verifier", stepUp, false)
		replacement, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		signingKey, publishedKey = replacement, replacement
		check("replacement during outage", p, false)
		keysUnavailable = false
		check("warm verifier refresh", p, true)
		check("cold verifier recovery", stepUp, true)

		signingKey = secondKey
		check("retired key after refresh", p, false)
		check("retired key after recovery", stepUp, false)
		signingKey = replacement
		tokenUnavailable = true
		check("token endpoint unavailable despite cached key", stepUp, false)
		tokenUnavailable = false
		check("token endpoint recovery", stepUp, true)
	})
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
