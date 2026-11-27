package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAuthenticationPolicyValidation(t *testing.T) {
	oidc := &OIDCConfig{Issuer: "https://issuer.example", ClientID: "client", ClientSecretFile: "/secret"}
	base := func(p *AuthenticationPolicyConfig) Config {
		return Config{OIDC: oidc, TLSCertFile: "/cert", TLSKeyFile: "/key", AuthenticationPolicy: p}
	}
	strength := func(acr, amr []string) AuthenticationStrength {
		return AuthenticationStrength{AcceptedACR: acr, RequiredAMR: amr}
	}
	for _, tc := range []struct {
		name string
		c    Config
		ok   bool
	}{
		{"absent", base(nil), true},
		{"absent without oidc", Config{}, true},
		{"empty", base(&AuthenticationPolicyConfig{}), false},
		{"acr with explicit password choice", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{"urn:example:mfa"}, nil), PasswordSessions: "allow"}), true},
		{"amr with refusal", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength(nil, []string{"mfa"}), PasswordSessions: "refuse"}), true},
		{"acr without password choice", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{"urn:example:mfa"}, nil)}), false},
		{"admin only without password choice", base(&AuthenticationPolicyConfig{PlatformAdmin: &AuthenticationStrength{RequiredAMR: []string{"hwk"}}}), false},
		{"admin only", base(&AuthenticationPolicyConfig{PlatformAdmin: &AuthenticationStrength{RequiredAMR: []string{"hwk"}}, PasswordSessions: "refuse_platform_admin"}), true},
		{"empty admin block", base(&AuthenticationPolicyConfig{PlatformAdmin: &AuthenticationStrength{}, PasswordSessions: "allow"}), false},
		{"admin acr outside base", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{"a"}, nil), PlatformAdmin: &AuthenticationStrength{AcceptedACR: []string{"b"}}, PasswordSessions: "allow"}), false},
		{"admin acr inside base", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{"a", "b"}, nil), PlatformAdmin: &AuthenticationStrength{AcceptedACR: []string{"b"}}, PasswordSessions: "allow"}), true},
		{"admin acr without base acr", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength(nil, []string{"mfa"}), PlatformAdmin: &AuthenticationStrength{AcceptedACR: []string{"b"}}, PasswordSessions: "allow"}), true},
		{"unknown password mode", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{"a"}, nil), PasswordSessions: "sometimes"}), false},
		{"duplicate value", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{"a", "a"}, nil), PasswordSessions: "allow"}), false},
		{"blank value", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{""}, nil), PasswordSessions: "allow"}), false},
		{"space in value", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{"a b"}, nil), PasswordSessions: "allow"}), false},
		{"control in value", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength(nil, []string{"mfa\n"}), PasswordSessions: "allow"}), false},
		{"too long value", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{strings.Repeat("a", 257)}, nil), PasswordSessions: "allow"}), false},
		{"too many values", base(&AuthenticationPolicyConfig{AuthenticationStrength: strength(strings.Split("a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q", ","), nil), PasswordSessions: "allow"}), false},
		{"acr requires oidc", Config{AuthenticationPolicy: &AuthenticationPolicyConfig{AuthenticationStrength: strength([]string{"a"}, nil), PasswordSessions: "allow"}}, false},
		{"password refusal requires oidc", Config{AuthenticationPolicy: &AuthenticationPolicyConfig{PasswordSessions: "refuse"}}, false},
		{"step-up alone without oidc", Config{AuthenticationPolicy: &AuthenticationPolicyConfig{MaxAuthAgeSeconds: 900}}, true},
		{"step-up minimum", base(&AuthenticationPolicyConfig{MaxAuthAgeSeconds: 60}), true},
		{"step-up maximum", base(&AuthenticationPolicyConfig{MaxAuthAgeSeconds: 43200}), true},
		{"step-up too short", base(&AuthenticationPolicyConfig{MaxAuthAgeSeconds: 59}), false},
		{"step-up too long", base(&AuthenticationPolicyConfig{MaxAuthAgeSeconds: 43201}), false},
		{"step-up negative", base(&AuthenticationPolicyConfig{MaxAuthAgeSeconds: -1}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if e := tc.c.validateAuthenticationPolicy(); (e == nil) != tc.ok {
				t.Fatalf("valid=%v want %v: %v", e == nil, tc.ok, e)
			}
		})
	}
}

func TestAuthenticationPolicyJSONShapeIsStrict(t *testing.T) {
	var c Config
	raw := `{"authentication_policy":{"accepted_acr":["x"],"required_amr":["mfa"],"platform_admin":{"required_amr":["hwk"]},"password_sessions":"refuse","max_auth_age_seconds":900}}`
	if e := json.Unmarshal([]byte(raw), &c); e != nil {
		t.Fatal(e)
	}
	p := c.AuthenticationPolicy
	if p == nil || p.AcceptedACR[0] != "x" || p.RequiredAMR[0] != "mfa" || p.PlatformAdmin.RequiredAMR[0] != "hwk" || p.PasswordSessions != "refuse" || p.MaxAuthAgeSeconds != 900 || !p.RequiresClaims() {
		t.Fatalf("decoded %+v", p)
	}
	// No policy marshals to no key: configuration without the block is
	// unchanged byte for byte.
	out, e := json.Marshal(Config{})
	if e != nil || strings.Contains(string(out), "authentication_policy") {
		t.Fatal("absent policy serialized", string(out))
	}
	var nilPolicy *AuthenticationPolicyConfig
	if nilPolicy.RequiresClaims() {
		t.Fatal("nil policy requires claims")
	}
}
