package config

import "testing"

func TestOIDCRequiresExplicitTLSAndValidConfig(t *testing.T) {
	c := Config{OIDC: &OIDCConfig{Issuer: "https://issuer.example", ClientID: "client", ClientSecretFile: "/secret"}, TLSCertFile: "/cert", TLSKeyFile: "/key"}
	if c.validateOIDC() != nil {
		t.Fatal("valid OIDC rejected")
	}
	c.DevLoopback = true
	if c.validateOIDC() == nil {
		t.Fatal("loopback OIDC accepted")
	}
	c.DevLoopback = false
	for _, issuer := range []string{"http://issuer.example", "https://user:pass@issuer.example", "https://issuer.example?x=1", "https://issuer.example/#fragment"} {
		c.OIDC.Issuer = issuer
		if c.validateOIDC() == nil {
			t.Fatal("invalid issuer accepted")
		}
	}
	if (Config{}).validateOIDC() != nil {
		t.Fatal("legacy configuration changed")
	}
}

func TestOIDCIssuerPreservesBindingSpelling(t *testing.T) {
	for _, tc := range []struct {
		issuer string
		want   bool
	}{
		{"https://issuer.example/realms/Team", true},
		{"https://issuer.example/realms/Team/", true},
		{"https://issuer.example/realms/Team%20A", true},
		{"https://issuer.example/realms/Team A", false},
		{"https://issuer.example/realms/Team#", false},
		{"HTTPS://issuer.example/realms/Team", false},
	} {
		c := OIDCConfig{Issuer: tc.issuer, ClientID: "client", ClientSecretFile: "/secret"}
		if got := c.Validate() == nil; got != tc.want {
			t.Errorf("issuer %q valid = %t, want %t", tc.issuer, got, tc.want)
		}
	}
}
