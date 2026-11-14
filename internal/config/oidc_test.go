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
