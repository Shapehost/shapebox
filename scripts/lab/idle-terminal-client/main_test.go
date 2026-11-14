package main

import (
	"strings"
	"testing"
)

func TestConfigurationRejectsForeignOriginAndIdentity(t *testing.T) {
	good := config{Origin: "https://127.0.0.1:8443", CA: "/private/tls.pem", Password: "test-only", Project: strings.Repeat("a", 32), Machine: strings.Repeat("b", 32), Generation: 2}
	if validateConfig(good) != nil {
		t.Fatal("valid lab configuration")
	}
	for _, origin := range []string{"http://127.0.0.1:8443", "https://other.test:8443", "https://user@127.0.0.1:8443", "https://127.0.0.1:8443/?token=x"} {
		bad := good
		bad.Origin = origin
		if validateConfig(bad) == nil {
			t.Fatal("accepted", origin)
		}
	}
	bad := good
	bad.Generation = 1
	if validateConfig(bad) == nil {
		t.Fatal("old generation")
	}
	bad = good
	bad.Machine = "../other"
	if validateConfig(bad) == nil {
		t.Fatal("invalid identity")
	}
}
