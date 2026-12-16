package auth

import (
	"strings"
	"testing"
)

func TestOIDCIdentityBounds(t *testing.T) {
	for _, v := range []struct{ issuer, subject string }{
		{"http://id.example", "sub"},
		{"https://user@id.example", "sub"},
		{"https://id.example?x=1", "sub"},
		{"https://id.example#x", "sub"},
		{"https://issuer.example/realms/Team A", "sub"},
		{"https://issuer.example/realms/Team#", "sub"},
		{"HTTPS://issuer.example/realms/Team", "sub"},
		{"https://id.example", ""},
		{"https://id.example", strings.Repeat("x", 256)},
		{"https://id.example", "x\x00y"},
		{"https://id.example", "x\ny"},
	} {
		if validOIDCIdentity(v.issuer, v.subject) {
			t.Fatal("unsafe identity admitted")
		}
	}
	for _, issuer := range []string{"https://id.example/tenant", "https://issuer.example/realms/Team/", "https://issuer.example/realms/Team%20A"} {
		if !validOIDCIdentity(issuer, "subject-123") {
			t.Fatal("valid identity denied", issuer)
		}
	}
}
