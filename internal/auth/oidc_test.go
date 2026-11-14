package auth

import (
	"strings"
	"testing"
)

func TestOIDCIdentityBounds(t *testing.T) {
	for _, v := range []struct{ issuer, subject string }{{"http://id.example", "sub"}, {"https://user@id.example", "sub"}, {"https://id.example?x=1", "sub"}, {"https://id.example#x", "sub"}, {"https://id.example", ""}, {"https://id.example", strings.Repeat("x", 256)}, {"https://id.example", "x\x00y"}, {"https://id.example", "x\ny"}} {
		if validOIDCIdentity(v.issuer, v.subject) {
			t.Fatal("unsafe identity admitted")
		}
	}
	if !validOIDCIdentity("https://id.example/tenant", "subject-123") {
		t.Fatal("valid identity denied")
	}
}
