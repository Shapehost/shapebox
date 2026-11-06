package auth

import (
	"context"
	"strings"
	"testing"
)

func TestTokenAndCSRFDomain(t *testing.T) {
	token, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 43 || CSRF(token) == token || !ValidateCSRF(token, CSRF(token)) {
		t.Fatal("invalid CSRF derivation")
	}
	other, _ := GenerateToken()
	if ValidateCSRF(other, CSRF(token)) || ValidateCSRF(token, "wrong") || CSRF("malformed") != "" {
		t.Fatal("CSRF accepted unrelated token")
	}
	session, _ := tokenHash("session", token)
	bootstrap, _ := tokenHash("bootstrap", token)
	if string(session) == string(bootstrap) {
		t.Fatal("token domains overlap")
	}
}
func TestPasswordEncodingAndBounds(t *testing.T) {
	service := NewService(nil)
	encoded, err := service.hashPassword(context.Background(), "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	valid, err := service.verifyPassword(context.Background(), "correct horse battery staple", encoded)
	if err != nil || !valid {
		t.Fatal("correct password rejected")
	}
	valid, err = service.verifyPassword(context.Background(), "wrong", encoded)
	if err != nil || valid {
		t.Fatal("wrong password accepted")
	}
	for _, bad := range []string{strings.Replace(encoded, "m=19456", "m=999999999", 1), encoded + "$extra", "not-a-hash"} {
		if _, err = service.verifyPassword(context.Background(), "password", bad); err == nil {
			t.Fatal("unbounded/malformed KDF parameters accepted")
		}
	}
	service.kdf <- struct{}{}
	service.kdf <- struct{}{}
	if _, err = service.derive(context.Background(), "password", make([]byte, 16)); err != ErrBusy {
		t.Fatal("KDF concurrency admission failed")
	}
}
