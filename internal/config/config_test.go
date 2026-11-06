package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExposureValidation(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/private/db", DevLoopback: true}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"localhost:8080", "0.0.0.0:8080", "127.0.0.1:http"} {
		bad := c
		bad.Listen = host
		if bad.Validate() == nil {
			t.Fatal(host)
		}
	}
	for _, origin := range []string{"http://localhost:8080", "http://127.0.0.1:8080/path", "http://user@127.0.0.1:8080"} {
		bad := c
		bad.ExternalOrigin = origin
		if bad.Validate() == nil {
			t.Fatal(origin)
		}
	}
	c.DevLoopback = false
	if c.Validate() == nil {
		t.Fatal("plaintext exposed")
	}
	c.ExternalOrigin = "https://control.example"
	c.TLSCertFile = "/private/cert"
	c.TLSKeyFile = "/private/key"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
func TestProtectedSecret(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadSecret(p); err != nil || string(b) != "private" {
		t.Fatal(err)
	}
	link := p + "-link"
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecret(link); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(p, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecret(p); err == nil {
		t.Fatal("group access accepted")
	}
}
func TestInvalidOrigins(t *testing.T) {
	c := Config{Listen: "127.0.0.1:8080", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key"}
	for _, origin := range []string{"https://example.com?", "https://example.com:", "https://example.com:0", "https://example.com:65536", "https:opaque"} {
		c.ExternalOrigin = origin
		if c.Validate() == nil {
			t.Fatal(origin)
		}
	}
}
