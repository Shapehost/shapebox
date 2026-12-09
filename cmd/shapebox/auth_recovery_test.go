package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
)

func recoveryTestConfig(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.json")
	if err := os.WriteFile(p, []byte(`{"listen":"127.0.0.1:8443","external_origin":"http://127.0.0.1:8443","database_url_file":"/unused/database.url","dev_loopback":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLocalRecoveryProtectedInputAndRedactedFailure(t *testing.T) {
	p := recoveryTestConfig(t)
	secret := "new-private-password-123"
	args := []string{"recover", "--config", p, "--email", "admin@example.test", "--password-stdin"}
	var out bytes.Buffer
	called := 0
	backend := func(_ context.Context, c config.Config, email, password string) (auth.PasswordChangeResult, error) {
		called++
		if email != "admin@example.test" || password != secret || c.DatabaseURLFile != "/unused/database.url" {
			t.Fatal("input changed")
		}
		return auth.PasswordChangeResult{}, errors.New("driver failure containing " + secret)
	}
	err := localAuthCommandInput(args, strings.NewReader(secret+"\r\n"), &out, backend)
	if err == nil || called != 1 || strings.Contains(err.Error(), secret) || out.Len() != 0 || !strings.Contains(err.Error(), "outcome is unknown") {
		t.Fatalf("unsafe failure: calls=%d output=%q", called, out.String())
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if localAuthCommandInput(args, strings.NewReader(secret), &out, backend) == nil || called != 1 {
		t.Fatal("public configuration admitted")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(p), "link.json")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	args[2] = link
	if localAuthCommandInput(args, strings.NewReader(secret), &out, backend) == nil || called != 1 {
		t.Fatal("configuration symlink admitted")
	}
}

func TestLocalRecoveryRejectsArgumentsAndMultilineSecrets(t *testing.T) {
	p := recoveryTestConfig(t)
	called := false
	backend := func(context.Context, config.Config, string, string) (auth.PasswordChangeResult, error) {
		called = true
		return auth.PasswordChangeResult{}, nil
	}
	base := []string{"recover", "--config", p, "--email", "admin@example.test", "--password-stdin"}
	for _, args := range [][]string{nil, {"unknown"}, append(append([]string{}, base...), "--password", "do-not-echo-secret"), base[:len(base)-1]} {
		var out bytes.Buffer
		err := localAuthCommandInput(args, strings.NewReader("do-not-echo-secret"), &out, backend)
		if err == nil || called || out.Len() != 0 || strings.Contains(err.Error(), "do-not-echo-secret") {
			t.Fatal("unsafe arguments")
		}
	}
	for _, input := range []string{"a-password-on-line-one\nline-two", strings.Repeat("x", 1027)} {
		if localAuthCommandInput(base, strings.NewReader(input), io.Discard, backend) == nil || called {
			t.Fatal("invalid input reached database")
		}
	}
}

type recoveryBrokenWriter struct{}

func (recoveryBrokenWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestLocalRecoveryReceiptFailureReportsCommittedOutcome(t *testing.T) {
	p := recoveryTestConfig(t)
	backend := func(context.Context, config.Config, string, string) (auth.PasswordChangeResult, error) {
		return auth.PasswordChangeResult{}, nil
	}
	err := localAuthCommandInput([]string{"recover", "--config", p, "--email", "admin@example.test", "--password-stdin"}, strings.NewReader("new-private-password"), recoveryBrokenWriter{}, backend)
	if err == nil || !strings.Contains(err.Error(), "committed") {
		t.Fatal("successful mutation misreported as rejected")
	}
}
