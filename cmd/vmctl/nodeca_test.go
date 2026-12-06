package main

import (
	"bytes"
	"github.com/ccycv/agents-cloud/internal/nodepki"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNodeCAExclusivePrivateDurableCreation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "issuer")
	var out bytes.Buffer
	if err := nodeCA([]string{"--directory", dir}, &out); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = nodepki.LoadIssuer(cert, key); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("private permissions %s: %v", path, err)
		}
	}
	if bytes.Contains(out.Bytes(), key) || bytes.Contains(out.Bytes(), []byte("PRIVATE KEY")) {
		t.Fatal("private key disclosed")
	}
	out.Reset()
	if err = nodeCA([]string{"--directory", dir}, &out); err == nil {
		t.Fatal("replaced existing issuer")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	if !bytes.Equal(key, after) || out.Len() != 0 {
		t.Fatal("failed retry altered issuer or printed success")
	}
}

func issuerIn(t *testing.T, dir string) (*nodepki.Issuer, []byte, []byte) {
	t.Helper()
	cert, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.LoadIssuer(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, cert, key
}

// OPS-05 K3: node-ca-init makes a three-year CA by default, takes
// --validity-years 1 to 3, and refuses anything else before it creates the
// directory.
func TestNodeCAValidityYears(t *testing.T) {
	for _, c := range []struct {
		args  []string
		years int
	}{{nil, 3}, {[]string{"--validity-years", "1"}, 1}, {[]string{"--validity-years", "2"}, 2}, {[]string{"--validity-years", "3"}, 3}} {
		dir := filepath.Join(t.TempDir(), "issuer")
		before := time.Now()
		if err := nodeCA(append([]string{"--directory", dir}, c.args...), io.Discard); err != nil {
			t.Fatal(c.args, err)
		}
		after := time.Now()
		issuer, _, _ := issuerIn(t, dir)
		if issuer.NotAfter().Before(before.AddDate(c.years, 0, 0).Truncate(time.Second)) || issuer.NotAfter().After(after.AddDate(c.years, 0, 0)) {
			t.Fatalf("%v: NotAfter %s, want %d years from now", c.args, issuer.NotAfter(), c.years)
		}
	}
	for _, bad := range []string{"0", "4", "-1", "x", ""} {
		dir := filepath.Join(t.TempDir(), "issuer")
		var out bytes.Buffer
		err := nodeCA([]string{"--directory", dir, "--validity-years", bad}, &out)
		want := "--validity-years must be 1 to 3 (default 3)"
		if bad == "x" || bad == "" {
			want = "invalid issuer flags"
		}
		if err == nil || err.Error() != want || out.Len() != 0 {
			t.Fatal(bad, "accepted")
		}
		if _, statErr := os.Lstat(dir); statErr == nil {
			t.Fatal(bad, "created the issuer directory")
		}
	}
}

// An issuer made before the default changed (one year) is never rewritten:
// node-ca-init refuses its directory, with or without --validity-years, and
// the files keep their bytes and their one-year NotAfter.
func TestNodeCAExistingIssuerNotRewritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "issuer")
	if err := nodeCA([]string{"--directory", dir, "--validity-years", "1"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	issuer, cert, key := issuerIn(t, dir)
	notAfter := issuer.NotAfter()
	for _, args := range [][]string{nil, {"--validity-years", "3"}} {
		if err := nodeCA(append([]string{"--directory", dir}, args...), io.Discard); err == nil || err.Error() != "issuer directory must not already exist" {
			t.Fatal(args, "existing issuer not refused at the directory", err)
		}
		again, c2, k2 := issuerIn(t, dir)
		if !bytes.Equal(cert, c2) || !bytes.Equal(key, k2) || !again.NotAfter().Equal(notAfter) {
			t.Fatal(args, "existing issuer rewritten")
		}
	}
}
