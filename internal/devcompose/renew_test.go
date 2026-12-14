package devcompose

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func readFixture(t *testing.T, root, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRenewExpiredLocalTLSOnly(t *testing.T) {
	a, b := roots(t)
	ctx := context.Background()
	if err := initialize(ctx, a, b, 9443, noChown); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{}
	for _, name := range []string{"config.json", "tls.key", "node-ca.crt", "node-ca.key", "database-url", "execution.key", "initialized.json"} {
		before[name] = readFixture(t, a, name)
	}
	password := readFixture(t, b, "password")
	old := readFixture(t, a, "tls.crt")
	now := time.Now().UTC().Truncate(time.Second).Add(31 * 24 * time.Hour)
	if err := renewTLS(ctx, a, now); err != nil {
		t.Fatal(err)
	}
	for name, want := range before {
		if !bytes.Equal(readFixture(t, a, name), want) {
			t.Fatalf("renewal changed %s", name)
		}
	}
	if !bytes.Equal(readFixture(t, b, "password"), password) {
		t.Fatal("password changed")
	}
	renewed := readFixture(t, a, "tls.crt")
	if bytes.Equal(renewed, old) {
		t.Fatal("expired leaf retained")
	}
	pair, err := tls.X509KeyPair(renewed, before["tls.key"])
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !cert.NotAfter.Equal(now.Add(30*24*time.Hour)) || cert.NotBefore.After(now) {
		t.Fatal("incorrect renewed validity")
	}
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		if err := cert.VerifyHostname(host); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(filepath.Join(a, "tls.crt"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("certificate permissions", err)
	}
	if initialize(ctx, a, b, 9443, noChown) == nil {
		t.Fatal("reinitialized renewed config")
	}
}

func TestRenewRefusesUnsafeVolume(t *testing.T) {
	for _, name := range []string{"missing marker", "wrong marker", "symlink", "hardlink", "public key file", "mismatched key", "locked", "canceled"} {
		t.Run(name, func(t *testing.T) {
			a, b := roots(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := initialize(ctx, a, b, 8443, noChown); err != nil {
				t.Fatal(err)
			}
			key := filepath.Join(a, "tls.key")
			marker := filepath.Join(a, "initialized.json")
			cert := filepath.Join(a, "tls.crt")
			var err error
			switch name {
			case "missing marker":
				err = os.Remove(marker)
			case "wrong marker":
				err = os.WriteFile(marker, []byte("{}"), 0600)
			case "symlink":
				if err = os.Rename(key, key+".save"); err == nil {
					err = os.Symlink(key+".save", key)
				}
			case "hardlink":
				err = os.Link(cert, cert+".save")
			case "public key file":
				err = os.Chmod(key, 0644)
			case "mismatched key":
				other, db := roots(t)
				if err = initialize(ctx, other, db, 8443, noChown); err == nil {
					err = os.WriteFile(key, readFixture(t, other, "tls.key"), 0600)
				}
			case "locked":
				f, e := os.Open(a)
				if e != nil {
					t.Fatal(e)
				}
				defer f.Close()
				err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			case "canceled":
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			old := readFixture(t, a, "tls.crt")
			if renewTLS(ctx, a, time.Now().UTC()) == nil {
				t.Fatal("renewal authorized")
			}
			if !bytes.Equal(old, readFixture(t, a, "tls.crt")) {
				t.Fatal("certificate changed")
			}
		})
	}
}
