package devcompose

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

// Model the dashboard's startup-only key pair load. No network listener or
// change to the host trust store is needed for either side of the handshake.
func TestRenewTLSReloadHandshake(t *testing.T) {
	a, b := roots(t)
	ctx := context.Background()
	if err := initialize(ctx, a, b, 8443, noChown); err != nil {
		t.Fatal(err)
	}
	load := func() tls.Certificate {
		t.Helper()
		key, err := config.ReadSecret(filepath.Join(a, "tls.key"))
		if err != nil {
			t.Fatal(err)
		}
		defer clear(key)
		pair, err := tls.X509KeyPair(readFixture(t, a, "tls.crt"), key)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	handshake := func(served tls.Certificate, now time.Time) error {
		t.Helper()
		leaf, err := x509.ParseCertificate(served.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		deadline := time.Now().Add(5 * time.Second)
		left.SetDeadline(deadline)
		right.SetDeadline(deadline)
		server := tls.Server(left, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{served}})
		client := tls.Client(right, &tls.Config{RootCAs: roots, ServerName: "localhost", Time: func() time.Time { return now }})
		done := make(chan error, 1)
		go func() { done <- server.Handshake() }()
		err = client.Handshake()
		right.Close()
		serverErr := <-done
		if err != nil {
			return err
		}
		if serverErr != nil {
			t.Fatal(serverErr)
		}
		if !bytes.Equal(client.ConnectionState().PeerCertificates[0].Raw, leaf.Raw) {
			t.Fatal("unexpected served certificate")
		}
		return nil
	}
	loaded := load()
	now := time.Now().UTC()
	if err := handshake(loaded, now); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		now = now.Add(31 * 24 * time.Hour)
		if err := renewTLS(ctx, a, now); err != nil {
			t.Fatal(err)
		}
		// The old process continues serving its in-memory certificate until restart.
		previous, err := x509.ParseCertificate(loaded.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(previous)
		var invalid x509.CertificateInvalidError
		if _, err := previous.Verify(x509.VerifyOptions{Roots: pool, DNSName: "localhost", CurrentTime: now}); !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
			t.Fatalf("expected expired leaf before reload, got %v", err)
		}
		renewed := load()
		if bytes.Equal(loaded.Certificate[0], renewed.Certificate[0]) {
			t.Fatal("leaf did not change")
		}
		if err := handshake(renewed, now); err != nil {
			t.Fatal(err)
		}
		loaded = renewed
	}
}
