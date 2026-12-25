//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func customerHandshakeCertificates(t *testing.T) (previeworigin.CustomerCertificates, []byte) {
	t.Helper()
	material, leaf, _ := customerBrowserCertificates(t)
	return material, leaf
}

// P-256 lets Chromium negotiate both test identities over TLS 1.3.
func customerBrowserCertificates(t *testing.T) (previeworigin.CustomerCertificates, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	now := time.Now().UTC()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Preview test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issue := func(serial int64, name string) ([]byte, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), DNSNames: []string{name},
			NotBefore: root.NotBefore, NotAfter: root.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	dashboard, dashboardKey := issue(2, "console.example.com")
	wildcard, key := issue(3, "*.apps.example.org")
	pkcs, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pkcs)
	return previeworigin.CustomerCertificates{
		ReviewedSite: "example.org", Dedicated: true,
		Dashboard: [][]byte{dashboard}, Roots: roots,
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wildcard}),
		KeyPEM:         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs}),
		Start:          now.Add(-time.Second), End: now.Add(time.Minute),
	}, wildcard, dashboardKey
}

func TestCustomerPreviewHandshake(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	admin, err := f.service.Authenticate(ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _ := gatewayMember(t, f, f.project, "owner")
	owner, err := f.service.Authenticate(ctx, ownerToken)
	if err != nil {
		t.Fatal(err)
	}
	const dashboard = "https://console.example.com"
	const origin = "https://apps.example.org:8443"
	policy, err := previeworigin.New(dashboard, origin)
	if err != nil {
		t.Fatal(err)
	}
	host, err := policy.RouteHost(f.project, machine, "handshake")
	if err != nil {
		t.Fatal(err)
	}
	if owner.User.PlatformAdmin || !admin.User.PlatformAdmin || owner.User.ID == admin.User.ID || owner.SessionID == admin.SessionID {
		t.Fatal("expected independent owner and administrator sessions")
	}
	binding, withdraw, bindingID, generation := machines.CustomerHTTPHandoffFixture(t, f.handler.machines, owner, admin, ctx, f.project, dashboard, "https://apps.example.net:8443", origin)
	var last int64
	check := func(action string, actor auth.Principal) {
		t.Helper()
		var count int
		var seq int64
		err := f.db.QueryRowContext(ctx, `SELECT count(*), coalesce(max(seq) FILTER (
 WHERE actor_kind='user' AND actor_id=$3 AND authn_method='session' AND auth_session_id=$4
 AND platform_admin=$5 AND project_id=$6 AND details->'generation'=to_jsonb($7::bigint)), 0)
 FROM audit_events WHERE action=$1 AND target_id=$2 AND outcome='succeeded'`,
			action, bindingID, actor.User.ID, actor.SessionID, actor.User.PlatformAdmin, f.project, generation).Scan(&count, &seq)
		if err != nil || count != 1 || seq <= last {
			t.Fatal("missing or inconsistent customer handoff audit", action, err)
		}
		last = seq
	}
	check("preview.customer.reserve", owner)
	check("preview.customer.issue", admin)
	check("preview.customer.verify", admin)
	material, leaf := customerHandshakeCertificates(t)
	defer clear(material.KeyPEM)
	refuse := func(candidate previeworigin.Policy, certs previeworigin.CustomerCertificates) {
		t.Helper()
		if got, err := binding.TLSConfig(ctx, candidate, certs); err == nil || got != nil || ctx.Err() != nil {
			t.Fatal("unexpected customer TLS publication", err)
		}
	}
	unreviewed := material
	unreviewed.Dedicated = false
	refuse(policy, unreviewed)
	wrongSite := material
	wrongSite.ReviewedSite = "example.net"
	refuse(policy, wrongSite)
	wrongPort, err := previeworigin.New(dashboard, "https://apps.example.org:9443")
	if err != nil {
		t.Fatal(err)
	}
	refuse(wrongPort, material)
	// Later handshakes must use their own context after setup ends.
	setup, finish := context.WithCancel(ctx)
	config, err := binding.TLSConfig(setup, policy, material)
	finish()
	if err != nil || config == nil {
		t.Fatal("customer TLS publication", err)
	}
	cache := tls.NewLRUClientSessionCache(2)
	handshake := func(name string, allow bool) {
		t.Helper()
		check, stop := context.WithTimeout(ctx, 4*time.Second)
		defer stop()
		deadline, _ := check.Deadline()
		sc, cc := net.Pipe()
		defer sc.Close()
		defer cc.Close()
		if err := sc.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := cc.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			server := tls.Server(sc, config)
			err := server.HandshakeContext(check)
			if err == nil {
				_, err = server.Write([]byte{1})
			}
			done <- err
		}()
		client := tls.Client(cc, &tls.Config{ServerName: name, RootCAs: material.Roots, MinVersion: tls.VersionTLS13, ClientSessionCache: cache})
		clientErr := client.HandshakeContext(check)
		var data [1]byte
		if clientErr == nil {
			// Process any post-handshake tickets before inspecting the cache.
			_, clientErr = io.ReadFull(client, data[:])
		}
		cc.Close()
		serverErr := <-done
		if check.Err() != nil {
			t.Fatal("handshake exceeded deadline", check.Err())
		}
		if !allow {
			var alert *net.OpError
			if serverErr == nil || !errors.As(clientErr, &alert) || alert.Op != "remote error" {
				t.Fatalf("expected server refusal for %q, server=%v client=%v", name, serverErr, clientErr)
			}
			return
		}
		if serverErr != nil || clientErr != nil || data[0] != 1 {
			t.Fatalf("handshake for %q, server=%v client=%v", name, serverErr, clientErr)
		}
		state := client.ConnectionState()
		if state.Version != tls.VersionTLS13 || state.DidResume || len(state.VerifiedChains) == 0 || !bytes.Equal(state.VerifiedChains[0][0].Raw, leaf) {
			t.Fatal("expected a full TLS 1.3 handshake with the reviewed wildcard")
		}
		if _, ok := cache.Get(name); ok {
			t.Fatal("unexpected customer session ticket")
		}
	}
	handshake(host, true)
	// The wildcard covers this name, but it lacks a valid route label.
	handshake("invalid.apps.example.org", false)
	handshake(host, true)
	withdraw()
	check("preview.customer.withdraw", admin)
	handshake(host, false)
	refuse(policy, material)
}
