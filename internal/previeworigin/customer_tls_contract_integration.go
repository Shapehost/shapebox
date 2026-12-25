//go:build integration

package previeworigin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// CustomerTLSFixture publishes a single synthetic binding. Each call checks a
// new handshake and an HTTP request on the first successful connection
// against the same snapshot and the caller's current decision.
func CustomerTLSFixture(t *testing.T, project, origin string, generation int64, current func(context.Context, string, string, int64) bool) func(want bool) {
	return customerTLSFixture(t, project, origin, generation, current, nil)
}

// CustomerIdleFixture starts a separate dedicated connection. Call the
// returned assertion after withdrawing the binding in the database.
func CustomerIdleFixture(t *testing.T, project, origin string, generation int64, current func(context.Context, string, string, int64) bool) func() {
	t.Helper()
	var verify func()
	customerTLSFixture(t, project, origin, generation, current, func(server *customerConnection, client *tls.Conn, route customerRoute) {
		verify = monitorFixture(t, server, client, route)
	})(true)
	return verify
}

func customerTLSFixture(t *testing.T, project, origin string, generation int64, current func(context.Context, string, string, int64) bool, idle func(*customerConnection, *tls.Conn, customerRoute)) func(want bool) {
	t.Helper()
	return customerRouteTLSFixture(t, fixtureRoute(project, generation), origin, current, idle)
}

func fixtureRoute(project string, generation int64) customerRoute {
	return customerRoute{project: project, machine: strings.Repeat("b", 32), key: "app", generation: generation, expires: time.Now().UTC().Truncate(time.Second).Add(time.Minute)}
}

func customerRouteTLSFixture(t *testing.T, route customerRoute, origin string, current func(context.Context, string, string, int64) bool, idle func(*customerConnection, *tls.Conn, customerRoute)) func(want bool) {
	t.Helper()
	project, generation := route.project, route.generation
	const base = "https://apps.example.org"
	sites, err := reviewCustomerSites("https://example.com", []customerBase{{project, origin}},
		map[string]customerReview{project: {base, "example.org", true, true}})
	if err != nil {
		t.Fatal(err)
	}
	// Fix certificate time so only binding status can change between calls.
	now := time.Now().UTC().Truncate(time.Second)
	key := func() ed25519.PrivateKey {
		t.Helper()
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	signer := key()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Integration fixture CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issue := func(serial int64, name string, k ed25519.PrivateKey) []byte {
		t.Helper()
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), DNSNames: []string{name},
			NotBefore: root.NotBefore, NotAfter: root.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, root, k.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	dashboard := issue(2, "example.com", key())
	customer := key()
	leaf := issue(3, "*.apps.example.org", customer)
	private, err := x509.MarshalPKCS8PrivateKey(customer)
	if err != nil {
		t.Fatal(err)
	}
	pairs := map[string]customerKeyPair{project: {
		generation: generation,
		certPEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		keyPEM:     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
	}}
	listener := &customerTLS{now: func() time.Time { return now }, current: current}
	if err := listener.publish(t.Context(), 1, sites, [][]byte{dashboard}, pairs, roots, roots, now, now.Add(5*time.Minute)); err != nil {
		t.Fatal("publish fixture", err)
	}
	host, err := sites.byProject[project].RouteHost(project, route.machine, route.key)
	if err != nil {
		t.Fatal(err)
	}
	route.authority = host
	clientConfig := &tls.Config{ServerName: host, RootCAs: roots, Time: listener.now, MinVersion: tls.VersionTLS13}
	var request func(bool)
	return func(want bool) {
		t.Helper()
		if request != nil {
			request(want)
		}
		sc, cc := net.Pipe()
		keep := false
		closePair := func() { sc.Close(); cc.Close() }
		defer func() {
			if !keep {
				closePair()
			}
		}()
		server, err := listener.accept(sc)
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		if err := sc.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := cc.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		handshake, cancel := context.WithDeadline(t.Context(), deadline)
		defer cancel()
		go func() { done <- server.conn.HandshakeContext(handshake) }()
		client := tls.Client(cc, clientConfig)
		clientErr := client.HandshakeContext(handshake)
		var serverErr error
		select {
		case serverErr = <-done:
		case <-time.After(time.Until(deadline)):
			t.Fatal("server handshake timed out")
		}
		if !want {
			var alert *net.OpError
			if !errors.Is(serverErr, ErrInvalid) || !errors.As(clientErr, &alert) || alert.Op != "remote error" {
				t.Fatalf("expected binding refusal, server=%v client=%v", serverErr, clientErr)
			}
			return
		}
		if clientErr != nil || serverErr != nil {
			t.Fatalf("expected verified handshake, server=%v client=%v", serverErr, clientErr)
		}
		state := client.ConnectionState()
		if state.DidResume || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, leaf) {
			t.Fatal("expected full handshake with the verified fixture leaf")
		}

		if idle != nil {
			t.Cleanup(closePair)
			keep = true
			idle(server, client, route)
			return
		}
		if request == nil {
			t.Cleanup(closePair)
			keep = true
			reader := bufio.NewReader(server.conn)
			request = func(allow bool) {
				t.Helper()
				deadline := time.Now().Add(5 * time.Second)
				if sc.SetDeadline(deadline) != nil || cc.SetDeadline(deadline) != nil {
					t.Fatal("request deadline")
				}
				req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
				if err != nil {
					t.Fatal(err)
				}
				written := make(chan error, 1)
				go func() { written <- req.Write(client) }()
				got, err := http.ReadRequest(reader)
				if err != nil {
					t.Fatal(err)
				}
				got.Body.Close()
				if err := <-written; err != nil {
					t.Fatal(err)
				}
				if got.Host != host || got.Proto != "HTTP/1.1" || got.Close {
					t.Fatal("unexpected preview request")
				}
				requestCtx, stop := context.WithDeadline(t.Context(), deadline)
				defer stop()
				err = server.checkRoute(requestCtx, project, route.machine, route.key, generation, got.Host)
				if (err == nil) != allow {
					t.Fatalf("existing connection: want allowed=%v, got %v", allow, err)
				}
			}
			request(true)
		}
	}
}

func monitorFixture(t *testing.T, server *customerConnection, client *tls.Conn, route customerRoute) func() {
	t.Helper()
	// No further handshakes or requests share this fixture's listener.
	attachment, cancel := context.WithCancel(t.Context())
	check := server.listener.current
	accepted, denied := make(chan struct{}, 1), make(chan struct{}, 1)
	server.listener.current = func(ctx context.Context, p, o string, g int64) bool {
		ok := check(ctx, p, o, g)
		// A late database result after timer cancellation is not evidence
		// of a live connection observing the proof decision.
		if ctx.Err() != nil || attachment.Err() != nil {
			return false
		}
		ch := denied
		if ok {
			ch = accepted
		}
		select {
		case ch <- struct{}{}:
		default:
		}
		return ok
	}
	parent, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.monitorIdle(parent, route, func(context.Context) bool { return true }, cancel)
	}()
	t.Cleanup(func() {
		stop()
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("idle monitor failed to join")
		}
	})
	select {
	case <-accepted:
	case <-done:
		t.Fatal("idle proof refused before withdrawal")
	case <-time.After(2 * time.Second):
		t.Fatal("no initial idle proof")
	}
	return func() {
		t.Helper()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("idle connection survived withdrawal")
		}
		select {
		case <-denied:
		default:
			t.Fatal("idle connection closed without proof refusal")
		}
		if attachment.Err() == nil {
			t.Fatal("withdrawal left attachment active")
		}
		if n, err := client.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("idle client read %d bytes, error %v", n, err)
		}
	}
}
