package previeworigin

import (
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
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCustomerTLSHandshakes(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	bases := []customerBase{{a, "https://preview.example.net"}, {b, "https://apps.example.org:8443"}}
	sites, err := reviewCustomerSites("https://example.com:9443", bases, map[string]customerReview{
		a: {bases[0].origin, "example.net", true, true},
		b: {bases[1].origin, "example.org", true, true},
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(4 * time.Hour)
	// Keep client trust valid on both sides of the listener's shorter window.
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture CA"},
		NotBefore: start.Add(-time.Hour), NotAfter: end.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issue := func(name string, serial, generation int64) (customerKeyPair, []byte) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{name}, NotBefore: root.NotBefore, NotAfter: root.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, root, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return customerKeyPair{generation: generation, certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
			keyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})}, cert
	}
	_, dashboard := issue("example.com", 2, 0)
	first, firstDER := issue("*.preview.example.net", 3, 11)
	second, secondDER := issue("*.apps.example.org", 4, 22)
	now := start
	withdrawn := false
	var pause atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	listener := &customerTLS{now: func() time.Time { return now }, current: func(ctx context.Context, project, origin string, generation int64) bool {
		if pause.CompareAndSwap(true, false) {
			close(entered)
			select {
			case <-release:
			case <-time.After(5 * time.Second):
				t.Error("review did not resume")
				return false
			}
		}
		return (project == a && origin == bases[0].origin && generation == 11 && !withdrawn) ||
			(project == b && origin == bases[1].origin && generation == 22)
	}}
	config := listener.config()
	cache := tls.NewLRUClientSessionCache(8)
	handshake := func(name string, want []byte) {
		t.Helper()
		sc, cc := net.Pipe()
		defer sc.Close()
		defer cc.Close()
		deadline := time.Now().Add(5 * time.Second)
		if err := sc.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := cc.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			server := tls.Server(sc, config)
			err := server.Handshake()
			if err == nil {
				// Read application data on the client to process any TLS 1.3 ticket.
				_, err = server.Write([]byte{1})
			}
			done <- err
		}()
		client := tls.Client(cc, &tls.Config{ServerName: name, RootCAs: roots, Time: listener.now,
			MinVersion: tls.VersionTLS13, ClientSessionCache: cache})
		clientErr := client.Handshake()
		if clientErr == nil {
			var buf [1]byte
			_, clientErr = io.ReadFull(client, buf[:])
		}
		var serverErr error
		select {
		case serverErr = <-done:
		case <-time.After(time.Until(deadline)):
			t.Fatalf("%q: server timed out", name)
		}
		if want == nil {
			// A client hostname mismatch or deadline is not a server rejection.
			var alert *net.OpError
			if serverErr == nil || !errors.As(clientErr, &alert) || alert.Op != "remote error" {
				t.Fatalf("%q: expected server refusal, server=%v client=%v", name, serverErr, clientErr)
			}
			return
		}
		if clientErr != nil || serverErr != nil {
			t.Fatalf("%q: server=%v client=%v", name, serverErr, clientErr)
		}
		state := client.ConnectionState()
		if state.DidResume || len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, want) {
			t.Fatalf("%q: expected a full handshake with the selected leaf", name)
		}
		if _, ok := cache.Get(name); ok {
			t.Fatalf("%q: listener issued a resumption ticket", name)
		}
	}
	hostA, hostB := a+".preview.example.net", b+".apps.example.org"
	publish := func(revision uint64, x, y customerKeyPair) error {
		return listener.publish(t.Context(), revision, sites, [][]byte{dashboard}, map[string]customerKeyPair{a: x, b: y}, roots, roots, start, end)
	}
	handshake(hostA, nil)
	if err := publish(1, first, second); err != nil {
		t.Fatal(err)
	}
	t.Run("cancel_during_binding_check", func(t *testing.T) {
		original := listener.current
		defer func() { listener.current = original }()
		before := listener.active.Load()
		for _, stage := range []string{"publication", "selection"} {
			ctx, cancel := context.WithCancel(t.Context())
			listener.current = func(check context.Context, _, _ string, _ int64) bool {
				cancel()
				if check.Err() == nil {
					t.Fatalf("%s ignored caller cancellation", stage)
				}
				return true
			}
			if stage == "publication" {
				err := listener.publish(ctx, 2, sites, [][]byte{dashboard}, map[string]customerKeyPair{a: first, b: second}, roots, roots, start, end)
				if err == nil || listener.active.Load() != before {
					t.Fatal("cancelled publication replaced the snapshot")
				}
			} else if selected, err := listener.selectConfig(ctx, hostA); selected != nil || err == nil {
				t.Fatal("cancelled selection returned a TLS configuration")
			}
			if ctx.Err() == nil {
				cancel()
				t.Fatalf("%s skipped binding check", stage)
			}
			cancel()
		}
	})
	now = start.Add(-time.Nanosecond)
	handshake(hostA, nil)
	now = start
	// Go omits the SNI extension for an IP literal.
	for _, name := range []string{"127.0.0.1", "example.com", "preview.example.net", "short.preview.example.net", "extra." + hostA, a + ".other.example.net"} {
		handshake(name, nil)
	}
	handshake(hostA, firstDER)
	handshake(hostA, firstDER)
	handshake(hostB, secondDER)
	renewed, renewedDER := issue("*.preview.example.net", 5, 11)
	mismatch := second
	mismatch.keyPEM = first.keyPEM
	if err := publish(2, renewed, mismatch); err == nil {
		t.Fatal("accepted mismatched key")
	}
	handshake(hostA, firstDER)
	handshake(hostB, secondDER)
	hello := &tls.ClientHelloInfo{ServerName: hostA}
	selected, err := listener.selectConfig(t.Context(), hello.ServerName)
	if err != nil {
		t.Fatal(err)
	}
	state := tls.ConnectionState{ServerName: hostA}
	if _, err := selected.GetCertificate(hello); err != nil || selected.VerifyConnection(state) != nil {
		t.Fatal("valid selection refused")
	}
	if selected.VerifyConnection(tls.ConnectionState{ServerName: hostB}) == nil || selected.VerifyConnection(tls.ConnectionState{ServerName: hostA, DidResume: true}) == nil {
		t.Fatal("wrong or resumed selection accepted")
	}
	if err := publish(3, renewed, second); err != nil {
		t.Fatal(err)
	}
	if cert, err := selected.GetCertificate(hello); cert != nil || err == nil || selected.VerifyConnection(state) == nil {
		t.Fatal("superseded selection survived renewal")
	}
	for _, revision := range []uint64{3, 1} {
		if err := publish(revision, first, second); err == nil {
			t.Fatalf("accepted stale revision %d", revision)
		}
	}
	handshake(hostA, renewedDER)
	handshake(hostB, secondDER)
	// Pause after validating the old candidate. A faster renewal must win
	// even when the paused publication later finishes successfully checking it.
	pause.Store(true)
	result := make(chan error, 1)
	go func() { result <- publish(4, first, second) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("candidate never reached review")
	}
	err = publish(5, renewed, second)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("late publication replaced newer snapshot")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("late publication stalled")
	}
	handshake(hostA, renewedDER)
	// Keep two connections open across withdrawal and a new publication.
	openTracked := func(project string, generation int64, port string, rotate bool, track func(net.Conn) net.Conn) (*customerConnection, *tls.Conn, string) {
		t.Helper()
		host, err := sites.byProject[project].RouteHost(project, a, "app")
		if err != nil {
			t.Fatal(err)
		}
		sc, cc := net.Pipe()
		if track != nil {
			sc = track(sc)
		}
		t.Cleanup(func() { sc.Close(); cc.Close() })
		deadline := time.Now().Add(5 * time.Second)
		if sc.SetDeadline(deadline) != nil || cc.SetDeadline(deadline) != nil {
			t.Fatal("deadline")
		}
		c, err := listener.accept(sc)
		if err != nil {
			t.Fatal(err)
		}
		authority := host + port
		if c.checkRoute(t.Context(), project, a, "app", generation, authority) == nil {
			t.Fatal("accepted before handshake")
		}
		if rotate {
			if err := publish(7, renewed, second); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() { done <- c.conn.Handshake() }()
		client := tls.Client(cc, &tls.Config{ServerName: host, RootCAs: roots, Time: listener.now})
		clientErr := client.Handshake()
		if serverErr := <-done; clientErr != nil || serverErr != nil {
			t.Fatalf("handshake %v %v", clientErr, serverErr)
		}
		if err := c.checkRoute(t.Context(), project, a, "app", generation, authority); (err != nil) != rotate {
			t.Fatalf("rotation=%v route error=%v", rotate, err)
		}
		return c, client, authority
	}
	open := func(project string, generation int64, port string, rotate bool) (*customerConnection, *tls.Conn, string) {
		return openTracked(project, generation, port, rotate, nil)
	}
	testCustomerDuplex(t, start, a, func(track func(net.Conn) net.Conn) (*customerConnection, *tls.Conn, string) {
		return openTracked(a, 11, "", false, track)
	})
	testCustomerBatch(t, start, a, func() (*customerConnection, *tls.Conn, string) { return open(a, 11, "", false) })
	openIdle := func() (*customerConnection, string) {
		c, _, authority := open(a, 11, "", false)
		return c, authority
	}
	testCustomerIdle(t, start, a, openIdle)
	testCustomerDeadline(t, start, a, openIdle)
	left, _, leftHost := open(a, 11, "", false)
	for _, stage := range []string{"selection", "certificate", "verification", "request"} {
		t.Run("cancel_after_binding_"+stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			armed := stage == "selection" || stage == "request"
			verified := false
			// Cancel during the validity check after a successful proof lookup.
			local := &customerTLS{
				current: func(ctx context.Context, project, origin string, generation int64) bool {
					verified = listener.current(ctx, project, origin, generation)
					return verified
				},
				now: func() time.Time {
					if armed && verified {
						cancel()
					}
					return listener.now()
				},
			}
			local.active.Store(listener.active.Load())
			switch stage {
			case "selection":
				if cfg, err := local.selectConfig(ctx, leftHost); cfg != nil || err != ErrInvalid {
					t.Fatal("returned TLS configuration after cancellation")
				}
			case "certificate", "verification":
				cfg, err := local.selectConfig(ctx, leftHost)
				if err != nil || cfg == nil || !verified || ctx.Err() != nil {
					t.Fatal("expected live TLS selection", err)
				}
				// Require a new successful lookup in the callback itself.
				verified, armed = false, true
				if stage == "certificate" {
					cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: leftHost})
					if cert != nil || err != ErrInvalid {
						t.Fatal("returned certificate after cancellation")
					}
				} else if err := cfg.VerifyConnection(tls.ConnectionState{ServerName: leftHost}); err != ErrInvalid {
					t.Fatal("verified connection after cancellation")
				}
			case "request":
				c := customerConnection{listener: local, conn: left.conn, revision: left.revision}
				if err := c.checkRoute(ctx, a, a, "app", 11, leftHost); err != ErrInvalid {
					t.Fatal("accepted request after cancellation")
				}
			}
			if !verified || ctx.Err() != context.Canceled {
				t.Fatal("did not reach cancellation after proof lookup")
			}
		})
	}
	right, _, rightHost := open(b, 22, ":8443", false)
	for _, err := range []error{
		left.checkRoute(t.Context(), b, a, "app", 22, rightHost),
		left.checkRoute(t.Context(), a, b, "app", 11, leftHost),
		left.checkRoute(t.Context(), a, a, "other", 11, leftHost),
		left.checkRoute(t.Context(), a, a, "app", 12, leftHost),
		left.checkRoute(t.Context(), a, a, "app", 11, leftHost+":443"),
		right.checkRoute(t.Context(), b, a, "app", 22, strings.TrimSuffix(rightHost, ":8443")),
	} {
		if err == nil {
			t.Fatal("accepted mismatched request")
		}
	}
	// Withdraw just this binding after selection, without publishing new keys.
	pending, err := listener.selectConfig(t.Context(), hostA)
	if err != nil {
		t.Fatal(err)
	}
	if cert, err := pending.GetCertificate(hello); err != nil || cert == nil || pending.VerifyConnection(state) != nil {
		t.Fatal("current binding refused before withdrawal")
	}
	withdrawn = true
	if cert, err := pending.GetCertificate(hello); cert != nil || err == nil {
		t.Fatal("withdrawn binding returned a certificate")
	}
	if pending.VerifyConnection(state) == nil {
		t.Fatal("selected handshake survived withdrawal")
	}
	if left.checkRoute(t.Context(), a, a, "app", 11, leftHost) == nil || right.checkRoute(t.Context(), b, a, "app", 22, rightHost) != nil {
		t.Fatal("withdrawal scope")
	}
	if err := publish(6, first, second); err == nil {
		t.Fatal("withdrawn project published")
	}
	handshake(hostA, nil)
	handshake(hostB, secondDER)
	withdrawn = false
	if err := publish(6, renewed, second); err != nil {
		t.Fatal(err)
	}
	if right.checkRoute(t.Context(), b, a, "app", 22, rightHost) == nil {
		t.Fatal("old connection survived publication")
	}
	open(b, 22, ":8443", true)
	right, _, rightHost = open(b, 22, ":8443", false)
	current := listener.current
	listener.current = func(ctx context.Context, project, origin string, generation int64) bool {
		listener.current = current
		if err := publish(8, renewed, second); err != nil {
			t.Fatal(err)
		}
		return current(ctx, project, origin, generation)
	}
	if right.checkRoute(t.Context(), b, a, "app", 22, rightHost) == nil {
		t.Fatal("publication changed during review")
	}
	right, _, rightHost = open(b, 22, ":8443", false)
	now = end
	if right.checkRoute(t.Context(), b, a, "app", 22, rightHost) == nil {
		t.Fatal("expired connection accepted")
	}
	handshake(hostB, nil)
}
