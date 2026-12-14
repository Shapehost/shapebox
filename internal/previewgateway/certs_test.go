package previewgateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// fakeFiles stands in for the preview certificate and key files; the check
// maps file contents to certificates and can be held mid-validation.
type fakeFiles struct {
	mu      sync.Mutex
	cert    string
	readErr error
	certs   map[string]tls.Certificate
	hold    chan struct{}
	entered chan struct{}
	checks  int
}

func (f *fakeFiles) read() ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return nil, nil, f.readErr
	}
	return []byte(f.cert), []byte("key-" + f.cert), nil
}

func (f *fakeFiles) check(certPEM, keyPEM []byte) (tls.Certificate, error) {
	f.mu.Lock()
	f.checks++
	hold, entered := f.hold, f.entered
	c, ok := f.certs[string(certPEM)]
	f.mu.Unlock()
	if hold != nil {
		entered <- struct{}{}
		<-hold
	}
	if !ok || string(keyPEM) != "key-"+string(certPEM) {
		return tls.Certificate{}, errors.New("refused by check")
	}
	return c, nil
}

func (f *fakeFiles) set(cert string) {
	f.mu.Lock()
	f.cert, f.readErr = cert, nil
	f.mu.Unlock()
}

func newFake(t *testing.T) (*fakeFiles, tls.Certificate, tls.Certificate) {
	a, b := previewCertificate(t, "*.preview.test"), previewCertificate(t, "*.preview.test")
	return &fakeFiles{cert: "a", certs: map[string]tls.Certificate{"a": a, "b": b}}, a, b
}

func sameCert(x *tls.Certificate, y tls.Certificate) bool {
	return x != nil && len(x.Certificate) == 1 && bytes.Equal(x.Certificate[0], y.Certificate[0])
}

// SEC-74: the replacement is published only after the check returned; while
// it runs every handshake still gets the old pair, and a refused check never
// publishes anything.
func TestSEC74PublishedOnlyAfterCheck(t *testing.T) {
	f, a, b := newFake(t)
	var log bytes.Buffer
	// The fake certificates are valid for an hour around the real time,
	// and a reload refuses one outside its validity period.
	now := time.Now()
	c, err := NewCertificates(f.read, f.check, func() time.Time { return now }, &log)
	if err != nil {
		t.Fatal(err)
	}
	if !sameCert(c.Current(), a) {
		t.Fatal("initial pair not served")
	}
	initial := c.Status()
	f.set("b")
	hold, entered := make(chan struct{}), make(chan struct{}, 1)
	f.mu.Lock()
	f.hold, f.entered = hold, entered
	f.mu.Unlock()
	done := make(chan bool)
	go func() { changed, _ := c.Reload(); done <- changed }()
	<-entered
	f.mu.Lock()
	f.hold, f.entered = nil, nil
	f.mu.Unlock()
	if !sameCert(c.Current(), a) || c.Status() != initial {
		t.Fatal("replacement visible before its check returned")
	}
	close(hold)
	if !<-done || !sameCert(c.Current(), b) {
		t.Fatal("checked replacement not served")
	}
	// A refused check publishes nothing.
	f.set("c")
	if changed, err := c.Reload(); changed || err == nil || !sameCert(c.Current(), b) || !c.Status().Failing {
		t.Fatal("refused pair published", changed, err)
	}
	if !strings.Contains(log.String(), "reload refused, still serving "+ShortID(c.Current())+": refused by check") {
		t.Fatalf("log %q", log.String())
	}
	// The same refused files are not checked again.
	n := f.checks
	c.Reload()
	if f.checks != n {
		t.Fatal("unchanged refused files checked again")
	}
}

// SEC-74: a read error keeps the pair and is reported once; the startup load
// refuses on any error; Run stops with its context.
func TestSEC74ReadErrorsAndRun(t *testing.T) {
	f, a, b := newFake(t)
	var log bytes.Buffer
	c, err := NewCertificates(f.read, f.check, time.Now, &log)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.readErr = errors.New("cannot read protected preview TLS key")
	f.mu.Unlock()
	for i := 0; i < 3; i++ {
		if changed, err := c.Reload(); changed || err == nil {
			t.Fatal("read error reloaded")
		}
	}
	if strings.Count(log.String(), "reload refused") != 1 || !sameCert(c.Current(), a) || !c.Status().Failing {
		t.Fatalf("read error handling: %q %+v", log.String(), c.Status())
	}
	// Restored files clear the failure without a reload.
	f.set("a")
	if changed, err := c.Reload(); changed || err != nil || c.Status().Failing {
		t.Fatal("restored files", changed, err, c.Status())
	}
	f.set("b")
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { c.Run(ctx, time.Millisecond); close(stopped) }()
	deadline := time.Now().Add(10 * time.Second)
	for !sameCert(c.Current(), b) {
		if time.Now().After(deadline) {
			t.Fatal("Run did not reload")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-stopped

	for _, bad := range []*fakeFiles{{cert: "c", certs: f.certs}, {readErr: errors.New("x"), certs: f.certs}} {
		if _, err := NewCertificates(bad.read, bad.check, time.Now, &log); err == nil {
			t.Fatal("startup accepted a refused pair")
		}
	}
	if _, err := NewCertificates(nil, f.check, time.Now, &log); err == nil {
		t.Fatal("startup without a reader")
	}
	if CertificateReloadInterval != time.Minute {
		t.Fatal("reload interval changed", CertificateReloadInterval)
	}
}

// SEC-74: a static source serves its one certificate and never reloads.
func TestSEC74StaticCertificate(t *testing.T) {
	a := previewCertificate(t, "*.preview.test")
	c := StaticCertificate(a)
	if changed, err := c.Reload(); changed || err != nil || !sameCert(c.Current(), a) || c.Status().NotAfter.IsZero() {
		t.Fatal("static source", changed, err, c.Status())
	}
}

// The on-disk checks can straddle the expiry boundary. The decision to
// publish must use the clock after validation, including at exact expiry.
func TestReloadExpiresDuringValidation(t *testing.T) {
	files, a, b := newFake(t)
	leaf, err := leafOf(&b)
	if err != nil {
		t.Fatal(err)
	}
	now := leaf.NotAfter.Add(-time.Second)
	var log bytes.Buffer
	certs, err := NewCertificates(files.read, func(cert, key []byte) (tls.Certificate, error) {
		pair, err := files.check(cert, key)
		if string(cert) == "b" {
			now = leaf.NotAfter
		}
		return pair, err
	}, func() time.Time { return now }, &log)
	if err != nil {
		t.Fatal(err)
	}
	initial := certs.Status()
	files.set("b")
	if changed, err := certs.Reload(); changed || err == nil || !sameCert(certs.Current(), a) {
		t.Fatal("published renewal that expired during validation", changed, err)
	}
	status := certs.Status()
	if !status.Failing || !status.LastFailure.Equal(now) || status.LastSuccess != initial.LastSuccess || status.NotAfter != initial.NotAfter {
		t.Fatal("unexpected refusal status", status)
	}
}

// Trust only the synthetic wildcard served at each step. A fresh client
// verifies both the route hostname and the exact replacement certificate.
func TestReloadVerifiedRouteHandshake(t *testing.T) {
	policy, err := previeworigin.New("https://control.test", "https://preview.test")
	if err != nil {
		t.Fatal(err)
	}
	host, err := policy.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "key")
	if err != nil {
		t.Fatal(err)
	}
	files, a, b := newFake(t)
	var log bytes.Buffer
	certs, err := NewCertificates(files.read, files.check, time.Now, &log)
	if err != nil {
		t.Fatal(err)
	}
	server := TLSConfig(policy, certs)
	verify := func(expected tls.Certificate) {
		t.Helper()
		leaf, err := leafOf(&expected)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		state, err := resume(t, server, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13})
		if err != nil || state.DidResume || len(state.VerifiedChains) == 0 || !state.PeerCertificates[0].Equal(leaf) {
			t.Fatal("fresh verified handshake failed", err)
		}
	}
	verify(a)
	files.set("invalid")
	if changed, err := certs.Reload(); changed || err == nil {
		t.Fatal("bad pair accepted")
	}
	verify(a)
	files.set("b")
	if changed, err := certs.Reload(); !changed || err != nil {
		t.Fatal("renewal refused", err)
	}
	verify(b)
}
