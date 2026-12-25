package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/metrics/rulecheck"
	"github.com/shapehost/shapebox/internal/previewgateway"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// previewPair is one certificate and key as PEM files would hold them.
type previewPair struct {
	certPEM, keyPEM []byte
	der             []byte
	notAfter        time.Time
	public          crypto.PublicKey
}

var serial atomic.Int64

func makePreviewPair(t *testing.T, key ed25519.PrivateKey, notAfter time.Time, names ...string) previewPair {
	t.Helper()
	return makePreviewPairValid(t, key, notAfter.Add(-90*day), notAfter, names...)
}

// makePreviewPairValid is makePreviewPair with an explicit validity period.
func makePreviewPairValid(t *testing.T, key ed25519.PrivateKey, notBefore, notAfter time.Time, names ...string) previewPair {
	t.Helper()
	if key == nil {
		var err error
		if _, key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return previewPair{certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), der: der, notAfter: notAfter.Truncate(time.Second), public: key.Public()}
}

// previewEnv is a preview configuration over temporary files, the policy of
// TestPreviewTLSRequiresRouteWildcardAndProtectedKey, and a dashboard key and certificate.
type previewEnv struct {
	p         config.PreviewConfig
	policy    previeworigin.Policy
	dashboard ed25519.PrivateKey
	// dashboardCert is the dashboard's certificate, with that key.
	dashboardCert *tls.Certificate
	host          string
	now           time.Time
	clock         func() time.Time
	log           *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newPreviewEnv(t *testing.T) *previewEnv {
	t.Helper()
	tmp := t.TempDir()
	e := &previewEnv{p: config.PreviewConfig{BaseOrigin: "https://apps.preview.test", TLSCertFile: filepath.Join(tmp, "cert"), TLSKeyFile: filepath.Join(tmp, "key")}, now: time.Now().Truncate(time.Second), log: &syncBuffer{}}
	e.clock = func() time.Time { return e.now }
	var err error
	if e.policy, err = previeworigin.New("https://console.control.test", e.p.BaseOrigin); err != nil {
		t.Fatal(err)
	}
	if _, e.dashboard, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	d := makePreviewPair(t, e.dashboard, e.now.Add(365*day), "console.control.test")
	e.dashboardCert = &tls.Certificate{Certificate: [][]byte{d.der}, PrivateKey: e.dashboard}
	e.host, _ = e.policy.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "key")
	return e
}

func (e *previewEnv) write(t *testing.T, pair previewPair) {
	t.Helper()
	// Replace, as a renewal tool does, so a reader never sees a torn file.
	for path, data := range map[string][]byte{e.p.TLSCertFile: pair.certPEM, e.p.TLSKeyFile: pair.keyPEM} {
		tmp := path + ".new"
		if err := os.WriteFile(tmp, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *previewEnv) certificates(t *testing.T) *previewgateway.Certificates {
	t.Helper()
	c, err := newPreviewCertificates(e.p, e.policy, e.dashboardCert, e.clock, e.log)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// serve runs a real TLS listener with the preview gateway's configuration.
func (e *previewEnv) serve(t *testing.T, c *previewgateway.Certificates) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl := tls.NewListener(l, previewgateway.TLSConfig(e.policy, c))
	var wg sync.WaitGroup
	t.Cleanup(func() { l.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := tl.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				conn.(*tls.Conn).Handshake()
				conn.Read(make([]byte, 1))
			}()
		}
	}()
	return l.Addr().String()
}

// served completes a real TLS 1.3 handshake and returns the leaf the server
// presented. TLS 1.3 checks the server's CertificateVerify against that
// leaf's key even without chain verification, so a certificate paired with
// another key fails the handshake.
func (e *previewEnv) served(t *testing.T, addr string) ([]byte, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{ServerName: e.host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].Raw, nil
}

func (e *previewEnv) wantServed(t *testing.T, addr string, want previewPair, what string) {
	t.Helper()
	got, err := e.served(t, addr)
	if err != nil {
		t.Fatalf("%s: handshake: %v", what, err)
	}
	if !bytes.Equal(got, want.der) {
		t.Fatalf("%s: served another certificate", what)
	}
}

func (e *previewEnv) wildcard(t *testing.T, days int) previewPair {
	t.Helper()
	return makePreviewPair(t, nil, e.now.Add(time.Duration(days)*day), "*.apps.preview.test")
}

// SEC-74: a renewed pair is served by the next reload without a restart,
// and the status follows it. Unchanged files do nothing.
func TestSEC74ReloadServesRenewedPair(t *testing.T) {
	e := newPreviewEnv(t)
	old := e.wildcard(t, 10)
	e.write(t, old)
	c := e.certificates(t)
	addr := e.serve(t, c)
	e.wantServed(t, addr, old, "startup")
	start := e.now
	if s := c.Status(); !s.NotAfter.Equal(old.notAfter) || !s.LastSuccess.Equal(start) || !s.LastFailure.IsZero() || s.Failing {
		t.Fatalf("startup status %+v", s)
	}
	if changed, err := c.Reload(); changed || err != nil {
		t.Fatal("unchanged files reloaded", changed, err)
	}
	renewed := e.wildcard(t, 90)
	e.write(t, renewed)
	e.now = e.now.Add(time.Hour)
	if changed, err := c.Reload(); !changed || err != nil {
		t.Fatal("renewal not reloaded", changed, err)
	}
	e.wantServed(t, addr, renewed, "after reload")
	if s := c.Status(); !s.NotAfter.Equal(renewed.notAfter) || !s.LastSuccess.Equal(e.now) || !s.LastFailure.IsZero() || s.Failing {
		t.Fatalf("reloaded status %+v", s)
	}
	if !strings.Contains(e.log.String(), "preview TLS certificate "+previewgateway.ShortID(c.Current())+" reloaded") || strings.Contains(e.log.String(), "refused") {
		t.Fatalf("log %q", e.log.String())
	}
	if changed, err := c.Reload(); changed || err != nil {
		t.Fatal("unchanged renewal reloaded again", changed, err)
	}
}

// SEC-74: every startup check also refuses a reload. The old pair stays
// served (checked with a real handshake), the refusal is logged once and
// marked failing, and the same files are refused by a startup load too.
func TestSEC74ReloadRefusedForEveryStartupCheck(t *testing.T) {
	type violation struct {
		name string
		// apply writes the bad files; it may also break file metadata.
		apply func(t *testing.T, e *previewEnv)
		log   string
	}
	write := func(f func(t *testing.T, e *previewEnv) previewPair) func(*testing.T, *previewEnv) {
		return func(t *testing.T, e *previewEnv) { e.write(t, f(t, e)) }
	}
	cases := []violation{
		{"key does not match certificate", write(func(t *testing.T, e *previewEnv) previewPair {
			a, b := e.wildcard(t, 90), e.wildcard(t, 90)
			a.keyPEM = b.keyPEM
			return a
		}), "preview TLS initialization failed"},
		{"garbage certificate", write(func(t *testing.T, e *previewEnv) previewPair {
			a := e.wildcard(t, 90)
			a.certPEM = []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
			return a
		}), "preview TLS initialization failed"},
		{"single probe name", write(func(t *testing.T, e *previewEnv) previewPair {
			return makePreviewPair(t, nil, e.now.Add(90*day), "probe.apps.preview.test")
		}), "preview certificate does not cover route hosts"},
		{"another base", write(func(t *testing.T, e *previewEnv) previewPair {
			return makePreviewPair(t, nil, e.now.Add(90*day), "*.other.preview.test")
		}), "preview certificate does not cover route hosts"},
		{"covers the dashboard host", write(func(t *testing.T, e *previewEnv) previewPair {
			return makePreviewPair(t, nil, e.now.Add(90*day), "*.apps.preview.test", "console.control.test")
		}), "preview certificate also covers the dashboard site"},
		{"covers the dashboard domain", write(func(t *testing.T, e *previewEnv) previewPair {
			return makePreviewPair(t, nil, e.now.Add(90*day), "*.apps.preview.test", "*.control.test")
		}), "preview certificate also covers the dashboard site"},
		{"names a dashboard sibling", write(func(t *testing.T, e *previewEnv) previewPair {
			return makePreviewPair(t, nil, e.now.Add(90*day), "*.apps.preview.test", "other.control.test")
		}), "preview certificate also covers the dashboard site"},
		{"dashboard's key", write(func(t *testing.T, e *previewEnv) previewPair {
			return makePreviewPair(t, e.dashboard, e.now.Add(90*day), "*.apps.preview.test")
		}), "preview TLS key must be separate from the dashboard's"},
		{"key replaced alone", func(t *testing.T, e *previewEnv) {
			tmp := e.p.TLSKeyFile + ".new"
			if err := os.WriteFile(tmp, e.wildcard(t, 90).keyPEM, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tmp, e.p.TLSKeyFile); err != nil {
				t.Fatal(err)
			}
		}, "preview TLS initialization failed"},
		{"key readable by others", func(t *testing.T, e *previewEnv) {
			e.write(t, e.wildcard(t, 90))
			if err := os.Chmod(e.p.TLSKeyFile, 0644); err != nil {
				t.Fatal(err)
			}
		}, "cannot read protected preview TLS key"},
		{"key is a symlink", func(t *testing.T, e *previewEnv) {
			pair := e.wildcard(t, 90)
			e.write(t, pair)
			target := e.p.TLSKeyFile + ".target"
			if err := os.Rename(e.p.TLSKeyFile, target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, e.p.TLSKeyFile); err != nil {
				t.Fatal(err)
			}
		}, "cannot read protected preview TLS key"},
		{"key missing", func(t *testing.T, e *previewEnv) {
			e.write(t, e.wildcard(t, 90))
			os.Remove(e.p.TLSKeyFile)
		}, "cannot read protected preview TLS key"},
		{"certificate missing", func(t *testing.T, e *previewEnv) {
			e.write(t, e.wildcard(t, 90))
			os.Remove(e.p.TLSCertFile)
		}, "cannot read preview TLS certificate"},
		// Review (#708): a FIFO at the certificate path used to block the
		// read, which on reload wedged the loop with reload_failing at 0.
		{"certificate is a FIFO", func(t *testing.T, e *previewEnv) {
			e.write(t, e.wildcard(t, 90))
			os.Remove(e.p.TLSCertFile)
			if err := syscall.Mkfifo(e.p.TLSCertFile, 0600); err != nil {
				t.Fatal(err)
			}
		}, "cannot read preview TLS certificate"},
		{"certificate is a directory", func(t *testing.T, e *previewEnv) {
			e.write(t, e.wildcard(t, 90))
			os.Remove(e.p.TLSCertFile)
			if err := os.Mkdir(e.p.TLSCertFile, 0700); err != nil {
				t.Fatal(err)
			}
		}, "cannot read preview TLS certificate"},
		{"certificate over 64 KiB", write(func(t *testing.T, e *previewEnv) previewPair {
			a := e.wildcard(t, 90)
			a.certPEM = append(a.certPEM, bytes.Repeat([]byte("#"), 65536)...)
			return a
		}), "invalid preview TLS certificate"},
	}
	for _, v := range cases {
		t.Run(v.name, func(t *testing.T) {
			e := newPreviewEnv(t)
			good := e.wildcard(t, 10)
			e.write(t, good)
			c := e.certificates(t)
			addr := e.serve(t, c)
			v.apply(t, e)
			e.now = e.now.Add(time.Hour)
			if changed, err := c.Reload(); changed || err == nil || !strings.Contains(err.Error(), v.log) {
				t.Fatalf("reload: changed %v err %v, want refusal %q", changed, err, v.log)
			}
			e.wantServed(t, addr, good, "after refused reload")
			if s := c.Status(); !s.Failing || !s.LastFailure.Equal(e.now) || !s.NotAfter.Equal(good.notAfter) || s.LastSuccess.Equal(e.now) {
				t.Fatalf("status %+v", s)
			}
			want := "Warning: preview TLS reload refused, still serving " + previewgateway.ShortID(c.Current()) + ": " + v.log
			if log := e.log.String(); strings.Count(log, "reload refused") != 1 || !strings.Contains(log, want) {
				t.Fatalf("log %q, want %q", log, want)
			}
			// Startup refuses the same files.
			if _, err := loadPreviewTLS(e.p, e.policy, e.dashboardCert); err == nil {
				t.Fatal("startup accepts what reload refused")
			}
			// Unchanged bad files: no second log line, still failing, and
			// the failure time is when they were first refused.
			e.now = e.now.Add(time.Minute)
			c.Reload()
			if s := c.Status(); !s.Failing || !s.LastFailure.Equal(e.now.Add(-time.Minute)) || strings.Count(e.log.String(), "reload refused") != 1 {
				t.Fatalf("repeated refusal: %+v %q", c.Status(), e.log.String())
			}
			e.wantServed(t, addr, good, "after repeated refusal")
			// Restoring the served files clears the failure.
			os.Remove(e.p.TLSKeyFile)
			os.Remove(e.p.TLSCertFile)
			e.write(t, good)
			if changed, err := c.Reload(); changed || err != nil || c.Status().Failing {
				t.Fatalf("restored files: changed %v err %v status %+v", changed, err, c.Status())
			}
		})
	}
}

// SEC-74: the dashboard-key check (SEC-08 review) is in the shared check,
// so startup and the reloadable source both refuse it on the key alone.
func TestSEC74StartupRefusesTheDashboardKey(t *testing.T) {
	e := newPreviewEnv(t)
	e.write(t, makePreviewPair(t, e.dashboard, e.now.Add(90*day), "*.apps.preview.test"))
	if _, err := loadPreviewTLS(e.p, e.policy, e.dashboardCert); err == nil || err.Error() != "preview TLS key must be separate from the dashboard's" {
		t.Fatal("dashboard key accepted at startup", err)
	}
	if _, err := newPreviewCertificates(e.p, e.policy, e.dashboardCert, e.clock, e.log); err == nil {
		t.Fatal("dashboard key accepted by the reloadable source")
	}
	if _, err := loadPreviewTLS(e.p, e.policy, nil); err != nil {
		t.Fatal("same pair refused without a dashboard key", err)
	}
}

// SEC-74: handshakes running while the pair is swapped back and forth each
// complete with one whole pair: the presented leaf is one of the two, and
// the TLS 1.3 CertificateVerify proves the key matched it. Run with -race.
func TestSEC74ConcurrentHandshakesDuringSwap(t *testing.T) {
	e := newPreviewEnv(t)
	a, b := e.wildcard(t, 30), e.wildcard(t, 90)
	e.write(t, a)
	c := e.certificates(t)
	addr := e.serve(t, c)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var seenA, seenB, failures atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				got, err := e.served(t, addr)
				switch {
				case err != nil:
					failures.Add(1)
				case bytes.Equal(got, a.der):
					seenA.Add(1)
				case bytes.Equal(got, b.der):
					seenB.Add(1)
				default:
					failures.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 40; i++ {
		next := b
		if i%2 == 1 {
			next = a
		}
		e.write(t, next)
		if changed, err := c.Reload(); !changed || err != nil {
			t.Error("swap", i, changed, err)
		}
		_ = c.Status()
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if failures.Load() != 0 || seenA.Load() == 0 || seenB.Load() == 0 {
		t.Fatalf("handshakes: %d failed, %d saw A, %d saw B", failures.Load(), seenA.Load(), seenB.Load())
	}
}

// SEC-74: the gauges read the served pair at scrape time with an injected
// clock, follow a reload and a refusal, and are NaN without the gateway.
func TestSEC74PreviewCertificateMetrics(t *testing.T) {
	e := newPreviewEnv(t)
	now := e.now
	m := clockedMetrics(t, &now)
	m.previewCert.now = func() time.Time { return now }
	const (
		notAfter  = "shapebox_preview_certificate_not_after_timestamp_seconds"
		remaining = "shapebox_preview_certificate_remaining_seconds"
		success   = "shapebox_preview_certificate_last_reload_success_timestamp_seconds"
		failure   = "shapebox_preview_certificate_last_reload_failure_timestamp_seconds"
		failing   = "shapebox_preview_certificate_reload_failing"
	)
	for _, name := range []string{notAfter, remaining, success, failure, failing} {
		if v := gaugeValue(t, exposition(t, m), name); !math.IsNaN(v) {
			t.Fatalf("%s = %v without the preview gateway, want NaN", name, v)
		}
	}
	old := e.wildcard(t, 20)
	e.write(t, old)
	c := e.certificates(t)
	var out bytes.Buffer
	reportPreviewCertificate(&out, m, c, now)
	v := exposition(t, m)
	if gaugeValue(t, v, notAfter) != float64(old.notAfter.Unix()) || gaugeValue(t, v, remaining) != (20*day).Seconds() || gaugeValue(t, v, success) != float64(e.now.Unix()) || gaugeValue(t, v, failure) != 0 || gaugeValue(t, v, failing) != 0 {
		t.Fatalf("startup values %v", v)
	}
	if !strings.Contains(out.String(), "Warning: preview TLS certificate expires in 20 days") {
		t.Fatalf("startup warning %q", out.String())
	}
	// Remaining follows the clock without a reload.
	now = now.Add(36 * time.Hour)
	if got := gaugeValue(t, exposition(t, m), remaining); got != (20*day - 36*time.Hour).Seconds() {
		t.Fatal("remaining did not follow the clock", got)
	}
	e.now = now
	e.write(t, makePreviewPair(t, nil, e.now.Add(90*day), "*.apps.preview.test", "console.control.test"))
	c.Reload()
	v = exposition(t, m)
	if gaugeValue(t, v, failing) != 1 || gaugeValue(t, v, failure) != float64(now.Unix()) || gaugeValue(t, v, notAfter) != float64(old.notAfter.Unix()) {
		t.Fatalf("refused values %v", v)
	}
	now = now.Add(time.Hour)
	e.now = now
	renewed := e.wildcard(t, 90)
	e.write(t, renewed)
	c.Reload()
	v = exposition(t, m)
	if gaugeValue(t, v, failing) != 0 || gaugeValue(t, v, success) != float64(now.Unix()) || gaugeValue(t, v, notAfter) != float64(renewed.notAfter.Unix()) || gaugeValue(t, v, remaining) != (90*day).Seconds() || gaugeValue(t, v, failure) != float64(now.Add(-time.Hour).Unix()) {
		t.Fatalf("renewed values %v", v)
	}
}

// SEC-74: the rule thresholds, in days, against values the control plane
// really exports.
func TestSEC74PreviewAlertRulesOnExportedValues(t *testing.T) {
	rules, err := rulecheck.ParseFile("../../packaging/prometheus/control-plane-alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	e := newPreviewEnv(t)
	pair := e.wildcard(t, 90)
	e.write(t, pair)
	c := e.certificates(t)
	for _, k := range []struct {
		name string
		left time.Duration
		bad  bool
		want string
	}{
		{"fresh", 90 * day, false, ""},
		{"exactly 21 days", 21 * day, false, ""},
		{"just under 21 days", 21*day - time.Second, false, "ShapeboxPreviewCertificateExpiring"},
		{"exactly 7 days", 7 * day, false, "ShapeboxPreviewCertificateExpiring"},
		{"just under 7 days", 7*day - time.Second, false, "ShapeboxPreviewCertificateExpiring ShapeboxPreviewCertificateExpiryCritical"},
		{"expired", -day, false, "ShapeboxPreviewCertificateExpiring ShapeboxPreviewCertificateExpiryCritical"},
		{"refused reload", 60 * day, true, "ShapeboxPreviewCertificateReloadFailing"},
	} {
		now := pair.notAfter.Add(-k.left)
		m := clockedMetrics(t, &now)
		m.previewCert.now = func() time.Time { return now }
		if k.bad {
			e.write(t, makePreviewPair(t, nil, now.Add(90*day), "probe.apps.preview.test"))
			c.Reload()
		}
		reportPreviewCertificate(&bytes.Buffer{}, m, c, now)
		if got := strings.Join(alertsFiring(t, rules, exposition(t, m), "ShapeboxPreviewCertificate"), " "); got != k.want {
			t.Errorf("%s: firing %q, want %q", k.name, got, k.want)
		}
	}
	// Without the gateway nothing fires.
	now := time.Now()
	if got := alertsFiring(t, rules, exposition(t, clockedMetrics(t, &now)), "ShapeboxPreviewCertificate"); len(got) != 0 {
		t.Fatal("preview alerts fire without the gateway", got)
	}
	n := 0
	for _, r := range rules {
		if strings.HasPrefix(r.Alert, "ShapeboxPreviewCertificate") {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("%d preview certificate rules, want 3", n)
	}
}

// SEC-74: startup warnings at 21 and 7 days and after expiry; none above.
func TestSEC74StartupWarnings(t *testing.T) {
	at := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for _, k := range []struct {
		left time.Duration
		want string
	}{
		{90 * day, ""},
		{21 * day, ""},
		{21*day - time.Second, "expires in 20 days"},
		{7 * day, "expires in 7 days"},
		{7*day - time.Second, "expires in 6 days (not after 2026-12-03T11:59:59Z); every preview stops"},
		{0, "expired at 2026-11-26T12:00:00Z"},
	} {
		got := strings.Join(previewCertWarnings(previewgateway.CertificateStatus{NotAfter: at.Add(k.left)}, at), "\n")
		if (k.want == "") != (got == "") || !strings.Contains(got, k.want) {
			t.Errorf("%v left: %q, want %q", k.left, got, k.want)
		}
	}
	if got := previewCertWarnings(previewgateway.CertificateStatus{}, at); got != nil {
		t.Fatal("warning without a certificate", got)
	}
	var out bytes.Buffer
	reportPreviewCertificate(&out, nil, nil, at)
	if out.Len() != 0 {
		t.Fatal("output without the preview gateway")
	}
}

// SEC-74: run() starts the reload loop for the preview certificate, also in
// historical recovery mode (the second argument is false), at the fixed
// interval. A source guard, because run() needs a whole installation.
func TestSEC74RunStartsPreviewReload(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "run" {
			return true
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 3 {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "startControlPlaneMaintenance" {
				return true
			}
			if b, ok := call.Args[1].(*ast.Ident); !ok || b.Name != "false" {
				return true
			}
			lit, ok := call.Args[2].(*ast.FuncLit)
			if !ok || len(lit.Body.List) != 1 {
				return true
			}
			stmt, ok := lit.Body.List[0].(*ast.ExprStmt)
			if !ok {
				return true
			}
			inner, ok := stmt.X.(*ast.CallExpr)
			if !ok || len(inner.Args) != 2 {
				return true
			}
			sel, ok := inner.Fun.(*ast.SelectorExpr)
			interval, iok := inner.Args[1].(*ast.SelectorExpr)
			if ok && iok && sel.Sel.Name == "Run" && types.ExprString(sel.X) == "previewCerts" && interval.Sel.Name == "CertificateReloadInterval" {
				found++
			}
			return true
		})
		return false
	})
	if found != 1 {
		t.Fatalf("run() starts the preview certificate reload %d times, want 1", found)
	}
}

// Review (#708): a renewal that replaces the certificate and the key one at a
// time, in either order, or a reload that reads the two files at different
// moments of it, sees a mismatched pair. That pair is refused (the key must
// match the certificate), the old pair stays served, and the next reload of
// the finished renewal serves it and clears the failure. The log never
// carries key material.
func TestSEC74TwoStepRenewalNeverServesAMismatchedPair(t *testing.T) {
	for _, keyFirst := range []bool{false, true} {
		e := newPreviewEnv(t)
		old := e.wildcard(t, 10)
		e.write(t, old)
		c := e.certificates(t)
		addr := e.serve(t, c)
		renewed := e.wildcard(t, 90)
		// First step: one file renewed, the other still the old pair's.
		half := previewPair{certPEM: renewed.certPEM, keyPEM: old.keyPEM}
		if keyFirst {
			half = previewPair{certPEM: old.certPEM, keyPEM: renewed.keyPEM}
		}
		e.write(t, half)
		e.now = e.now.Add(time.Minute)
		if changed, err := c.Reload(); changed || err == nil || err.Error() != "preview TLS initialization failed" {
			t.Fatalf("keyFirst=%v: half-written renewal: changed %v err %v", keyFirst, changed, err)
		}
		e.wantServed(t, addr, old, "during the renewal")
		if !c.Status().Failing {
			t.Fatal("half-written renewal not marked failing")
		}
		// Second step: both files are the renewed pair.
		e.write(t, renewed)
		e.now = e.now.Add(time.Minute)
		if changed, err := c.Reload(); !changed || err != nil {
			t.Fatalf("keyFirst=%v: finished renewal: changed %v err %v", keyFirst, changed, err)
		}
		e.wantServed(t, addr, renewed, "after the renewal")
		if s := c.Status(); s.Failing || !s.NotAfter.Equal(renewed.notAfter) {
			t.Fatalf("status after renewal %+v", s)
		}
		log := e.log.String()
		if strings.Count(log, "reload refused") != 1 || strings.Count(log, " reloaded ") != 1 {
			t.Fatalf("log %q", log)
		}
		for _, pair := range []previewPair{old, renewed} {
			body := strings.Join(strings.Split(string(pair.keyPEM), "\n")[1:2], "")
			if strings.Contains(log, "PRIVATE KEY") || strings.Contains(log, body) || strings.Contains(log, body[:16]) {
				t.Fatalf("log carries key material: %q", log)
			}
		}
	}
}

// Review (#708): reloads may overlap (the minute loop and a test or a future
// trigger); Reload serializes them, so the refusal memory and the status
// stay consistent. Run with -race.
func TestSEC74OverlappingReloads(t *testing.T) {
	e := newPreviewEnv(t)
	a, b := e.wildcard(t, 30), e.wildcard(t, 90)
	bad := previewPair{certPEM: b.certPEM, keyPEM: a.keyPEM}
	e.write(t, a)
	c := e.certificates(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				c.Reload()
				_ = c.Status()
			}
		}()
	}
	for _, p := range []previewPair{bad, b, bad, a, b} {
		e.write(t, p)
		time.Sleep(2 * time.Millisecond)
	}
	wg.Wait()
	e.write(t, b)
	c.Reload()
	if !bytes.Equal(c.Current().Certificate[0], b.der) || c.Status().Failing {
		t.Fatalf("after overlapping reloads: status %+v", c.Status())
	}
}

func TestCustomerPublicationMetrics(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	m := clockedMetrics(t, &now)
	m.previewCert.now = func() time.Time { return now }
	const deadline = "shapebox_customer_preview_end_timestamp_seconds"
	const failed = "shapebox_customer_preview_listener_failed"
	const remaining = "shapebox_preview_certificate_remaining_seconds"
	const reload = "shapebox_preview_certificate_reload_failing"
	before := exposition(t, m)
	for _, name := range []string{deadline, failed, remaining, reload} {
		if !math.IsNaN(gaugeValue(t, before, name)) {
			t.Fatal("unexpected disabled series", name)
		}
	}
	s := &customerPublicationStatus{end: now.Add(time.Hour), notAfter: now.Add(24 * time.Hour)}
	m.previewCert.customer.Store(s)
	active := exposition(t, m)
	if gaugeValue(t, active, deadline) != float64(s.end.Unix()) || gaugeValue(t, active, failed) != 0 ||
		gaugeValue(t, active, remaining) != 86400 || !math.IsNaN(gaugeValue(t, active, reload)) {
		t.Fatal("wrong publication or certificate lifetime")
	}
	s.retired.Store(true)
	retired := exposition(t, m)
	if gaugeValue(t, retired, failed) != 0 || !math.IsNaN(gaugeValue(t, retired, remaining)) {
		t.Fatal("withdrawn listener reported failure or a served certificate")
	}
	s.retired.Store(false)
	s.failed.Store(true)
	stopped := exposition(t, m)
	if gaugeValue(t, stopped, failed) != 1 || !math.IsNaN(gaugeValue(t, stopped, remaining)) {
		t.Fatal("failed listener reported a served certificate")
	}
}
