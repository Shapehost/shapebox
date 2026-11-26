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
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/metrics/rulecheck"
	"github.com/ccycv/agents-cloud/internal/previewgateway"
	"github.com/ccycv/agents-cloud/internal/previeworigin"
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
	if key == nil {
		var err error
		if _, key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: notAfter.Add(-90 * day), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature}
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
		notAfter  = "agents_cloud_preview_certificate_not_after_timestamp_seconds"
		remaining = "agents_cloud_preview_certificate_remaining_seconds"
		success   = "agents_cloud_preview_certificate_last_reload_success_timestamp_seconds"
		failure   = "agents_cloud_preview_certificate_last_reload_failure_timestamp_seconds"
		failing   = "agents_cloud_preview_certificate_reload_failing"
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
		{"just under 21 days", 21*day - time.Second, false, "AgentsCloudPreviewCertificateExpiring"},
		{"exactly 7 days", 7 * day, false, "AgentsCloudPreviewCertificateExpiring"},
		{"just under 7 days", 7*day - time.Second, false, "AgentsCloudPreviewCertificateExpiring AgentsCloudPreviewCertificateExpiryCritical"},
		{"expired", -day, false, "AgentsCloudPreviewCertificateExpiring AgentsCloudPreviewCertificateExpiryCritical"},
		{"refused reload", 60 * day, true, "AgentsCloudPreviewCertificateReloadFailing"},
	} {
		now := pair.notAfter.Add(-k.left)
		m := clockedMetrics(t, &now)
		m.previewCert.now = func() time.Time { return now }
		if k.bad {
			e.write(t, makePreviewPair(t, nil, now.Add(90*day), "probe.apps.preview.test"))
			c.Reload()
		}
		reportPreviewCertificate(&bytes.Buffer{}, m, c, now)
		if got := strings.Join(alertsFiring(t, rules, exposition(t, m), "AgentsCloudPreviewCertificate"), " "); got != k.want {
			t.Errorf("%s: firing %q, want %q", k.name, got, k.want)
		}
	}
	// Without the gateway nothing fires.
	now := time.Now()
	if got := alertsFiring(t, rules, exposition(t, clockedMetrics(t, &now)), "AgentsCloudPreviewCertificate"); len(got) != 0 {
		t.Fatal("preview alerts fire without the gateway", got)
	}
	n := 0
	for _, r := range rules {
		if strings.HasPrefix(r.Alert, "AgentsCloudPreviewCertificate") {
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
