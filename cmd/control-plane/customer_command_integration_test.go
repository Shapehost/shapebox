//go:build integration && unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	prom "github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

func TestCustomerCommand(t *testing.T) {
	if len(flag.Args()) == 6 && os.Getenv("SHAPEBOX_CUSTOMER_COMMAND_CHILD") == "1" {
		os.Args = append([]string{"control-plane"}, flag.Args()...)
		flag.CommandLine = flag.NewFlagSet("control-plane", flag.ContinueOnError)
		err := run()
		if os.Getenv("SHAPEBOX_EXPECT_CUSTOMER_REFUSAL") == "1" {
			if err != errCustomerStartup {
				t.Fatal("expected customer startup refusal")
			}
			fmt.Println("withdrawn review refused")
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	f := rolesplittest.New(t)
	if f.OwnerURL == "" {
		t.Skip("requires disposable postgres URL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(migrations.Apply(ctx, f.Owner))
	service := auth.NewService(f.Owner)
	token, err := auth.GenerateToken()
	must(err)
	must(service.IssueBootstrap(ctx, token, time.Minute))
	login, err := service.RedeemBootstrap(ctx, token, "owner@example.test", "test customer publication password", "Owner")
	must(err)
	principal, err := service.Authenticate(ctx, login.SessionToken)
	must(err)
	projects, err := service.Projects(ctx, login.SessionToken)
	must(err)
	const dashboard = "https://console.example.com"
	const origin = "https://apps.example.org"
	inputs, withdraw := machines.CustomerReplicaFixture(t, machines.NewStore(f.Owner), principal, ctx, projects[0].ID, dashboard, "", origin, false)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		must(os.WriteFile(path, b, 0600))
		return path
	}
	now := time.Now().UTC()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	must(err)
	root, err := x509.ParseCertificate(der)
	must(err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	customerPub, customerKey, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	customerDER, err := x509.CreateCertificate(rand.Reader, ca, ca, customerPub, customerKey)
	must(err)
	customerRoot, err := x509.ParseCertificate(customerDER)
	must(err)
	customerRoots := x509.NewCertPool()
	customerRoots.AddCert(customerRoot)
	issue := func(n int64, host string, expiry time.Time, issuer *x509.Certificate, signer ed25519.PrivateKey) (string, string) {
		t.Helper()
		public, private, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		cert := &x509.Certificate{SerialNumber: big.NewInt(n), DNSNames: []string{host}, NotBefore: ca.NotBefore, NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		leaf, e := x509.CreateCertificate(rand.Reader, cert, issuer, public, signer)
		must(e)
		raw, e := x509.MarshalPKCS8PrivateKey(private)
		must(e)
		return write(fmt.Sprintf("cert%d", n), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})), write(fmt.Sprintf("key%d", n), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
	}
	reserve := func() net.Listener {
		t.Helper()
		l, e := net.Listen("tcp", "127.0.0.1:0")
		must(e)
		t.Cleanup(func() { l.Close() })
		return l
	}
	dash, preview, metrics := reserve(), reserve(), reserve()
	node := newStartupCA(t)
	signing, err := executiongrant.GenerateKey()
	must(err)
	cfg := config.Config{Listen: dash.Addr().String(), ExternalOrigin: dashboard, DatabaseURLFile: write("db", []byte(f.OwnerURL)), NodeCACertFile: write("ca", node.pem), NodeCAKeyFile: write("node", node.key), ExecutionSigningKeyFile: write("sign", signing), Metrics: &config.MetricsConfig{Listen: metrics.Addr().String()}}
	cfg.TLSCertFile, cfg.TLSKeyFile = issue(2, "console.example.com", ca.NotAfter, root, key)
	review := customerReview{Version: 1, Dashboard: dashboard, Preview: config.PreviewConfig{Listen: preview.Addr().String(), BaseOrigin: origin},
		Installation: fmt.Sprintf("%x", inputs.Scope.Installation), Project: inputs.Scope.Project, Binding: inputs.Scope.Binding, Generation: inputs.Scope.Generation,
		Assignment: inputs.Path, AssignmentSHA256: fmt.Sprintf("%x", inputs.Pin), OperatorSocket: inputs.Socket, OperatorKey: fmt.Sprintf("%x", inputs.Key), MinimumInvalidThrough: inputs.Floor,
		ReviewedSite: "example.org", Dedicated: true, RootDER: der, Start: now.Add(-time.Second), End: now.Add(30 * time.Second)}
	initialExpiry := now.Add(30 * time.Minute)
	review.Preview.TLSCertFile, review.Preview.TLSKeyFile = issue(3, "*.apps.example.org", initialExpiry, root, key)
	// Force an accept failure below the TLS wrapper, without cancelling
	// the relay or altering the publication deadline.
	rawReview, err := json.Marshal(review)
	must(err)
	loaded, err := loadCustomerReview(cfg, write("failure-review", rawReview), fmt.Sprintf("%x", sha256.Sum256(rawReview)))
	must(err)
	store := machines.NewStore(f.Owner)
	handler, err := httpapi.NewWithMachines(service, cfg, nil, store)
	must(err)
	pair, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	must(err)
	monitor, err := newControlPlaneMetrics()
	must(err)
	publication, err := loaded.prepare(ctx, handler, store, &pair, cfg.RequestLimits().Preview, monitor, func(network, addr string) (net.Listener, error) {
		if network != "tcp" || addr != preview.Addr().String() {
			t.Fatal("wrong listener requested")
		}
		return preview, nil
	})
	must(err)
	defer publication.Close()
	var log bytes.Buffer
	done := make(chan struct{})
	go func() { defer close(done); serveCustomer(publication, monitor, &log) }()
	checkPage := func(active bool) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, dashboard+"/", nil))
		if w.Code != http.StatusOK || strings.Contains(w.Header().Get("Content-Security-Policy"), "https://*.apps.example.org") != active {
			t.Fatal("unexpected dashboard state after socket change", active)
		}
	}
	checkPage(true)
	dialer := tls.Dialer{Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, ServerName: strings.Repeat("a", 32) + ".apps.example.org"}}
	// The listener must refuse a new handshake without the operator even
	// though the initial load succeeded. Restore the same fixture socket
	// and require fresh admission without restarting the publication.
	must(os.Rename(inputs.Socket, inputs.Socket+".offline"))
	if unauthorized, dialErr := dialer.DialContext(ctx, "tcp", preview.Addr().String()); dialErr == nil {
		unauthorized.Close()
		t.Fatal("operator outage admitted a TLS connection")
	}
	must(os.Rename(inputs.Socket+".offline", inputs.Socket))
	checkPage(true)
	live, err := dialer.DialContext(ctx, "tcp", preview.Addr().String())
	must(err)
	defer live.Close()
	must(preview.Close())
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("listener did not stop")
	}
	if ctx.Err() != nil || !time.Now().Before(review.End) || log.String() != "customer preview listener failed\n" {
		t.Fatal("unexpected listener failure was not reported")
	}
	checkPage(false)
	values := exposition(t, monitor)
	if gaugeValue(t, values, "shapebox_customer_preview_listener_failed") != 1 ||
		!math.IsNaN(gaugeValue(t, values, "shapebox_preview_certificate_not_after_timestamp_seconds")) ||
		gaugeValue(t, values, "shapebox_customer_preview_end_timestamp_seconds") != float64(review.End.Unix()) {
		t.Fatal("wrong failed publication metrics")
	}
	must(live.SetReadDeadline(time.Now().Add(time.Second)))
	var buf [1]byte
	if n, e := live.Read(buf[:]); n != 0 || e == nil {
		t.Fatal("TLS connection survived listener failure")
	} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatal(e)
	}
	must(dash.Close())
	must(metrics.Close())
	var previousDigest string
	exercise := func(mode string) {
		revoked := mode == "withdrawal"
		expire, outage := mode == "expiry", mode == "outage"
		t.Helper()
		previewRoots := roots
		leafExpiry, serial := initialExpiry, int64(3)
		review.End = time.Now().UTC().Add(25 * time.Second)
		if expire || revoked {
			leafExpiry, serial = now.Add(45*time.Minute), 4
			if expire {
				review.Preview.TLSCertFile, review.Preview.TLSKeyFile = issue(serial, "*.apps.example.org", leafExpiry, customerRoot, customerKey)
				review.RootDER, review.DashboardRootDER = customerDER, der
				review.End = time.Now().UTC().Add(12 * time.Second)
			}
			previewRoots = customerRoots
		}
		raw, err := json.Marshal(review)
		must(err)
		path := write("review", raw)
		if previousDigest != "" {
			if _, err := loadCustomerReview(cfg, path, previousDigest); err == nil {
				t.Fatal("renewed review accepted under the previous digest")
			}
		}
		previousDigest = fmt.Sprintf("%x", sha256.Sum256(raw))
		conf, err := json.Marshal(cfg)
		must(err)
		exe, err := os.Executable()
		must(err)
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCustomerCommand$", "--", "--config", write("config", conf), "--customer-preview-review", path, "--customer-preview-sha256", previousDigest)
		cmd.Env = []string{"SHAPEBOX_CUSTOMER_COMMAND_CHILD=1", "PATH=" + os.Getenv("PATH"), "TMPDIR=" + dir}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.StdoutPipe()
		must(err)
		must(cmd.Start())
		waited := false
		defer func() {
			if !waited {
				cancel()
				cmd.Wait()
			}
		}()
		scanner := bufio.NewScanner(out)
		if !scanner.Scan() || scanner.Text() != "Shapebox control plane is serving" {
			cancel()
			cmd.Wait()
			waited = true
			t.Fatal("control plane did not report readiness")
		}
		check := func(active bool) bool {
			t.Helper()
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "console.example.com"}, DisableKeepAlives: true}
			req, e := http.NewRequestWithContext(ctx, "GET", "https://"+cfg.Listen+"/", nil)
			must(e)
			req.Host = "console.example.com"
			resp, e := tr.RoundTrip(req)
			must(e)
			resp.Body.Close()
			scrape, e := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+cfg.Metrics.Listen+"/metrics", nil)
			must(e)
			result, e := tr.RoundTrip(scrape)
			must(e)
			exposition, e := prom.ParseText(result.Body)
			result.Body.Close()
			must(e)
			values := map[string]float64{}
			for _, sample := range exposition.Samples {
				values[sample.Key()] = sample.Value
			}
			if gaugeValue(t, values, "shapebox_customer_preview_end_timestamp_seconds") != float64(review.End.Unix()) ||
				gaugeValue(t, values, "shapebox_customer_preview_listener_failed") != 0 ||
				!math.IsNaN(gaugeValue(t, values, "shapebox_preview_certificate_reload_failing")) {
				t.Fatal("wrong customer publication metrics")
			}
			expiry := gaugeValue(t, values, "shapebox_preview_certificate_not_after_timestamp_seconds")
			if (active || !math.IsNaN(expiry)) && expiry != float64(leafExpiry.Unix()) {
				t.Fatal("wrong served certificate expiry", expiry)
			}
			if result.StatusCode != http.StatusOK {
				t.Fatal("metrics unavailable", result.StatusCode)
			}
			if resp.StatusCode != 200 || strings.Contains(resp.Header.Get("Content-Security-Policy"), "https://*.apps.example.org") != active {
				t.Fatal("unexpected dashboard state", resp.StatusCode, active)
			}
			return active || math.IsNaN(expiry)
		}
		check(true)
		d := tls.Dialer{Config: &tls.Config{RootCAs: previewRoots, MinVersion: tls.VersionTLS13, ServerName: strings.Repeat("a", 32) + ".apps.example.org"}}
		if expire {
			old := tls.Dialer{Config: d.Config.Clone()}
			old.Config.RootCAs = roots
			stale, err := old.DialContext(ctx, "tcp", review.Preview.Listen)
			if err == nil {
				stale.Close()
				t.Fatal("previous preview root still trusted the renewed certificate")
			}
			var unknown x509.UnknownAuthorityError
			if !errors.As(err, &unknown) {
				t.Fatalf("expected untrusted issuer, got %v", err)
			}
		}
		conn, err := d.DialContext(ctx, "tcp", review.Preview.Listen)
		must(err)
		defer conn.Close()
		leaf := conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
		if leaf.SerialNumber.Cmp(big.NewInt(serial)) != 0 || leaf.NotAfter.Unix() != leafExpiry.Unix() {
			t.Fatal("unexpected preview leaf or expiry")
		}
		must(conn.SetReadDeadline(review.End.Add(3 * time.Second)))
		// A wildcard certificate covers both routes, but SNI pins this connection.
		reader := bufio.NewReader(conn)
		other, e := http.NewRequest(http.MethodGet, "https://"+strings.Repeat("b", 32)+".apps.example.org/_agents/reserved", nil)
		must(e)
		must(other.Write(conn))
		refused, e := http.ReadResponse(reader, other)
		must(e)
		body, e := io.ReadAll(io.LimitReader(refused.Body, 128))
		must(e)
		must(refused.Body.Close())
		if refused.StatusCode != http.StatusMisdirectedRequest || string(body) != "invalid preview host\n" || len(refused.Header.Values("Set-Cookie")) != 0 || refused.Close {
			t.Fatal("unexpected cross-route response", refused.StatusCode)
		}
		// Retry with the matching authority on the same connection.
		req, e := http.NewRequest(http.MethodGet, "https://"+d.Config.ServerName+"/_agents/reserved", nil)
		must(e)
		must(req.Write(conn))
		resp, e := http.ReadResponse(reader, req)
		must(e)
		_, e = io.Copy(io.Discard, resp.Body)
		must(e)
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Close {
			t.Fatal("unexpected preview response", resp.StatusCode)
		}
		if outage || revoked {
			if revoked {
				withdraw()
			} else {
				must(os.Rename(inputs.Socket, inputs.Socket+".offline"))
			}
			must(conn.SetReadDeadline(time.Now().Add(8 * time.Second)))
		} else if !expire {
			// A connection already closed by the server cannot prove shutdown.
			must(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
			if _, err := reader.Peek(1); err == nil {
				t.Fatal("unexpected data before shutdown")
			} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
				t.Fatal("preview was closed before shutdown", err)
			}
			must(conn.SetReadDeadline(time.Now().Add(5 * time.Second)))
			must(cmd.Process.Signal(syscall.SIGTERM))
		}
		var b [1]byte
		n, err := reader.Read(b[:])
		if n != 0 || err == nil || time.Now().Before(review.End) == expire {
			t.Fatal("early or missing cutoff", err)
		}
		if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal("connection not closed")
		}
		if expire || outage || revoked {
			// EOF can precede the serving goroutine clearing the active
			// certificate gauge. Retry only that transition.
			until := time.Now().Add(2 * time.Second)
			for !check(false) {
				if time.Now().After(until) {
					t.Fatal("retired preview still reports a served certificate")
				}
				time.Sleep(25 * time.Millisecond)
			}
			if fresh, err := net.DialTimeout("tcp", review.Preview.Listen, time.Second); err == nil {
				fresh.Close()
				t.Fatal("retired publication still listening")
			} else if !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatal(err)
			}
			must(cmd.Process.Signal(syscall.SIGTERM))
		}
		for scanner.Scan() {
		}
		err = cmd.Wait()
		waited = true
		must(err)
		if outage {
			must(os.Rename(inputs.Socket+".offline", inputs.Socket))
		}
		if strings.Contains(stderr.String(), "customer preview retired after repeated approval check failures") != (outage || revoked) {
			t.Fatal("wrong customer approval retirement diagnostic")
		}
		if strings.Contains(stderr.String(), "customer preview listener failed") {
			t.Fatal("normal expiry treated as failure")
		}
		if revoked {
			// Reuse every argument from the successful startup. An elapsed
			// review would produce the same refusal and invalidate this check.
			_, err := loadCustomerReview(cfg, path, previousDigest)
			must(err)
			restartCtx, stop := context.WithTimeout(ctx, 8*time.Second)
			defer stop()
			retry := exec.CommandContext(restartCtx, exe, cmd.Args[1:]...)
			retry.Env = append(cmd.Env, "SHAPEBOX_EXPECT_CUSTOMER_REFUSAL=1")
			output, err := retry.Output()
			must(err)
			if string(output) != "withdrawn review refused\nPASS\n" || restartCtx.Err() != nil || !time.Now().Before(review.End) {
				t.Fatal("missing refusal of unexpired review on restart")
			}
		}

	}
	exercise("signal")
	exercise("outage")
	exercise("expiry")
	exercise("withdrawal")
}
