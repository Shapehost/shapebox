package cprecovery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Start the actual restored control plane. Keep the receipt-bound origin,
// but route the probe only to this fixture's loopback listener. A fresh
// certificate per launch prevents a different listener from proving readiness.
func scheduledStartup(t *testing.T, binary string, fresh restoreTarget, db *sql.DB, prior scheduledSourceNode) {
	t.Helper()
	cfg := fresh.cfg
	origin, err := url.Parse(cfg.ExternalOrigin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || cfg.RecoveryReceiptSHA256 == "" {
		t.Fatal("expected pinned HTTPS restore configuration")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{origin.Hostname()},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(leaf) {
		t.Fatal("invalid fixture certificate")
	}
	writeSecret(t, cfg.TLSCertFile, leaf)
	writeSecret(t, cfg.TLSKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen = listener.Addr().String()
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeSecret(t, fresh.configPath, raw)

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", cfg.Listen)
		},
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// The outer deadline also bounds shutdown if the child ignores Interrupt.
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--config", fresh.configPath)
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		if done == nil {
			return
		}
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			cancel()
			t.Error("could not stop restored control plane", err)
		}
		if err := <-done; err != nil {
			t.Error("restored control plane shutdown", err)
		}
	}()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(25 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case err := <-done:
			done = nil
			t.Fatal("restored control plane exited before readiness", err)
		case <-deadline.C:
			t.Fatal("restored control plane readiness timeout")
		case <-tick.C:
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.ExternalOrigin+"/readyz", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "{\"status\":\"ready\"}\n" {
				t.Fatal("unexpected restored control plane readiness response", resp.StatusCode, err)
			}
			scheduledEnrollment(t, ctx, db, prior, cfg, client, transport)
			return
		}
	}
}
