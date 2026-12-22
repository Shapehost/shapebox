//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerPublication(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	principal, err := f.service.Authenticate(ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	const dashboard = "https://console.example.com"
	const origin = "https://apps.example.org:8443"
	policy, err := previeworigin.New(dashboard, origin)
	if err != nil {
		t.Fatal(err)
	}
	host, err := policy.RouteHost(f.project, machine, "publication")
	if err != nil {
		t.Fatal(err)
	}
	binding, _ := machines.CustomerHTTPFixture(t, f.handler.machines, principal, ctx, f.project, dashboard, "https://apps.example.net:8443", origin)
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: dashboard, DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key"}
	handler, err := NewWithMachines(f.service, cfg, nil, f.handler.machines)
	if err != nil {
		t.Fatal(err)
	}
	h := handler.(*Handler)
	checkDashboard := func(active bool) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, dashboard+"/", nil))
		if w.Code != http.StatusOK || h.previewEnabled() != active ||
			strings.Contains(w.Header().Get("Content-Security-Policy"), "https://*.apps.example.org:8443") != active {
			t.Fatal("wrong dashboard publication state", active, w.Code)
		}
	}
	listen := func() net.Listener {
		t.Helper()
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { raw.Close() })
		return raw
	}
	checkDashboard(false)
	bad, _ := customerHandshakeCertificates(t)
	bad.Dedicated = false
	rejected := listen()
	if pub, err := PrepareCustomerPreview(ctx, h, rejected, policy, binding, bad, cfg.RequestLimits().Preview); err == nil || pub != nil ||
		!bytes.Equal(bad.KeyPEM, make([]byte, len(bad.KeyPEM))) || rejected.Close() == nil || h.previewBroker != nil {
		t.Fatal("failed setup retained a key, listener or dashboard binding")
	}
	checkDashboard(false)
	raw := listen()
	material, leaf := customerHandshakeCertificates(t)
	material.End = time.Now().Add(2 * time.Second)
	pub, err := PrepareCustomerPreview(ctx, h, raw, policy, binding, material, cfg.RequestLimits().Preview)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	if !bytes.Equal(material.KeyPEM, make([]byte, len(material.KeyPEM))) {
		t.Fatal("retained key")
	}
	done := make(chan error, 1)
	go func() { done <- pub.Serve() }()
	checkDashboard(true)
	conn := dialCustomerGateway(t, ctx, raw.Addr().String(), host, material, leaf)
	select {
	case err := <-done:
		if err != nil || ctx.Err() != nil || time.Now().Before(material.End) {
			t.Fatal("unexpected listener exit", err)
		}
	case <-ctx.Done():
		t.Fatal("publication outlived its deadline")
	}
	checkDashboard(false)
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := conn.Read(b[:]); n != 0 || err == nil {
		t.Fatal("connection survived cutoff")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal(err)
	}
}
