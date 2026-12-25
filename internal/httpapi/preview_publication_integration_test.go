//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"io"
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
	for _, mode := range []string{"expiry", "database", "operator", "pool"} {
		t.Run(mode, func(t *testing.T) { testCustomerPublication(t, mode) })
	}
}

func testCustomerPublication(t *testing.T, mode string) {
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
	binding, withdraw := machines.CustomerHTTPWithdrawalFixture(t, f.handler.machines, principal, ctx, f.project, dashboard, "https://apps.example.net:8443", origin, mode == "operator")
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
	if mode != "expiry" {
		material.End = time.Now().Add(15 * time.Second)
	}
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
	if err := conn.SetDeadline(material.End.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := idleCustomerConnection(t, ctx, conn, host, material)
	// Begin decoding while the publication is active. Only release the
	// request body after the listener has stopped.
	body, writer := io.Pipe()
	defer body.Close()
	defer writer.Close()
	waiting := make(chan struct{})
	request := httptest.NewRequest(http.MethodPost, dashboard+"/v1/projects/"+f.project+"/machines/"+machine+"/previews", &publicationBody{body, waiting})
	request.Header.Set("Content-Type", "application/json")
	response := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		h.previewRequest(w, request, principal)
		response <- w.Code
	}()
	select {
	case <-waiting:
	case code := <-response:
		t.Fatal("request did not read the body", code)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	timeout := 7 * time.Second
	var recoverPool func()
	if mode == "pool" {
		// Keep the reviewed assignment intact but deny the monitor a
		// connection for three consecutive two-second approval checks.
		held, err := f.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		// Count only waits after our own acquisition. Drop spare idle
		// connections before restricting this fixture's private pool.
		f.db.SetMaxIdleConns(0)
		waits := f.db.Stats().WaitCount
		f.db.SetMaxOpenConns(1)
		timeout = 11 * time.Second
		recoverPool = func() {
			t.Helper()
			if f.db.Stats().WaitCount-waits < 3 {
				t.Fatal("publication retired without three blocked database checks")
			}
			f.db.SetMaxIdleConns(1)
			if err := held.Close(); err != nil {
				t.Fatal(err)
			}
			if !binding.PublicationCurrent(ctx) {
				t.Fatal("unchanged assignment did not recover with the pool")
			}
		}
	} else if mode != "expiry" {
		withdraw()
	}
	select {
	case <-time.After(timeout):
		t.Fatal("idle publication survived cutoff or withdrawal")
	case err := <-done:
		if err != nil || ctx.Err() != nil || (mode == "expiry") == time.Now().Before(material.End) {
			t.Fatal("unexpected listener exit", err)
		}
	case <-ctx.Done():
		t.Fatal("publication outlived its deadline")
	}
	select {
	case <-pub.monitorDone:
		if pub.ctx.Err() == nil || pub.ApprovalLost() != (mode != "expiry") {
			t.Fatal("unexpected publication shutdown cause", context.Cause(pub.ctx))
		}
	default:
		t.Fatal("Serve returned before the approval monitor stopped")
	}
	if recoverPool != nil {
		recoverPool()
		verifyCustomerListenerClosed(t, ctx, raw.Addr().String())
	}
	checkDashboard(false)
	if _, err := io.WriteString(writer, `{"key":"late","port":8080}`); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	select {
	case code := <-response:
		if code != http.StatusNotFound {
			t.Fatal("late upload reached management", code)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := reader.Read(b[:]); n != 0 || err == nil {
		t.Fatal("connection survived cutoff")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal(err)
	}
}

type publicationBody struct {
	io.Reader
	waiting chan struct{}
}

func (b *publicationBody) Read(buf []byte) (int, error) {
	if b.waiting != nil {
		close(b.waiting)
		b.waiting = nil
	}
	return b.Reader.Read(buf)
}
