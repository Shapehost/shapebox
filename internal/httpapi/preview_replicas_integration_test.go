//go:build integration && unix

package httpapi

import (
	"context"
	"database/sql"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerReplicaWithdrawal(t *testing.T) {
	for _, mode := range []string{"database", "operator"} {
		t.Run(mode, func(t *testing.T) { testCustomerReplicaWithdrawal(t, mode == "operator") })
	}
}

func testCustomerReplicaWithdrawal(t *testing.T, operatorOnly bool) {
	f, machine, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	principal, err := f.service.Authenticate(ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	const dashboard = "https://console.example.com"
	const shared = "https://apps.example.net:8443"
	const origin = "https://apps.example.org:8443"
	policy, err := previeworigin.New(dashboard, origin)
	if err != nil {
		t.Fatal(err)
	}
	host, err := policy.RouteHost(f.project, machine, "replicas")
	if err != nil {
		t.Fatal(err)
	}
	in, withdraw := machines.CustomerReplicaFixture(t, f.handler.machines, principal, ctx, f.project, dashboard, shared, origin, operatorOnly)
	operator := machines.CustomerPreviewOperator{Key: in.Key, MinimumInvalidThrough: in.Floor, Socket: in.Socket}
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: dashboard, DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key"}
	// Each instance opens the same record independently and owns its own
	// broker, monitor, certificate and socket. Both consult the same SQL and operator state.
	var approvals []func(bool)
	var checks []func(context.Context)
	for i, db := range []*sql.DB{f.db, previewReplicaPool(t, ctx, f.db)} {
		store := machines.NewStore(db)
		binding, err := store.LoadCustomerPreviewFile(ctx, in.Scope, dashboard, shared, operator, in.Path, in.Pin)
		if err != nil {
			t.Fatal(i, err)
		}
		handler, err := NewWithMachines(auth.NewService(db), cfg, nil, store)
		if err != nil {
			t.Fatal(i, err)
		}
		h := handler.(*Handler)
		checkDashboard := func(active bool) {
			t.Helper()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, dashboard+"/", nil))
			if w.Code != http.StatusOK || h.previewEnabled() != active || strings.Contains(w.Header().Get("Content-Security-Policy"), "https://*.apps.example.org:8443") != active {
				t.Fatal(i, "wrong dashboard publication state", active, w.Code)
			}
		}
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		material, leaf := customerHandshakeCertificates(t)
		material.End = time.Now().Add(15 * time.Second)
		pub, err := PrepareCustomerPreview(ctx, h, raw, policy, binding, material, cfg.RequestLimits().Preview)
		if err != nil {
			t.Fatal(i, err)
		}
		defer pub.Close()
		done := make(chan error, 1)
		go func() { done <- pub.Serve() }()
		addr := raw.Addr().String()
		conn := dialCustomerGateway(t, ctx, addr, host, material, leaf)
		defer conn.Close()
		if err := conn.SetDeadline(material.End); err != nil {
			t.Fatal(err)
		}
		reader := idleCustomerConnection(t, ctx, conn, host, material)
		approvals = append(approvals, func(active bool) {
			t.Helper()
			if binding.PublicationCurrent(ctx) != active || ctx.Err() != nil {
				t.Fatal(i, "unexpected approval state", active)
			}
			if active {
				if pub.ctx.Err() != nil {
					t.Fatal(i, "publication stopped before withdrawal")
				}
				checkDashboard(true)
			}
		})
		checks = append(checks, func(deadline context.Context) {
			t.Helper()
			select {
			case err := <-done:
				if err != nil || !pub.ApprovalLost() || !time.Now().Before(material.End) {
					t.Fatal(i, "wrong shutdown cause", err, context.Cause(pub.ctx))
				}
			case <-deadline.Done():
				t.Fatal(i, "publication survived withdrawal")
			}
			verifyCustomerListenerClosed(t, deadline, addr)
			checkDashboard(false)
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := reader.ReadByte(); err == nil {
				t.Fatal(i, "idle stream remained open")
			} else if e, ok := err.(net.Error); ok && e.Timeout() {
				t.Fatal(i, err)
			}
		})
	}
	for _, check := range approvals {
		check(true)
	}
	deadline, stop := context.WithTimeout(ctx, 7*time.Second)
	defer stop()
	withdraw()
	for _, check := range approvals {
		check(false)
	}
	for _, check := range checks {
		check(deadline)
	}
}
