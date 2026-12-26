//go:build integration && (linux || darwin)

package machines_test

import (
	"context"
	"crypto/rand"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

func newUpgradeAdmin(t *testing.T, ctx context.Context, f machines.UpgradeHTTPFixture) (*userclient.Client, auth.Principal, userclient.Config, func() error) {
	t.Helper()
	svc := auth.NewService(f.DB)
	const email = "issuer@example.test"
	// The issuer fixture starts with a placeholder hash. Give that existing
	// administrator a test-only password and use the normal HTTPS login.
	password := rand.Text()
	if _, err := svc.RecoverLocalAdministrator(ctx, email, password); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	cfg := config.Config{
		Listen: server.Listener.Addr().String(), ExternalOrigin: "https://" + server.Listener.Addr().String(),
		DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key",
		AuthenticationPolicy: &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600},
	}
	store := machines.NewStore(f.DB)
	handler, err := httpapi.NewWithMachines(svc, cfg, nil, store)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := httpapi.EnableUpgradeHeartbeatReviews(handler)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.StartTLS()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "server.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	profile := userclient.Config{Origin: server.URL, CAFile: ca, StateDirectory: filepath.Join(dir, "operator")}
	client, err := userclient.Open(profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if err := client.Login(ctx, email, password); err != nil {
		t.Fatal(err)
	}

	// Bind the independent review to the session created by this login.
	// Keep the bearer cookie and CSRF token entirely in the operator client.
	var p auth.Principal
	var eventID string
	// This isolated fixture has one login. Refuse ambiguous event selection.
	err = f.DB.QueryRowContext(ctx, `SELECT min(event_id),min(actor_id),min(auth_session_id)
 FROM audit_events WHERE action='auth.login' HAVING count(*)=1`).Scan(&eventID, &p.User.ID, &p.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	// Each offer holds its own live observation and one-shot claim. Keep
	// the original evidence deadline even when testing a second offer.
	offerFresh := func() error {
		t.Helper()
		observer, cancel := context.WithTimeout(ctx, time.Minute)
		t.Cleanup(cancel)
		reviewer, err := store.ReviewUpgradeHeartbeatLogin(observer, p.User.ID, eventID, 10*time.Minute, f.Evidence)
		if err != nil || !reviewer.ReadyFor(store, f.DB) {
			t.Fatal("fresh review unavailable", err)
		}
		return offer(reviewer)
	}
	if err := offerFresh(); err != nil {
		t.Fatal("initial review", err)
	}
	return client, p, profile, offerFresh
}
