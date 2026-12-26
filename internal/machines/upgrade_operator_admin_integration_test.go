//go:build integration && (linux || darwin)

package machines_test

import (
	"context"
	"crypto/rand"
	"encoding/pem"
	"net/http"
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

func newUpgradeAdmin(t *testing.T, ctx context.Context, f machines.UpgradeHTTPFixture) (*userclient.Client, auth.Principal, userclient.Config) {
	t.Helper()
	svc := auth.NewService(f.DB)
	const email = "issuer@example.test"
	// The issuer fixture starts with a placeholder hash. Give that existing
	// administrator a test-only password and use the normal HTTPS login.
	password := rand.Text()
	if _, err := svc.RecoverLocalAdministrator(ctx, email, password); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	cfg := config.Config{
		Listen: server.Listener.Addr().String(), ExternalOrigin: server.URL,
		DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key",
		AuthenticationPolicy: &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600},
	}
	login, err := httpapi.New(svc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/v1/login", login)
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
	err = f.DB.QueryRowContext(ctx, `SELECT u.id,u.email,u.platform_admin,s.id,s.expires_at
 FROM auth_users u JOIN auth_sessions s ON s.user_id=u.id
 WHERE u.email=$1 AND u.platform_admin AND u.disabled_at IS NULL
 AND s.revoked_at IS NULL AND s.expires_at=$2 AND s.expires_at>clock_timestamp()`,
		email, client.LoginExpiresAt()).Scan(&p.User.ID, &p.User.Email, &p.User.PlatformAdmin, &p.SessionID, &p.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	observer, cancel := context.WithTimeout(ctx, time.Minute)
	t.Cleanup(cancel)
	store := machines.NewStore(f.DB)
	reviewer, err := store.ReviewUpgradeHeartbeat(observer, p, f.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	h, err := httpapi.NewWithUpgradeHeartbeat(svc, cfg, store, reviewer)
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", h)
	return client, p, profile
}
