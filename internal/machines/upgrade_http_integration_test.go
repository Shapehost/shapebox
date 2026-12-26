//go:build integration

package machines_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeHeartbeatHTTPConfirmation(t *testing.T) {
	for _, direction := range []string{"forward", "rollback"} {
		t.Run(direction, func(t *testing.T) {
			f := machines.NewUpgradeHTTPFixture(t, direction)
			svc := auth.NewService(f.DB)
			// Substitute the verified OIDC identity. Session creation,
			// authentication, CSRF, freshness and the audit trail are real.
			const issuer = "https://issuer.example.test"
			if err := svc.BindOIDC(t.Context(), issuer, "operator", "issuer@example.test"); err != nil {
				t.Fatal(err)
			}
			login, err := svc.LoginOIDC(t.Context(), issuer, "operator")
			if err != nil {
				t.Fatal(err)
			}
			p, err := svc.Authenticate(t.Context(), login.SessionToken)
			if err != nil {
				t.Fatal(err)
			}
			observer, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			store := machines.NewStore(f.DB)
			reviewer, err := store.ReviewUpgradeHeartbeat(observer, p, f.Evidence)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Config{
				Listen: "127.0.0.1:443", ExternalOrigin: "https://example.test",
				DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key",
				AuthenticationPolicy: &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600},
			}
			h, err := httpapi.NewWithUpgradeHeartbeat(svc, cfg, store, reviewer)
			if err != nil {
				t.Fatal(err)
			}
			post := func(action string, payload any, want int) upgradegrant.CoordinationResult {
				t.Helper()
				body, err := json.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
				url := cfg.ExternalOrigin + "/v1/nodes/" + f.Request.Node() + "/upgrade-heartbeat/" + action
				ctx, finish := context.WithCancel(t.Context())
				defer finish()
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
				req.Header.Set("Origin", cfg.ExternalOrigin)
				req.Header.Set("Content-Type", "application/json")
				req.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: login.SessionToken})
				req.Header.Set("X-CSRF-Token", login.CSRFToken)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != want {
					t.Fatal(action, "status", w.Code, "want", want)
				}
				got, ok := upgradegrant.ParseCoordinationResult(w.Body.Bytes())
				if ok != (want == http.StatusOK) {
					t.Fatal(action, "unexpected response encoding")
				}
				return got
			}
			armed := post("register", f.Request, http.StatusOK)
			if armed.Forward != nil || armed.Rollback != nil {
				t.Fatal("confirmation before heartbeat")
			}
			poll := upgradegrant.CoordinationPoll{ID: armed.ID, Invocation: f.Invocation}
			if got := post("confirm", poll, http.StatusOK); got != armed {
				t.Fatal("expected pending handle")
			}
			accepted := f.Heartbeat()
			got := post("confirm", poll, http.StatusOK)
			if got.ID != armed.ID {
				t.Fatal("confirmation handle changed")
			}
			if a := f.Request.Forward; a != nil {
				if got.Forward == nil || !got.Forward.Matches(a.HeartbeatAttempt) || !got.Forward.AcceptedAt.Equal(accepted) {
					t.Fatal("wrong forward confirmation")
				}
			} else if got.Rollback == nil || !got.Rollback.Matches(*f.Request.Rollback, f.Invocation) || !got.Rollback.AcceptedAt.Equal(accepted) {
				t.Fatal("wrong rollback confirmation")
			}
			post("confirm", poll, http.StatusConflict)
			post("register", f.Request, http.StatusConflict)
			for _, action := range []string{"register", "confirm"} {
				var events int
				err := f.DB.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events
 WHERE action=$1 AND actor_id=$2 AND auth_session_id=$3 AND target_id=$4 AND details->>'direction'=$5`,
					"node.upgrade.heartbeat."+action, p.User.ID, p.SessionID, f.Request.Node(), direction).Scan(&events)
				if err != nil || events != 1 {
					t.Fatal(action, "audit count", events, err)
				}
			}
		})
	}
}
