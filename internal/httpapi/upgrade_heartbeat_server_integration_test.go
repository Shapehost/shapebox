//go:build integration

package httpapi

import (
	"context"
	"database/sql"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeHeartbeatConstructor(t *testing.T) {
	f := newPolicyFixture(t, nil)
	db := f.svc.Database()
	store := machines.NewStore(db)
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: policyOrigin, DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key"}
	operator, err := f.svc.Authenticate(t.Context(), f.admin.SessionToken)
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: f.h.cookie, Value: f.admin.SessionToken}
	other := f.sessionFrom(f.passwordLogin("admin@example.test"))
	if other == nil || other.Value == session.Value {
		t.Fatal("second session")
	}
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	now := time.Now().UTC()
	registration := upgradegrant.HeartbeatRegistration{
		HeartbeatAttempt: upgradegrant.HeartbeatAttempt{
			Node: hex32a, Certificate: [32]byte{1}, Expires: now.Add(time.Hour).Truncate(time.Second),
			Sequence: 1, Generation: hex64a,
			Pending: upgradegrant.Pending{Authorization: hex64a, Plan: hex64a},
		},
		Intent: now.Add(-time.Second), SourceGeneration: strings.Repeat("b", 64),
		TargetManifest: hex64a, TargetHelper: hex64a,
	}
	evidence := machines.UpgradeHeartbeatEvidence{
		Head:        machines.UpgradeIssuerHead{InstallSHA256: hex64a, KeyID: executiongrant.KeyIDFor(key), PublicKey: key, HeadSHA256: hex64a, Sequence: 1, CanonicalBytes: 512},
		ReviewUntil: now.Add(25 * time.Second), Forward: &registration,
	}
	observer, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	reviewer, err := store.ReviewUpgradeHeartbeat(observer, operator, evidence)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(t *testing.T, svc *auth.Service, cfg config.Config, s *machines.Store, r machines.UpgradeHeartbeatReviewer) {
		t.Helper()
		if h, err := NewWithUpgradeHeartbeat(svc, cfg, s, r); err == nil || h != nil {
			t.Fatal("enabled heartbeat")
		}
	}
	t.Run("zero", func(t *testing.T) { reject(t, f.svc, cfg, store, machines.UpgradeHeartbeatReviewer{}) })
	t.Run("missing_store", func(t *testing.T) { reject(t, f.svc, cfg, nil, reviewer) })
	t.Run("different_store_database", func(t *testing.T) { reject(t, f.svc, cfg, machines.NewStore(new(sql.DB)), reviewer) })
	t.Run("different_auth_database", func(t *testing.T) { reject(t, auth.NewService(new(sql.DB)), cfg, store, reviewer) })
	t.Run("loopback", func(t *testing.T) {
		dev := config.Config{DevLoopback: true, Listen: "127.0.0.1:9000", ExternalOrigin: "http://127.0.0.1:9000", DatabaseURLFile: "/unused"}
		reject(t, f.svc, dev, store, reviewer)
	})
	post := func(t *testing.T, a upgradegrant.HeartbeatRegistration, cookie *http.Cookie, want int) {
		t.Helper()
		body := authzJSON(upgradegrant.CoordinationRegistration{Forward: &a})
		w := f.do("POST", "/v1/nodes/"+a.Node+"/upgrade-heartbeat/register", body, cookie)
		if w.Code != want || strings.Contains(w.Body.String(), a.Pending.Plan) {
			t.Fatal("unexpected response", w.Code)
		}
		if b := f.h.upgradeHeartbeats; b != nil && len(b.slots) != 0 {
			t.Fatal("retained refused registration")
		}
	}
	t.Run("default_disabled", func(t *testing.T) {
		h, err := NewWithMachines(f.svc, cfg, nil, store)
		if err != nil {
			t.Fatal(err)
		}
		f.h = h.(*Handler)
		post(t, registration, session, 404)
	})
	h, err := NewWithUpgradeHeartbeat(f.svc, cfg, store, reviewer)
	if err != nil {
		t.Fatal(err)
	}
	f.h = h.(*Handler)
	t.Run("unauthenticated", func(t *testing.T) { post(t, registration, nil, 401) })
	t.Run("wrong_session", func(t *testing.T) { post(t, registration, other, 409) })
	t.Run("plan_drift", func(t *testing.T) {
		proposal := registration
		proposal.Pending.Plan = strings.Repeat("c", 64)
		post(t, proposal, session, 409)
	})
	if !reviewer.ReadyFor(store, db) {
		t.Fatal("invalid proposal consumed the review")
	}
	t.Run("missing_node", func(t *testing.T) {
		// The authenticated, matching proposal claims the snapshot before
		// the transaction discovers that the node does not exist.
		post(t, registration, session, 409)
		reject(t, f.svc, cfg, store, reviewer)
	})
	t.Run("observation_lost", func(t *testing.T) {
		r, err := store.ReviewUpgradeHeartbeat(observer, operator, evidence)
		if err != nil {
			t.Fatal(err)
		}
		h, err := NewWithUpgradeHeartbeat(f.svc, cfg, store, r)
		if err != nil {
			t.Fatal(err)
		}
		f.h = h.(*Handler)
		cancel()
		reject(t, f.svc, cfg, store, r)
		post(t, registration, session, 409)
	})
}
