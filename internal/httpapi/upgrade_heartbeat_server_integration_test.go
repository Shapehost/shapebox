//go:build integration

package httpapi

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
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
	evidence := heartbeatOfferEvidence(hex32a)
	registration := *evidence.Forward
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

func heartbeatOfferEvidence(node string) machines.UpgradeHeartbeatEvidence {
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	now := time.Now().UTC()
	registration := upgradegrant.HeartbeatRegistration{
		HeartbeatAttempt: upgradegrant.HeartbeatAttempt{
			Node: node, Certificate: [32]byte{1}, Expires: now.Add(time.Hour).Truncate(time.Second),
			Sequence: 1, Generation: hex64a,
			Pending: upgradegrant.Pending{Authorization: hex64a, Plan: hex64a},
		},
		Intent: now.Add(-time.Second), SourceGeneration: strings.Repeat("b", 64),
		TargetManifest: hex64a, TargetHelper: hex64a,
	}
	return machines.UpgradeHeartbeatEvidence{
		Head:        machines.UpgradeIssuerHead{InstallSHA256: hex64a, KeyID: executiongrant.KeyIDFor(key), PublicKey: key, HeadSHA256: hex64a, Sequence: 1, CanonicalBytes: 512},
		ReviewUntil: now.Add(25 * time.Second), Forward: &registration,
	}
}

func TestUpgradeHeartbeatOffers(t *testing.T) {
	f := newPolicyFixture(t, nil)
	db := f.svc.Database()
	store := machines.NewStore(db)
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: policyOrigin, DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key"}
	handler := func(t *testing.T, cfg config.Config, s *machines.Store) http.Handler {
		t.Helper()
		h, err := NewWithMachines(f.svc, cfg, nil, s)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	reject := func(t *testing.T, h http.Handler) {
		t.Helper()
		if offer, err := EnableUpgradeHeartbeatReviews(h); err == nil || offer != nil {
			t.Fatal("enabled invalid or already configured handler")
		}
	}
	enable := func(t *testing.T, h http.Handler) func(machines.UpgradeHeartbeatReviewer) error {
		t.Helper()
		offer, err := EnableUpgradeHeartbeatReviews(h)
		if err != nil || offer == nil {
			t.Fatal("unable to install heartbeat reviews", err)
		}
		return offer
	}
	h := handler(t, cfg, store)
	offer := enable(t, h)
	t.Run("concurrent_enable", func(t *testing.T) {
		target := handler(t, cfg, store)
		results := make(chan bool, 8)
		for range cap(results) {
			go func() {
				add, err := EnableUpgradeHeartbeatReviews(target)
				results <- add != nil && err == nil
			}()
		}
		winners := 0
		for range cap(results) {
			if <-results {
				winners++
			}
		}
		if winners != 1 {
			t.Fatal("expected a single registry", winners)
		}
	})
	t.Run("duplicate_enable", func(t *testing.T) { reject(t, h) })
	t.Run("nil", func(t *testing.T) {
		reject(t, nil)
		reject(t, (*Handler)(nil))
		reject(t, http.NotFoundHandler())
	})
	t.Run("insecure", func(t *testing.T) {
		dev := config.Config{DevLoopback: true, Listen: "127.0.0.1:9000", ExternalOrigin: "http://127.0.0.1:9000", DatabaseURLFile: "/unused"}
		reject(t, handler(t, dev, store))
	})
	t.Run("handler_database_mismatch", func(t *testing.T) {
		reject(t, handler(t, cfg, machines.NewStore(new(sql.DB))))
	})
	t.Run("missing_store", func(t *testing.T) { reject(t, handler(t, cfg, nil)) })

	// Enable once at startup. The administrator's session exists only
	// after login on the same handler that will receive registrations.
	f.h = h.(*Handler)
	session := f.sessionFrom(f.passwordLogin("admin@example.test"))
	if session == nil {
		t.Fatal("missing administrator session")
	}
	operator, err := f.svc.Authenticate(t.Context(), session.Value)
	if err != nil {
		t.Fatal(err)
	}
	review := func(t *testing.T, s *machines.Store, node string) (machines.UpgradeHeartbeatReviewer, context.CancelFunc) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		t.Cleanup(cancel)
		r, err := s.ReviewUpgradeHeartbeat(ctx, operator, heartbeatOfferEvidence(node))
		if err != nil {
			t.Fatal(err)
		}
		return r, cancel
	}
	t.Run("static_collision", func(t *testing.T) {
		r, _ := review(t, store, hex32a)
		static, err := NewWithUpgradeHeartbeat(f.svc, cfg, store, r)
		if err != nil {
			t.Fatal(err)
		}
		reject(t, static)
	})
	t.Run("zero_reviewer", func(t *testing.T) {
		if offer(machines.UpgradeHeartbeatReviewer{}) == nil {
			t.Fatal("accepted empty review")
		}
	})
	t.Run("database_mismatch", func(t *testing.T) {
		other := machines.NewStore(new(sql.DB))
		r, _ := review(t, other, hex32a)
		if offer(r) == nil {
			t.Fatal("accepted reviewer from another database")
		}
	})
	t.Run("concurrent_offers", func(t *testing.T) {
		const contenders = 12
		start := make(chan struct{})
		results := make(chan error, contenders)
		for range contenders {
			r, _ := review(t, store, hex32a)
			go func() { <-start; results <- offer(r) }()
		}
		close(start)
		winners := 0
		for range contenders {
			if <-results == nil {
				winners++
			}
		}
		if winners != 1 {
			t.Fatal("expected exactly one offer for the node", winners)
		}
	})
	t.Run("cancel_and_replace", func(t *testing.T) {
		first, cancel := review(t, store, hex32a)
		second, _ := review(t, store, hex32a)
		if offer(first) != nil || offer(second) == nil {
			t.Fatal("live review replaced")
		}
		cancel()
		if offer(first) == nil || offer(second) != nil {
			t.Fatal("failed to replace canceled review")
		}
	})
	t.Run("mixed_capacity", func(t *testing.T) {
		h := handler(t, cfg, store)
		submit := enable(t, h)
		b := h.(*Handler).upgradeHeartbeats
		first, cancel := review(t, store, hex32a)
		if submit(first) != nil {
			t.Fatal("initial offer")
		}
		id, slot := b.reserve(operator, upgradegrant.CoordinationRegistration{Forward: heartbeatOfferEvidence(hex32a).Forward})
		if slot == nil {
			t.Fatal("missing reservation")
		}
		for i := 1; i < heartbeatCapacity; i++ {
			r, _ := review(t, store, fmt.Sprintf("%032x", i))
			if submit(r) != nil {
				t.Fatal("reservation counted twice", i)
			}
		}
		cancel()
		slot.until = time.Now().Add(-time.Second)
		next, _ := review(t, store, hex32a)
		extra, _ := review(t, store, strings.Repeat("b", 32))
		if submit(next) == nil || submit(extra) == nil {
			t.Fatal("expired busy registration displaced")
		}
		slot.until = time.Now().Add(time.Minute)
		b.finish(id, slot, true)
		if submit(next) == nil || submit(extra) == nil {
			t.Fatal("active poll displaced")
		}
		slot.until = time.Now().Add(-time.Second)
		if submit(next) != nil || b.slots[id] != nil || submit(extra) == nil {
			t.Fatal("expired idle poll did not free exactly one slot")
		}
	})
	t.Run("capacity_and_stale_cleanup", func(t *testing.T) {
		var evict context.CancelFunc
		for i := 1; i <= 64; i++ {
			r, cancel := review(t, store, fmt.Sprintf("%032x", i))
			if err := offer(r); err != nil {
				t.Fatal("premature capacity refusal", i, err)
			}
			if i == 1 {
				evict = cancel
			}
		}
		next, _ := review(t, store, fmt.Sprintf("%032x", 65))
		if offer(next) == nil {
			t.Fatal("accepted a 65th live node")
		}
		evict()
		if err := offer(next); err != nil {
			t.Fatal("stale review did not free capacity", err)
		}
		extra, _ := review(t, store, fmt.Sprintf("%032x", 66))
		if offer(extra) == nil {
			t.Fatal("evicted a live review")
		}
	})
}
