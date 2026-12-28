package userclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func coordinatorClient(t *testing.T, demoteAt int32) (*Client, *atomic.Int32) {
	t.Helper()
	var sessions atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/login":
			loginResponse(w)
		case "GET /v1/session":
			if cookie, err := r.Cookie("shapebox-dev"); err != nil || cookie.Value != "secret-cookie" {
				t.Error("session request missing cookie")
				w.WriteHeader(401)
				return
			}
			n := sessions.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "user1", "platform_admin": demoteAt == 0 || n < demoteAt}, "csrf": "secret-csrf", "expires_at": time.Now().Add(time.Hour)})
		default:
			t.Error("unexpected request", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	c := openTest(t, server.URL, privateDir(t))
	if err := c.Login(t.Context(), "a@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	return c, &sessions
}

func coordinatorFixture() upgradegrant.HeartbeatRegistration {
	now := time.Now().UTC()
	return upgradegrant.HeartbeatRegistration{
		HeartbeatAttempt: upgradegrant.HeartbeatAttempt{
			Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour).Truncate(time.Second), Sequence: 23,
			Generation: strings.Repeat("1", 64), Pending: upgradegrant.Pending{Authorization: strings.Repeat("2", 64), Plan: strings.Repeat("3", 64)},
		},
		Intent: now.Add(-time.Minute), SourceGeneration: strings.Repeat("4", 64), TargetManifest: strings.Repeat("5", 64), TargetHelper: strings.Repeat("6", 64),
	}
}

func TestUpgradeCoordinator(t *testing.T) {
	for name, demote := range map[string]int32{"ok": 0, "before_register": 1, "after_register": 2, "before_wait": 3, "after_wait": 4, "different_plan": 0, "bad_confirmation": 0, "stale": 0, "late": 0, "canceled": 0, "changed_session": 0, "lost_reply": 0} {
		t.Run(name, func(t *testing.T) {
			c, sessions := coordinatorClient(t, demote)
			start, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			deadline, _ := start.Deadline()
			reviewed := coordinatorFixture()
			req := reviewed
			req.Expires = req.Expires.In(time.FixedZone("operator", 3600))
			if name == "different_plan" {
				req.Pending.Plan = req.TargetHelper
			}
			armed, consumed := 0, 0
			wait, err := c.coordinateUpgrade(start, reviewed, req, func(review context.Context, r upgradegrant.HeartbeatRegistration) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error) {
				armed++
				if d, ok := review.Deadline(); !ok || d.After(time.Now().Add(30*time.Second)) || r != reviewed {
					t.Fatal("unbounded review or changed pins")
				}
				return func(step context.Context) (upgradegrant.HeartbeatConfirmation, error) {
					consumed++
					if d, ok := step.Deadline(); !ok || d.After(deadline) {
						t.Fatal("extended startup budget")
					}
					got := upgradegrant.HeartbeatConfirmation{Attempt: r.HeartbeatAttempt, AcceptedAt: time.Now()}
					switch name {
					case "bad_confirmation":
						got.Attempt.Sequence++
					case "stale":
						got.AcceptedAt = r.Intent.Add(time.Second)
					case "late":
						cancel()
					case "lost_reply":
						return got, context.DeadlineExceeded
					}
					return got, nil
				}, nil
			})
			if name == "different_plan" || demote == 1 || demote == 2 {
				if err == nil || wait != nil || armed != btoiCoordinator(demote == 2) || sessions.Load() != demote {
					t.Fatal("invalid registration accepted")
				}
				return
			}
			if err != nil || wait == nil || armed != 1 {
				t.Fatal("registration refused", err)
			}
			if name == "canceled" {
				cancel()
			}
			if name == "changed_session" {
				c.session.Cookie = "new-session"
			}
			got, err := wait(t.Context())
			if name == "ok" {
				if err != nil || !got.Matches(req.HeartbeatAttempt) || sessions.Load() != 4 {
					t.Fatal("lost confirmation", err)
				}
			} else if err == nil || got != (upgradegrant.HeartbeatConfirmation{}) {
				t.Fatal("unverified confirmation returned")
			}
			if retry, err := wait(t.Context()); err == nil || retry != (upgradegrant.HeartbeatConfirmation{}) {
				t.Fatal("wait reused")
			}
			if consumed != btoiCoordinator(demote != 3 && name != "changed_session" && name != "canceled") {
				t.Fatal("wrong number of consume calls", consumed)
			}
		})
	}
}

func btoiCoordinator(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestRollbackCoordinator(t *testing.T) {
	for _, name := range []string{"ok", "changed_intent", "wrong_invocation", "no_invocation", "restarted", "unrelated_confirmation", "demotion"} {
		t.Run(name, func(t *testing.T) {
			var demote int32
			if name == "demotion" {
				demote = 4
			}
			c, sessions := coordinatorClient(t, demote)
			a := coordinatorFixture()
			r := upgradegrant.RollbackHeartbeatRegistration{
				Node: a.Node, Certificate: a.Certificate, Expires: a.Expires, Sequence: a.Sequence, Generation: a.Generation, SourceGeneration: a.SourceGeneration,
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: strings.Repeat("7", 64), PlanSHA256: a.Pending.Plan, AuthorizationSHA256: a.Pending.Authorization},
				IssuerHeadSHA256: strings.Repeat("8", 64), RollbackIntentSHA256: strings.Repeat("9", 64), Intent: a.Intent, RollbackIntent: a.Intent.Add(time.Second),
			}
			req := r
			if name == "changed_intent" {
				req.RollbackIntentSHA256 = r.IssuerHeadSHA256
			}
			id, other := strings.Repeat("b", 32), strings.Repeat("c", 32)
			reads, consumed := 0, 0
			observe := func(ctx context.Context) (string, error) {
				reads++
				if name == "wrong_invocation" || name == "restarted" && reads > 1 {
					return other, nil
				}
				return id, nil
			}
			wait, err := c.coordinateRollback(t.Context(), r, req, func(review context.Context, got upgradegrant.RollbackHeartbeatRegistration) (func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error), error) {
				if got != r || name == "changed_intent" {
					t.Fatal("wrong evidence registered")
				}
				return func(ctx context.Context, invocation string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
					consumed++
					if d, ok := ctx.Deadline(); !ok || d.After(time.Now().Add(180*time.Second)) || invocation != id || reads != 1 {
						t.Fatal("unbounded or unverified invocation")
					}
					if name == "unrelated_confirmation" {
						got.Sequence++
					}
					return upgradegrant.RollbackHeartbeatConfirmation{Registration: got, Invocation: invocation, AcceptedAt: time.Now()}, nil
				}, nil
			}, observe)
			if name == "changed_intent" {
				if err == nil || wait != nil || sessions.Load() != 0 {
					t.Fatal("different rollback admitted")
				}
				return
			}
			if err != nil || wait == nil {
				t.Fatal("registration refused", err)
			}
			installer := id
			if name == "no_invocation" {
				installer = ""
			}
			got, err := wait(t.Context(), installer)
			if name == "ok" {
				if err != nil || !got.Matches(r, id) || sessions.Load() != 4 || reads != 2 {
					t.Fatal("lost verified restart", err)
				}
			} else if err == nil || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
				t.Fatal("unverified restart returned")
			}
			if retry, err := wait(t.Context(), id); err == nil || retry != (upgradegrant.RollbackHeartbeatConfirmation{}) {
				t.Fatal("wait reused")
			}
			if consumed != btoiCoordinator(name != "wrong_invocation" && name != "no_invocation") {
				t.Fatal("wrong number of consume calls", consumed)
			}
		})
	}
}
