package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeTransport(t *testing.T) {
	for _, name := range []string{"forward", "rollback", "pending", "canceled", "registration_failure", "early_confirmation", "wrong_status", "wrong_id", "wrong_node", "wrong_direction", "wrong_invocation", "noncanonical", "unauthorized", "lost_reply"} {
		t.Run(name, func(t *testing.T) {
			forward := coordinatorFixture()
			rollback := upgradegrant.RollbackHeartbeatRegistration{
				Node: forward.Node, Certificate: forward.Certificate, Expires: forward.Expires, Sequence: forward.Sequence, Generation: forward.Generation, SourceGeneration: forward.SourceGeneration,
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: strings.Repeat("7", 64), PlanSHA256: forward.Pending.Plan, AuthorizationSHA256: forward.Pending.Authorization},
				IssuerHeadSHA256: strings.Repeat("8", 64), RollbackIntentSHA256: strings.Repeat("9", 64), Intent: forward.Intent, RollbackIntent: forward.Intent.Add(time.Second),
			}
			isRollback := name == "rollback" || name == "wrong_invocation"
			id, invocation := strings.Repeat("b", 32), strings.Repeat("c", 32)
			registration := upgradegrant.CoordinationRegistration{Forward: &forward}
			poll := upgradegrant.CoordinationPoll{ID: id}
			if isRollback {
				registration = upgradegrant.CoordinationRegistration{Rollback: &rollback}
				poll.Invocation = invocation
			}
			path := "/v1/nodes/" + forward.Node + "/upgrade-heartbeat/"
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var registrations, polls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" && r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				if cookie, err := r.Cookie("shapebox-dev"); err != nil || cookie.Value != "secret-cookie" {
					t.Error("missing administrator session")
					w.WriteHeader(401)
					return
				}
				if r.Method == "GET" && r.URL.Path == "/v1/session" {
					json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "user1", "platform_admin": true}, "csrf": "secret-csrf", "expires_at": time.Now().Add(time.Hour)})
					return
				}
				if r.Method != "POST" || r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("X-CSRF-Token") != "secret-csrf" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("invalid authenticated request")
					w.WriteHeader(403)
					return
				}
				checkBody := func(value any) {
					got, err := io.ReadAll(r.Body)
					want, e := json.Marshal(value)
					if err != nil || e != nil || !bytes.Equal(got, want) {
						t.Error("unexpected request body")
					}
				}
				out := upgradegrant.CoordinationResult{ID: id}
				answer := func() {
					data, err := json.Marshal(out)
					if err != nil {
						t.Error(err)
					}
					w.Write(data)
				}
				switch r.RequestURI {
				case path + "register":
					registrations.Add(1)
					checkBody(registration)
					switch name {
					case "registration_failure":
						w.WriteHeader(503)
						return
					case "early_confirmation":
						out.Forward = &upgradegrant.HeartbeatConfirmation{Attempt: forward.HeartbeatAttempt, AcceptedAt: time.Now()}
					}
					answer()
					return
				case path + "confirm":
					n := polls.Add(1)
					checkBody(poll)
					switch name {
					case "pending":
						if n == 1 {
							answer()
							return
						}
					case "canceled":
						cancel()
						answer()
						return
					case "unauthorized":
						w.WriteHeader(401)
						return
					case "lost_reply":
						w.WriteHeader(503)
						return
					case "wrong_status":
						w.WriteHeader(202)
					case "wrong_id":
						out.ID = strings.Repeat("d", 32)
					}
					if isRollback || name == "wrong_direction" {
						out.Rollback = &upgradegrant.RollbackHeartbeatConfirmation{Registration: rollback, Invocation: invocation, AcceptedAt: time.Now()}
						if name == "wrong_invocation" {
							out.Rollback.Invocation = id
						}
					} else {
						out.Forward = &upgradegrant.HeartbeatConfirmation{Attempt: forward.HeartbeatAttempt, AcceptedAt: time.Now()}
						if name == "wrong_node" {
							out.Forward.Attempt.Node = id
						}
					}
					answer()
					if name == "noncanonical" {
						w.Write([]byte("\n"))
					}
				default:
					t.Error("unexpected URL")
					w.WriteHeader(404)
				}
			}))
			t.Cleanup(server.Close)
			c := openTest(t, server.URL, privateDir(t))
			if err := c.Login(ctx, "a@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			wantPolls := int32(1)
			if isRollback {
				wait, err := c.CoordinateRollback(ctx, rollback, rollback, func(context.Context) (string, error) { return invocation, nil })
				if err != nil {
					t.Fatal(err)
				}
				got, err := wait(ctx, invocation)
				if name == "rollback" {
					if err != nil || !got.Matches(rollback, invocation) {
						t.Fatal("missing rollback confirmation", err)
					}
				} else if err == nil || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
					t.Fatal("unexpected rollback confirmation")
				}
			} else {
				wait, err := c.CoordinateUpgrade(ctx, forward, forward)
				if name == "registration_failure" || name == "early_confirmation" {
					if err == nil || wait != nil {
						t.Fatal("accepted invalid registration")
					}
					wantPolls = 0
				} else {
					if err != nil {
						t.Fatal(err)
					}
					got, err := wait(ctx)
					if name == "pending" {
						wantPolls = 2
					}
					if name == "pending" || name == "forward" {
						if err != nil || !got.Matches(forward.HeartbeatAttempt) {
							t.Fatal("missing confirmation", err)
						}
					} else if err == nil || got != (upgradegrant.HeartbeatConfirmation{}) {
						t.Fatal("unexpected confirmation")
					}
					if _, err := wait(ctx); err == nil {
						t.Fatal("repeat wait accepted")
					}
					if name == "unauthorized" && c.authenticated() == nil {
						t.Fatal("rejected session retained")
					}
				}
			}
			if registrations.Load() != 1 || polls.Load() != wantPolls {
				t.Fatal("unexpected registration or poll count", registrations.Load(), polls.Load())
			}
		})
	}
}
