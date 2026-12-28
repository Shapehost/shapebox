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

type testInstallerStream struct {
	read   func(context.Context) ([]byte, error)
	write  func(context.Context, []byte) error
	closes int
}

func (s *testInstallerStream) Read(ctx context.Context) ([]byte, error)  { return s.read(ctx) }
func (s *testInstallerStream) Write(ctx context.Context, b []byte) error { return s.write(ctx, b) }
func (s *testInstallerStream) Close() error                              { s.closes++; return nil }

func TestServeUpgradeOperator(t *testing.T) {
	for _, name := range []string{"forward", "rollback", "read", "invalid", "wrong_direction", "changed_review", "wrong_plan", "missing_observer", "missing_store", "register", "arm", "poll_lost", "wrong_id", "missing_invocation", "extra_invocation", "wrong_invocation", "confirm", "retain", "changed_process", "demoted", "canceled", "reply"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			f := coordinatorFixture()
			r := upgradegrant.RollbackHeartbeatRegistration{
				Node: f.Node, Certificate: f.Certificate, Expires: f.Expires, Sequence: f.Sequence, Generation: f.Generation, SourceGeneration: f.SourceGeneration,
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: strings.Repeat("7", 64), PlanSHA256: f.Pending.Plan, AuthorizationSHA256: f.Pending.Authorization},
				IssuerHeadSHA256: strings.Repeat("8", 64), RollbackIntentSHA256: strings.Repeat("9", 64), Intent: f.Intent, RollbackIntent: f.Intent.Add(time.Second),
			}
			restoring := name != "forward" && name != "extra_invocation"
			id, invocation := strings.Repeat("b", 32), strings.Repeat("c", 32)
			expected := upgradegrant.CoordinationRegistration{Forward: &f}
			if restoring {
				expected = upgradegrant.CoordinationRegistration{Rollback: &r}
			}
			reviewed := expected
			if restoring {
				copy := r
				reviewed.Rollback = &copy
			}
			path := "/v1/nodes/" + f.Node + "/upgrade-heartbeat/"
			var registrations, polls atomic.Int32
			var retained atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == "POST" && req.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				if cookie, err := req.Cookie("shapebox-dev"); err != nil || cookie.Value != "secret-cookie" {
					t.Error("missing administrator session")
					w.WriteHeader(401)
					return
				}
				if req.Method == "GET" && req.URL.Path == "/v1/session" {
					admin := name != "demoted" || !retained.Load()
					json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "user1", "platform_admin": admin}, "csrf": "secret-csrf", "expires_at": time.Now().Add(time.Hour)})
					return
				}
				if req.Method != "POST" || req.Header.Get("X-CSRF-Token") != "secret-csrf" || req.Header.Get("Origin") != "http://"+req.Host {
					t.Error("missing authenticated request")
					w.WriteHeader(403)
					return
				}
				raw, err := io.ReadAll(req.Body)
				if err != nil {
					t.Error(err)
					return
				}
				result := upgradegrant.CoordinationResult{ID: id}
				switch req.RequestURI {
				case path + "register":
					registrations.Add(1)
					want, _ := json.Marshal(expected)
					if !bytes.Equal(raw, want) {
						t.Error("unexpected registration")
					}
					if name == "register" {
						w.WriteHeader(503)
						return
					}
				case path + "confirm":
					polls.Add(1)
					poll, ok := upgradegrant.ParseCoordinationPoll(raw)
					if !ok || poll.ID != id || restoring && poll.Invocation != invocation || !restoring && poll.Invocation != "" {
						t.Error("unexpected issuer poll")
					}
					if name == "confirm" {
						w.WriteHeader(503)
						return
					}
					now := time.Now().In(time.FixedZone("operator", 3600))
					if restoring {
						copy := r
						copy.Intent, copy.RollbackIntent, copy.Expires = r.Intent.In(now.Location()), r.RollbackIntent.In(now.Location()), r.Expires.In(now.Location())
						result.Rollback = &upgradegrant.RollbackHeartbeatConfirmation{Registration: copy, Invocation: invocation, AcceptedAt: now}
					} else {
						result.Forward = &upgradegrant.HeartbeatConfirmation{Attempt: f.HeartbeatAttempt, AcceptedAt: now}
					}
				default:
					t.Error("unexpected endpoint")
					w.WriteHeader(404)
					return
				}
				response, err := json.Marshal(result)
				if err != nil {
					t.Error(err)
					return
				}
				w.Write(response)
			}))
			t.Cleanup(server.Close)
			client := openTest(t, server.URL, privateDir(t))
			if err := client.Login(ctx, "a@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			var reads, writes, observations int
			var handle string
			var saved upgradegrant.RollbackHeartbeatConfirmation
			stream := &testInstallerStream{}
			stream.read = func(step context.Context) ([]byte, error) {
				deadline, ok := step.Deadline()
				original, _ := ctx.Deadline()
				if !ok || deadline.After(original) || step.Err() != nil {
					t.Fatal("extended startup budget")
				}
				reads++
				switch reads {
				case 1:
					proposal := expected
					switch name {
					case "read":
						return nil, io.EOF
					case "invalid":
						return []byte("{}"), nil
					case "wrong_direction":
						proposal = upgradegrant.CoordinationRegistration{Forward: &f}
					case "wrong_plan", "changed_review":
						copy := r
						copy.Binding.PlanSHA256 = strings.Repeat("d", 64)
						proposal.Rollback = &copy
						if name == "changed_review" {
							*reviewed.Rollback = copy
						}
					}
					return json.Marshal(proposal)
				case 2:
					if handle == "" {
						t.Fatal("poll before registration")
					}
					poll := upgradegrant.CoordinationPoll{ID: handle}
					if restoring {
						poll.Invocation = invocation
					}
					switch name {
					case "poll_lost":
						return nil, io.EOF
					case "wrong_id":
						poll.ID = id
					case "missing_invocation":
						poll.Invocation = ""
					case "extra_invocation":
						poll.Invocation = invocation
					case "wrong_invocation":
						poll.Invocation = id
					}
					return json.Marshal(poll)
				default:
					t.Fatal("repeated stream read")
					return nil, io.EOF
				}
			}
			stream.write = func(step context.Context, b []byte) error {
				writes++
				result, ok := upgradegrant.ParseCoordinationResult(b)
				if !ok || result.ID == id || bytes.Contains(b, []byte("secret-")) || step.Err() != nil {
					t.Fatal("invalid installer reply")
				}
				switch writes {
				case 1:
					if result.Forward != nil || result.Rollback != nil || registrations.Load() != 1 || polls.Load() != 0 {
						t.Fatal("invalid arm response")
					}
					handle = result.ID
					if name == "arm" {
						return io.ErrClosedPipe
					}
				case 2:
					if result.ID != handle || polls.Load() != 1 {
						t.Fatal("wrong confirmation handle")
					}
					if restoring {
						if result.Rollback == nil || *result.Rollback != saved || !retained.Load() || observations != 3 {
							t.Fatal("released without retained confirmation and final observation")
						}
					} else if result.Forward == nil || !result.Forward.Matches(f.HeartbeatAttempt) || result.Forward.AcceptedAt.Location() != time.UTC {
						t.Fatal("wrong forward reply")
					}
					if name == "reply" {
						return io.ErrClosedPipe
					}
				default:
					t.Fatal("repeated write")
				}
				return nil
			}
			observe := func(context.Context) (string, error) {
				observations++
				if name == "changed_process" && retained.Load() {
					return id, nil
				}
				return invocation, nil
			}
			retain := func(_ context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
				if !restoring || observations != 2 || !c.Matches(r, invocation) || c.Registration != r || c.AcceptedAt.Location() != time.UTC || !retained.CompareAndSwap(false, true) {
					t.Fatal("invalid operator retention")
				}
				saved = c
				if name == "retain" {
					return io.ErrClosedPipe
				}
				if name == "canceled" {
					cancel()
				}
				return nil
			}
			if name == "missing_observer" {
				observe = nil
			}
			if name == "missing_store" {
				retain = nil
			}
			err := client.serveUpgradeOperator(ctx, stream, reviewed, observe, retain)
			wantRegs, wantPolls, wantWrites := int32(1), int32(1), 1
			switch name {
			case "read", "invalid", "wrong_direction", "changed_review", "wrong_plan", "missing_observer", "missing_store":
				wantRegs, wantPolls, wantWrites = 0, 0, 0
			case "register":
				wantPolls, wantWrites = 0, 0
			case "arm", "poll_lost", "wrong_id", "missing_invocation", "extra_invocation", "wrong_invocation":
				wantPolls = 0
			case "forward", "rollback", "reply":
				wantWrites = 2
			}
			success := name == "forward" || name == "rollback"
			if success != (err == nil) || !success && err != errCoordinator || stream.closes != 1 || writes != wantWrites || registrations.Load() != wantRegs || polls.Load() != wantPolls {
				t.Fatalf("unexpected operator outcome %v, closes %d, writes %d, registrations %d, polls %d", err, stream.closes, writes, registrations.Load(), polls.Load())
			}
		})
	}
}
