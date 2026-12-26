package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Exercise the enrolled client, persisted sequence and mutual TLS transport.
// A deferred qualification makes the order of the two operations observable.
func TestUpgradeHeartbeatAcknowledgement(t *testing.T) {
	for _, name := range []string{
		"acknowledged", "ordinary", "wrong_node", "wrong_sequence", "missing_probe", "changed_probe",
		"missing_pending", "missing_generation", "changed_generation", "changed_plan", "changed_authorization",
		"unknown_member", "wrong_case", "alias", "duplicate_sequence", "other_node", "other_state", "other_sequence",
		"preflight_changed", "wrong_status", "lost_reply", "publish_failure",
	} {
		t.Run(name, func(t *testing.T) {
			observation := testQualificationObservation()
			want := upgradegrant.HeartbeatAck{
				Version: 1, Node: commandTestNode, Invocation: "fedcba9876543210fedcba9876543210",
				Generation: observation.SHA256, Sequence: 1,
				Pending: upgradegrant.Pending{Authorization: strings.Repeat("b", 64), Plan: strings.Repeat("c", 64)},
			}
			var posts, published, challenges atomic.Int32
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/nodes/qualification/challenge" {
					challenges.Add(1)
					if name != "ordinary" && published.Load() != 1 {
						t.Error("qualification started before acknowledgement publication")
					}
					http.Error(w, "deferred", http.StatusServiceUnavailable)
					return
				}
				if r.Method != http.MethodPost || r.URL.Path != "/v1/nodes/heartbeat" || posts.Add(1) != 1 {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					http.Error(w, "unexpected", http.StatusBadRequest)
					return
				}
				var req struct {
					Sequence     int64                      `json:"sequence"`
					Capabilities map[string]json.RawMessage `json:"capabilities"`
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || json.Unmarshal(body, &req) != nil || req.Sequence != want.Sequence ||
					bytes.Contains(body, []byte("invocation_id")) || bytes.Contains(body, []byte(want.Invocation)) {
					t.Error("invalid heartbeat or local invocation on wire")
				}
				caps := req.Capabilities
				var generation string
				if json.Unmarshal(caps["host_generation_sha256"], &generation) != nil || generation != want.Generation {
					t.Error("missing observed generation")
				}
				if name == "ordinary" {
					if _, present := caps["service_upgrade"]; present {
						t.Error("ordinary heartbeat exposed an upgrade")
					}
				} else if pending, ok := upgradegrant.ParsePending(caps["service_upgrade"]); !ok || pending != want.Pending {
					t.Error("request did not bind the exact pending attempt")
				}
				ack := map[string]any{"id": want.Node, "state": "Validating", "sequence": req.Sequence, "capabilities": caps}
				switch name {
				case "ordinary":
					delete(ack, "capabilities")
				case "missing_pending":
					delete(caps, "service_upgrade")
				case "missing_generation":
					delete(caps, "host_generation_sha256")
				case "changed_generation":
					caps["host_generation_sha256"], _ = json.Marshal(strings.Repeat("e", 64))
				case "changed_plan", "changed_authorization":
					p := want.Pending
					if name == "changed_plan" {
						p.Plan = strings.Repeat("d", 64)
					} else {
						p.Authorization = strings.Repeat("d", 64)
					}
					caps["service_upgrade"], _ = json.Marshal(p)
				case "unknown_member":
					caps["service_upgrade"] = bytes.Replace(caps["service_upgrade"], []byte("{"), []byte(`{"outcome":"completed",`), 1)
				case "wrong_case":
					caps["service_upgrade"] = bytes.Replace(caps["service_upgrade"], []byte("plan_sha256"), []byte("Plan_sha256"), 1)
				case "alias":
					ack["ID"] = want.Node
				case "other_node":
					ack["id"] = strings.Repeat("d", 32)
				case "other_state":
					ack["state"] = "Revoked"
				case "other_sequence":
					ack["sequence"] = 2
				case "wrong_status":
					w.WriteHeader(http.StatusAccepted)
				case "lost_reply":
					// The server received the POST but lost its reply.
					panic(http.ErrAbortHandler)
				}
				raw, err := json.Marshal(ack)
				if err != nil {
					t.Error(err)
					return
				}
				if name == "duplicate_sequence" {
					raw = append([]byte(`{"sequence":2,`), raw[1:]...)
				}
				w.Write(raw)
			}))
			client := func() *Client {
				c := open()
				c.cfg.HelperSocket, c.cfg.AutoQualification = "/fixture", true
				c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
				c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
					if name == "missing_probe" {
						return hostruntime.GenerationObservation{}, errors.New("generation unavailable")
					}
					return observation, nil
				}, c.qualificationSmoke)
				return c
			}
			c := client()
			defer func() { c.Close() }()
			u := &upgradeHeartbeat{expected: want, preflight: func(context.Context) bool { return name != "preflight_changed" }, publish: func(ctx context.Context, got upgradegrant.HeartbeatAck, checkIdentity func() error) error {
				if checkIdentity() != nil {
					t.Fatal("unexpected identity change")
				}
				if published.Add(1) != 1 || got != want || ctx.Err() != nil || posts.Load() != 1 || challenges.Load() != 0 {
					t.Fatal("unexpected acknowledgement or callback order")
				}
				if !c.mu.TryLock() {
					t.Fatal("publisher called under identity lock")
				}
				progress, seq := c.state.Qualification, c.state.Sequence
				c.mu.Unlock()
				if progress != nil || seq != want.Sequence {
					t.Fatal("publication must follow persistence and precede qualification")
				}
				if name == "publish_failure" {
					return errors.New("publication failed")
				}
				return nil
			}}
			var expectedSequence int64 = 1
			var expectedPosts int32 = 1
			switch name {
			case "wrong_node":
				u.expected.Node = strings.Repeat("f", 32)
				expectedSequence, expectedPosts = 0, 0
			case "wrong_sequence":
				u.expected.Sequence++
				expectedSequence, expectedPosts = 0, 0
			case "missing_probe", "preflight_changed":
				expectedPosts = 0
			case "changed_probe":
				u.expected.Generation = strings.Repeat("e", 64)
				expectedPosts = 0
			}
			var err error
			if name == "ordinary" {
				err = c.Heartbeat(t.Context())
			} else {
				err = c.heartbeat(t.Context(), u)
			}
			accepted := name == "acknowledged" || name == "ordinary"
			if err == nil || HeartbeatAccepted(err) != accepted || (accepted && !Retryable(err)) ||
				(name == "publish_failure" && Retryable(err)) {
				t.Fatalf("unexpected heartbeat result %v", err)
			}
			var expectedPublish, expectedChallenges int32
			if name == "acknowledged" || name == "publish_failure" {
				expectedPublish = 1
			}
			if accepted {
				expectedChallenges = 1
			}
			c.Close()
			c = client()
			if c.state.Sequence != expectedSequence {
				t.Fatalf("persisted sequence %d, want %d", c.state.Sequence, expectedSequence)
			}
			if name == "acknowledged" || name == "lost_reply" || name == "publish_failure" {
				if err := c.heartbeat(t.Context(), u); err == nil || HeartbeatAccepted(err) || c.state.Sequence != expectedSequence {
					t.Fatal("replayed the same attempt after restart", err)
				}
			}
			if posts.Load() != expectedPosts || published.Load() != expectedPublish || challenges.Load() != expectedChallenges {
				t.Fatalf("got %d posts, %d publications, %d qualification challenges", posts.Load(), published.Load(), challenges.Load())
			}
		})
	}
}
