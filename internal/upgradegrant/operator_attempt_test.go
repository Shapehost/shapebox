package upgradegrant

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type attemptFrames struct {
	write  func([]byte) error
	read   func() ([]byte, error)
	closed atomic.Bool
}

func (s *attemptFrames) Close() error                            { s.closed.Store(true); return nil }
func (s *attemptFrames) Write(_ context.Context, b []byte) error { return s.write(b) }
func (s *attemptFrames) Read(_ context.Context) ([]byte, error)  { return s.read() }

func TestOperatorAttempt(t *testing.T) {
	for _, name := range []string{"forward", "rollback", "invalid", "unbounded", "expired", "future", "wrong_arm", "early", "supply_invocation", "missing_invocation", "invalid_invocation", "lost_poll", "lost_result", "wrong_id", "wrong_direction", "pending", "wrong_generation", "wrong_restart", "stale", "future_reply", "cancel", "late_cancel", "closed", "pins_changed"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			f, r := coordinationFixtures()
			now := time.Now().UTC().Truncate(time.Second)
			f.Intent, f.Expires = now.Add(-time.Minute), now.Add(time.Hour)
			r.Intent, r.RollbackIntent, r.Expires = f.Intent, now.Add(-time.Second), f.Expires
			original := r
			req := CoordinationRegistration{Rollback: &r}
			id, inv := strings.Repeat("a", 32), strings.Repeat("d", 32)
			input := inv
			switch name {
			case "forward", "supply_invocation":
				req = CoordinationRegistration{Forward: &f}
				if name == "forward" {
					input = ""
				}
			case "invalid":
				req = CoordinationRegistration{}
			case "expired":
				r.Expires = now
			case "future":
				r.RollbackIntent = now.Add(time.Minute)
			case "unbounded":
				ctx = context.Background()
			case "missing_invocation":
				input = ""
			case "invalid_invocation":
				input = "bad"
			}
			writes, reads := 0, 0
			stream := &attemptFrames{}
			stream.write = func(raw []byte) error {
				writes++
				if writes == 1 {
					if _, ok := ParseCoordinationRegistration(raw); !ok {
						t.Fatal("registration")
					}
					if name == "pins_changed" {
						r.Sequence++
					}
				} else {
					p, ok := ParseCoordinationPoll(raw)
					if !ok || writes != 2 || p.ID != id || p.Invocation != input {
						t.Fatal("poll")
					}
					if name == "lost_poll" {
						return errOperatorStream
					}
				}
				return nil
			}
			stream.read = func() ([]byte, error) {
				reads++
				result := CoordinationResult{ID: id}
				if reads == 1 {
					if name == "early" {
						result.Forward = &HeartbeatConfirmation{f.HeartbeatAttempt, time.Now().UTC()}
					}
					if name == "wrong_arm" {
						return []byte("{}"), nil
					}
				} else {
					if reads != 2 {
						t.Fatal("repeated read")
					}
					accepted := time.Now().UTC()
					result.Rollback = &RollbackHeartbeatConfirmation{original, inv, accepted}
					switch name {
					case "lost_result":
						return nil, errOperatorStream
					case "forward", "wrong_direction":
						result.Forward = &HeartbeatConfirmation{f.HeartbeatAttempt, accepted}
						result.Rollback = nil
					case "pending":
						result.Rollback = nil
					case "wrong_id":
						result.ID = inv
					case "wrong_generation":
						result.Rollback.Registration.Generation = strings.Repeat("f", 64)
					case "wrong_restart":
						result.Rollback.Invocation = id
					case "stale":
						result.Rollback.AcceptedAt = original.RollbackIntent
					case "future_reply":
						result.Rollback.AcceptedAt = accepted.Add(time.Minute)
					case "late_cancel":
						cancel()
					}
				}
				return json.Marshal(result)
			}
			a, err := armOperator(ctx, stream, req)
			switch name {
			case "invalid", "unbounded", "expired", "future", "early", "wrong_arm":
				if err == nil || a != nil || !stream.closed.Load() {
					t.Fatal("accepted uncertain arm")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if name == "cancel" {
				cancel()
			}
			if name == "closed" {
				a.Close()
			}
			copy := *a
			got, err := a.Confirm(t.Context(), input)
			if name == "forward" || name == "rollback" || name == "pins_changed" {
				if err != nil || !got.Valid() || got.ID != id {
					t.Fatal("missing confirmation", err)
				}
			} else if err == nil || got != (CoordinationResult{}) {
				t.Fatal("uncertain confirmation")
			}
			n := writes
			if _, err := copy.Confirm(t.Context(), input); err == nil || writes != n || !stream.closed.Load() {
				t.Fatal("duplicate claim or leak")
			}
		})
	}
}
