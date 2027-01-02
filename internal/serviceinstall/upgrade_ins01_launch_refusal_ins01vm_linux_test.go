//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// A diagnostic is not a request for a signer, an admission, or a terminal.
// Exercise the same kernel credential checks and chained frames as the
// two rehearsal processes. The malformed cases must not echo any input.
func TestINS01ExchangeRefusal(t *testing.T) {
	for _, mode := range []string{"stage", "stop", "wrong-plan", "extra-fields", "unknown", "response", "before-start"} {
		t.Run(mode, func(t *testing.T) {
			ctx, a, b := ins01TestRelays(t)
			ctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
			defer cancel()
			owner, child := newINS01Exchange(a), newINS01Exchange(b)
			if mode != "before-start" {
				child.sequence, owner.sequence = 1, 1
			}
			reviewed := hash([]byte("review"))
			s := &ins01LaunchSession{phase: "requests", timeline: &ins01LaunchTimeline{draft: &ins01LaunchDraft{reviewed: reviewed}}}
			done := make(chan error, 1)
			go func() {
				var err error
				if mode == "response" {
					err = ins01Serve(ctx, owner, false, func(_ context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
						return ins01LaunchAnswer{Query: q}, nil
					})
				} else {
					err = owner.serveWitnesses(ctx, reviewed, s.answer)
				}
				a.socket.Close()
				done <- err
			}()
			q := ins01LaunchChallenge{Role: "child-pins", Reviewed: reviewed}
			if mode == "stop" {
				q.Role = "child-stop-cgroup"
			}
			var local error
			switch mode {
			case "extra-fields", "unknown":
				if mode == "unknown" {
					q.Role = "child-stop-private-content"
				} else {
					q.Node = "extra"
				}
				_, local = ins01Call(ctx, child, false, q, func(ins01LaunchAnswer) bool { return true })
			default:
				if mode == "wrong-plan" {
					q.Reviewed = hash([]byte("other"))
				}
				local = child.refuse(ctx, q.Reviewed, q.Role)
			}
			remote := <-done
			if local != ErrRecoveryRequired || !child.lost.Load() || child.closed.Load() || owner.closed.Load() ||
				child.closeWitnesses(ctx, reviewed) == nil {
				t.Fatal("diagnostic produced or allowed a terminal")
			}
			if mode != "response" && (remote != ErrRecoveryRequired || !owner.lost.Load()) {
				t.Fatal("serving authority survived refusal")
			}
			if mode == "response" && remote != nil {
				t.Fatal("fixture did not deliver the unexpected positive response")
			}
			expected := "launch-requests"
			if mode == "stage" || mode == "stop" {
				expected = "launch-" + q.Role
				if !s.failed.Load() {
					t.Fatal("child refusal failed to revoke session")
				}
			}
			if got := s.refusal(); got != expected {
				t.Fatalf("got %q, want %q", got, expected)
			}
		})
	}
}

func TestINS01SessionRefusal(t *testing.T) {
	var s *ins01LaunchSession
	if s.refusal() != "launch-installed" {
		t.Fatal("nil session")
	}
	s = &ins01LaunchSession{phase: "accept", timeline: &ins01LaunchTimeline{}}
	if s.refusal() != "launch-unreserved" {
		t.Fatal("missing reservation")
	}
	s.timeline.pin.occupied = new(atomic.Bool)
	s.timeline.pin.occupied.Store(true)
	if s.refusal() != "launch-accept" {
		t.Fatal("reserved owner")
	}
	s.phase = "child-private-value"
	if s.refusal() != "launch-installed" || ins01ChildFailure(s.phase) || ins01ChildFailure("inventory") || ins01ChildFailure(ins01EndWitnesses) {
		t.Fatal("unreviewed or authorizing stage")
	}
	s.announced.Store(true)
	if s.refusal() != "launch-data-held" {
		t.Fatal("missing holder")
	}
	s.timeline.record.Store(&reservedUpgradeIntent{})
	if s.refusal() != "launch-observed-intent" {
		t.Fatal("missing intent")
	}
	s.timeline.failed.Store(true)
	if s.refusal() != "launch-stage-guard" {
		t.Fatal("missing guard")
	}
}
