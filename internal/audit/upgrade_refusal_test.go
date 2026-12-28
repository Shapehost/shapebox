package audit

import (
	"context"
	"sync"
	"testing"
	"time"
)

func refusalContext(ctx context.Context, actor, session string) context.Context {
	return WithRequest(ctx, Request{UserID: actor, AuthSessionID: session, AuthnMethod: AuthnSession})
}

func TestUpgradeRefusalWindow(t *testing.T) {
	start := time.Now()
	a, b := NewUpgradeRefusals("a"), NewUpgradeRefusals("b")
	first := refusalContext(t.Context(), "a", "one")
	next := refusalContext(t.Context(), "a", "two")
	other := refusalContext(t.Context(), "b", "three")
	check := func(u *UpgradeRefusals, ctx context.Context, node, reason string, elapsed time.Duration, want int64) {
		t.Helper()
		e, emit, err := u.reserve(ctx, node, reason, func() time.Time { return start.Add(elapsed) })
		if err != nil || emit != (want >= 0) || emit && (e.Details["suppressed"] != want || e.TargetID != node) {
			t.Fatalf("at %v: emit=%t, details=%v, error=%v", elapsed, emit, e.Details, err)
		}
	}
	for _, reason := range []string{"throttled", "429", ""} {
		if _, emit, err := a.reserve(first, "node", reason, a.now); emit || err == nil {
			t.Fatal("accepted invalid reason")
		}
	}
	if _, emit, err := a.reserve(other, "node", "conflict", a.now); emit || err == nil {
		t.Fatal("accepted different actor")
	}
	check(a, first, "node", "conflict", 0, 0)
	check(a, next, "another", "conflict", time.Second, -1)
	check(a, next, "another", "unauthorized", time.Second, 0)
	check(b, other, "node", "conflict", time.Second, 0)
	check(a, first, "node", "conflict", time.Minute-time.Nanosecond, -1)
	check(a, next, "another", "conflict", time.Minute, 2)
	check(a, first, "node", "conflict", 2*time.Minute, 0)
}

func TestUpgradeRefusalConcurrent(t *testing.T) {
	u := NewUpgradeRefusals("a")
	ctx := refusalContext(t.Context(), "a", "session")
	now := time.Now()
	const attempts = 64
	sent := make(chan Event, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Go(func() {
			e, emit, err := u.reserve(ctx, "node", "conflict", func() time.Time { return now })
			if err != nil {
				t.Error(err)
			}
			if emit {
				sent <- e
			}
		})
	}
	wg.Wait()
	if len(sent) != 1 {
		t.Fatalf("emitted %d events", len(sent))
	}
	e, emit, err := u.reserve(ctx, "node", "conflict", func() time.Time { return now.Add(time.Minute) })
	if err != nil || !emit || e.Details["suppressed"] != int64(attempts-1) {
		t.Fatal("lost suppression count", e.Details, err)
	}
}
