package machines

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"
)

func TestTeardownRevalidationWindow(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	approved := approvedTeardownExport{issued: 100, expires: 200}
	for _, tc := range []struct {
		name          string
		when          string
		wall          int64
		checks, signs int
		allow         bool
	}{
		{"inclusive start", "start", 100, 2, 1, true},
		{"last second", "second read", 199, 2, 1, true},
		{"before issue", "start", 99, 0, 0, false},
		{"expired", "start", 200, 0, 0, false},
		{"rollback before sign", "first read", 99, 1, 0, false},
		{"expiry before sign", "first read", 200, 1, 0, false},
		{"rollback while signing", "sign", 99, 1, 1, false},
		{"expiry while signing", "sign", 200, 1, 1, false},
		{"rollback after sign", "second read", 99, 2, 1, false},
		{"expiry after sign", "second read", 200, 2, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			wall := int64(150)
			advance := func(step string) {
				if step == tc.when {
					wall = tc.wall
				}
			}
			advance("start")
			clock := func() time.Time { return time.Unix(wall, 0) }
			checks, signs := 0, 0
			check := func() bool {
				checks++
				if checks == 1 {
					advance("first read")
				} else {
					advance("second read")
				}
				return true
			}
			sign := func(_ context.Context, b []byte) ([]byte, error) {
				signs++
				advance("sign")
				return ed25519.Sign(priv, b), nil
			}
			msg := []byte("test")
			sig, err := approved.signRevalidation(ctx, [32]byte(pub), msg, sign, check, clock)
			if checks != tc.checks || signs != tc.signs {
				t.Fatalf("checks=%d signs=%d", checks, signs)
			}
			if tc.allow {
				if err != nil || !ed25519.Verify(pub, msg, sig) {
					t.Fatal("missing response", err)
				}
			} else if err != ErrConflict || sig != nil {
				t.Fatal("expected refusal without signature", err)
			}
		})
	}
}

// Report a deadline with no timer. A timer may not have delivered its
// cancellation when a witness returns at the deadline.
type teardownDeadlineOnly struct {
	context.Context
	at time.Time
}

func (c teardownDeadlineOnly) Deadline() (time.Time, bool) { return c.at, true }

func TestTeardownReleaseWindow(t *testing.T) {
	ctx := t.Context()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	start := time.Unix(100, 123456000)
	end := start.Add(time.Minute)
	window := teardownReleaseWindow{start: start, end: end}
	early := teardownDeadlineOnly{ctx, start.Add(time.Second)}
	for _, tc := range []struct {
		name string
		ctx  context.Context
		now  time.Time
		want bool
	}{
		{"rollback before login", ctx, start.Add(-time.Nanosecond), false},
		{"login", ctx, start, true},
		{"before expiry", ctx, end.Add(-time.Nanosecond), true},
		{"expiry", ctx, end, false},
		{"after expiry", ctx, end.Add(time.Nanosecond), false},
		{"before caller deadline", early, early.at.Add(-time.Nanosecond), true},
		{"caller deadline without cancellation", early, early.at, false},
		{"canceled", canceled, start, false},
		{"nil context", nil, start, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := window.liveAt(tc.ctx, tc.now); got != tc.want {
				t.Fatalf("liveAt = %v, want %v", got, tc.want)
			}
		})
	}
	for _, invalid := range []teardownReleaseWindow{{}, {start, start}, {end, start}} {
		if invalid.liveAt(ctx, start) {
			t.Fatal("empty or inverted release window accepted")
		}
	}
}
