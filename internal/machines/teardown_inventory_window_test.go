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
