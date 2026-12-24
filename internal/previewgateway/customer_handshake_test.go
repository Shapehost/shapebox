package previewgateway

import (
	"context"
	"crypto/tls"
	"testing"
	"time"
)

func TestCustomerHandshakeLimits(t *testing.T) {
	now := time.Now()
	const peer = "192.0.2.1:123"

	t.Run("client before anonymous global", func(t *testing.T) {
		limits := smallPreviewLimits()
		limits.Client.Burst = 1
		limits.AnonymousGlobal.Burst = 3
		h := newHandshakeLimits(limits)
		check := func(remote string, at time.Time, want bool) {
			t.Helper()
			if got := h.admit(t.Context(), remote, at); got != want {
				t.Fatalf("admit(%s, +%s) = %t, want %t", remote, at.Sub(now), got, want)
			}
		}
		check(peer, now, true)
		check("192.0.2.1:456", now, false)
		check("[::ffff:192.0.2.1]:123", now, false)
		check("[2001:db8:1:2::1]:443", now, true)
		check("[2001:db8:1:2::2]:444", now, false)
		// Client refusals must leave the last global token available.
		check("[2001:db8:1:3::1]:123", now, true)
		check("192.0.2.2:123", now, false)
		check(peer, now.Add(time.Second), true)
		check("192.0.2.3:123", now.Add(time.Second), false)
	})

	t.Run("already canceled", func(t *testing.T) {
		limits := smallPreviewLimits()
		limits.Client.Burst = 1
		h := newHandshakeLimits(limits)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if h.admit(ctx, peer, now) || !h.admit(t.Context(), peer, now) {
			t.Fatal("canceled handshake admitted or charged")
		}
	})

	t.Run("capacity and release", func(t *testing.T) {
		limits := smallPreviewLimits()
		limits.Client.Burst = 10000
		limits.AnonymousGlobal.Burst = 10000
		h := newHandshakeLimits(limits)
		var cancelFirst context.CancelFunc
		for i := range PreviewStreamCapacity {
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			if i == 0 {
				cancelFirst = cancel
			}
			if !h.admit(ctx, peer, now) {
				t.Fatalf("slot %d refused", i+1)
			}
		}
		result := make(chan bool, 1)
		ctx := t.Context()
		go func() { result <- h.admit(ctx, peer, now) }()
		select {
		case ok := <-result:
			if ok {
				t.Fatal("admitted above capacity")
			}
		case <-time.After(time.Second):
			t.Fatal("admission blocked at capacity")
		}

		cancelFirst()
		// Context cancellation releases the slot asynchronously.
		deadline := time.After(time.Second)
		for !h.admit(ctx, peer, now) {
			select {
			case <-deadline:
				t.Fatal("canceled handshake did not release its slot")
			case <-time.After(time.Millisecond):
			}
		}
		if h.admit(ctx, peer, now) {
			t.Fatal("one cancellation released multiple slots")
		}
	})
}

func TestCustomerHandshakeLifetime(t *testing.T) {
	for _, stage := range []string{"certificate", "verification"} {
		for _, timing := range []string{"live", "before", "during"} {
			t.Run(stage+"/"+timing, func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				calls := 0
				check := func() {
					calls++
					if timing == "during" {
						stop()
					}
				}
				cert := &tls.Certificate{}
				cfg, err := bindHandshakeLifetime(ctx, &tls.Config{
					GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
						check()
						return cert, nil
					},
					VerifyConnection: func(tls.ConnectionState) error {
						check()
						return nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				wantCalls := 1
				if timing == "before" {
					stop()
					wantCalls = 0
				}
				if stage == "certificate" {
					var got *tls.Certificate
					got, err = cfg.GetCertificate(&tls.ClientHelloInfo{})
					if timing == "live" && got != cert || timing != "live" && got != nil {
						t.Fatal("unexpected certificate result")
					}
				} else {
					err = cfg.VerifyConnection(tls.ConnectionState{})
				}
				if calls != wantCalls || timing == "live" && err != nil || timing != "live" && err != errUnavailable {
					t.Fatalf("callbacks %d, error %v", calls, err)
				}
			})
		}
	}
}
