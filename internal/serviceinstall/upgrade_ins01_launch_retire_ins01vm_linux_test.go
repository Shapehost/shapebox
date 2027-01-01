//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestINS01ExchangeRetirement(t *testing.T) {
	for _, mode := range []string{"valid", "before-start", "wrong-review", "extra-field", "bad-terminal", "bad-seal", "empty-review", "absent-authority", "undelivered"} {
		t.Run(mode, func(t *testing.T) {
			ctx, a, b := ins01TestRelays(t)
			ctx, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
			defer cancel()
			owner, child := newINS01Exchange(a), newINS01Exchange(b)
			if mode != "before-start" {
				owner.sequence, child.sequence = 1, 1
			}
			reviewed := hash([]byte("review"))
			q := ins01LaunchChallenge{Role: ins01EndWitnesses, Reviewed: reviewed}
			answer := func(step context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
				if q.Role != "issuer" || q.Reviewed != reviewed {
					return ins01LaunchAnswer{}, ErrRecoveryRequired
				}
				return ins01LaunchAnswer{Query: q, Head: &upgradeIssuerHead{Count: 1, SHA256: reviewed}, Signature: bytes.Repeat([]byte{7}, 64)}, nil
			}
			if mode == "absent-authority" {
				answer = nil
			}
			if mode == "empty-review" {
				reviewed = ""
			}
			done := make(chan error, 1)
			go func() {
				if mode == "bad-terminal" || mode == "bad-seal" || mode == "undelivered" {
					err := ins01Serve(ctx, owner, false, func(ctx context.Context, r ins01LaunchChallenge) (ins01LaunchAnswer, error) {
						out := ins01LaunchAnswer{Query: r}
						if mode == "bad-terminal" {
							out.Signature = []byte{}
						}
						return out, nil
					})
					if mode == "bad-seal" && err == nil {
						err = stageSend(ctx, a.socket, []byte{1})
					}
					done <- err
					return
				}
				done <- owner.serveWitnesses(ctx, reviewed, answer)
			}()

			var err error
			switch mode {
			case "valid":
				query := ins01LaunchChallenge{Role: "issuer", Reviewed: reviewed}
				if _, err := child.forward(ctx, query); err != nil {
					t.Fatal("normal witness")
				}
				err = child.closeWitnesses(ctx, reviewed)
			case "wrong-review":
				err = child.closeWitnesses(ctx, hash([]byte("drift")))
			case "extra-field":
				q.Node = "extra"
				_, err = ins01Call(ctx, child, false, q, func(ins01LaunchAnswer) bool { return true })
			default:
				err = child.closeWitnesses(ctx, reviewed)
			}
			remote := <-done
			if mode == "valid" {
				if err != nil || remote != nil || !child.closed.Load() || !owner.closed.Load() || child.lost.Load() || owner.lost.Load() || child.last != owner.last || child.sequence != 3 || owner.sequence != 3 {
					t.Fatal("missing retirement")
				}
				if child.closeWitnesses(ctx, reviewed) == nil || owner.serveWitnesses(ctx, reviewed, answer) == nil {
					t.Fatal("replayed retirement")
				}
				return
			}
			if err == nil || !child.lost.Load() {
				t.Fatal("open after refusal")
			}
			synthetic := mode == "bad-terminal" || mode == "bad-seal" || mode == "undelivered"
			if !synthetic && (remote == nil || !owner.lost.Load()) {
				t.Fatal("authority remained open")
			}
		})
	}
}
