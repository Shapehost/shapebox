//go:build unix

package machines

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestQualifiedCustodyFinalLookup(t *testing.T) {
	for _, name := range []string{"before expiry", "at expiry"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
				defer cancel()
				r, anchor := restartCustodyFixture(t)
				current, sign := r.Current, r.Sign
				reads, signatures := 0, 0
				r.Sign = func(ctx context.Context, message []byte) ([]byte, error) {
					signatures++
					return sign(ctx, message)
				}
				r.Current = func(ctx context.Context) ([32]byte, error) {
					reads++
					if reads == 5 {
						wait := time.Until(time.Unix(anchor.Expected.ExpiresAt, 0))
						if name == "before expiry" {
							wait -= time.Nanosecond
						}
						time.Sleep(wait)
					}
					return current(ctx)
				}
				proof, sig, err := r.reply(ctx, [32]byte{1})
				if reads != 5 || signatures != 1 || ctx.Err() != nil {
					t.Fatal("expected final digest read after signing with a live caller", reads, signatures, ctx.Err())
				}
				if name == "before expiry" {
					if err != nil || proof == (pairedCustodyProof{}) || len(sig) == 0 {
						t.Fatal("refused unexpired proof", err)
					}
				} else if err != ErrConflict || proof != (pairedCustodyProof{}) || sig != nil {
					t.Fatal("released a proof after export expiry", err)
				}
			})
		})
	}
}
