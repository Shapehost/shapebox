//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"net/http"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// PairedHTTPFixture exercises the issuer HTTP boundary without a store or
// signer. It can replay only one precomputed fixture response for these bytes.
func PairedHTTPFixture(ctx context.Context, local teardownproof.PairedChallenge, nonce [32]byte, signature []byte) http.Handler {
	h := &pairedChallengeHandler{opening: ctx, local: local, selection: pairedIssuerSelection{purpose: local.Purpose}}
	expected, err := local.Encode(nonce)
	reply := bytes.Clone(signature)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.serve(w, r, func(_ context.Context, raw []byte) (teardownproof.PairedRevalidation, []byte, error) {
			if err != nil || !bytes.Equal(raw, expected) {
				return teardownproof.PairedRevalidation{}, nil, ErrConflict
			}
			return local.Expected, bytes.Clone(reply), nil
		})
	})
}

// PairedRelayFixture retains the HTTP validation and signature check.
// Only the test supervisor can forward matching bytes to the SQL parent.
func PairedRelayFixture(ctx context.Context, local teardownproof.PairedChallenge, certificate, key [32]byte, relay func(context.Context, []byte) ([]byte, error)) http.Handler {
	step := pairedHTTPExchange{opening: ctx, local: local, certificate: certificate, responseKey: key, used: new(atomic.Bool)}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		step.serve(w, r, func(ctx context.Context, raw []byte) (teardownproof.PairedRevalidation, []byte, error) {
			sig, err := relay(ctx, raw)
			return local.Expected, sig, err
		})
	})
}
