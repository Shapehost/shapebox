//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Only the fixture supervisor may provision both sides of the comparison.
func fixtureDisclosureReviewer(t *testing.T, pins []retainedDisclosurePin, read retainedDisclosureSource) teardownproof.RetainedDisclosureCheck {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	retained := slices.Clone(pins)
	return retainedDisclosureReviewer(pins, read, retainedDisclosureCustody{key: [32]byte(pub), fetch: func(ctx context.Context, nonce [32]byte) ([]byte, error) {
		msg, err := retainedDisclosureMessage(retained, [32]byte(pub), nonce)
		if err != nil {
			return nil, err
		}
		return ed25519.Sign(priv, msg), nil
	}})
}
