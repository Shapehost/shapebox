// Test overlay only. The ordinary node package exposes no witness adapter.
package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// AssignmentLoopbackReader exercises the private reader against a synthetic
// authority carrying the exact head returned by the control-plane review.
func AssignmentLoopbackReader(t *testing.T, ctx context.Context, head teardownproof.AssignmentHead,
	witness, inventory, execution ed25519.PublicKey,
	fetch func(context.Context, string, [32]byte) (teardownproof.AssignmentAnchor, []byte, error),
	disabled *bool) func() bool {
	authority := inventoryAuthority{NodeID: head.Anchor.NodeID, InstallPlanSHA256: head.Anchor.InstallPlanSHA256,
		OrdinaryAssignments: head, PlatformAdmin: true, PublicKey: inventory,
		Qualification: inventoryQualification{strings.Repeat("a", 32), base64.RawURLEncoding.EncodeToString(execution)}}
	source := (inventoryWitness{key: witness, fetch: fetch}).source(ctx, func(context.Context) (inventoryAuthority, error) {
		authority.Disabled = *disabled
		return authority, nil
	}, head)
	return func() bool {
		observed, err := source()
		if err != nil {
			if err != errInventoryPreview || !reflect.DeepEqual(observed, inventoryAuthority{}) {
				t.Fatal("failure returned authority")
			}
			return false
		}
		if !reflect.DeepEqual(observed, authority) {
			t.Fatal("wrong authority returned")
		}
		return true
	}
}
