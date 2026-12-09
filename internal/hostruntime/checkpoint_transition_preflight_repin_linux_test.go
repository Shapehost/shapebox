//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// TestAssembleTransitionEvidenceRefusesPreflightDigestDrift runs the helper's
// I.2 assembly (the code behind POST /v1/linux-runtime/transition-evidence)
// over protected, signed captures. The target is a fresh renewal on the target
// helper (epoch 3) whose generations differ from the fixture's accepted target
// only in PreflightPolicySHA256, which is what W4's handoff did to every B2
// capture (M5 W5 I.2, docs/m5-transition-preflight-digest.md). The control
// renewal keeps the digest and must assemble.
//
// Under the chosen fix (b', a self-relative preflight digest) this refusal is
// the intended contract, not the defect: the diff keeps requiring an equal
// digest, and the fix makes a handoff's self re-pin leave the digest equal.
// So this is a plain regression test of the I.2 refusal path (assembly
// ErrRecoveryRequired; the handler answers 409 and the node CLI prints
// "helper probe rejected"). The known defect itself is reproduced in
// internal/localhelper/transition_preflight_repin_test.go.
func TestAssembleTransitionEvidenceRefusesPreflightDigestDrift(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root protected fixture")
	}
	for _, kind := range []string{"control-same-preflight", "repinned-preflight"} {
		t.Run(kind, func(t *testing.T) {
			f, c, public, _, signer := transitionProtectedPreparationSignedFixture(t, nil)
			pin, err := pinQualificationWorkspace(f.p.Workspace)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pin.Close)
			template, err := readQualificationProvenance(pin, strings.Repeat("b2", 16))
			if err != nil {
				t.Fatal(err)
			}
			source := c.Evidence.Source.Root.PreflightPolicySHA256
			if kind == "repinned-preflight" {
				sum := sha256.Sum256([]byte("preflight config with node-agent pinned to the target helper"))
				repinned := hex.EncodeToString(sum[:])
				template.Root.PreflightPolicySHA256, template.Lane.PreflightPolicySHA256 = repinned, repinned
			}
			lane := template.Lane
			template.Receipt.HostGeneration = &lane
			template.Receipt.GenerationSHA256 = lane.hash()
			r := &retentionCaptures{pin: pin, root: f.p.Workspace, journal: filepath.Join(f.qualification.profile.Workspace, "operations"), template: template, signer: signer, node: c.Evidence.NodeID}
			at := time.Now().UTC().Add(-2 * time.Second)
			renewal := r.capture(t, strings.Repeat("c3", 16), at)
			r.accept(t, renewal, 3, at.Add(time.Second))
			observe := func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
				if p.Workspace == f.p.Workspace {
					return renewal.Root, renewal.RootCompatibility, ctx.Err()
				}
				return renewal.Lane, renewal.LaneCompatibility, ctx.Err()
			}
			q := TransitionEvidenceRequest{Version: 1, NodeID: c.Evidence.NodeID, Manifest: c.Manifest, PriorOwnership: c.PriorOwnership, Policy: c.Policy, SourceChallengeID: strings.Repeat("a1", 16), TargetChallengeID: renewal.Receipt.OperationID}
			got, err := f.assembleTransitionEvidenceObserved(context.Background(), q, public, observe)
			if kind == "control-same-preflight" {
				if err != nil || got.TargetNodeGenerationSHA256 != renewal.Lane.hash() {
					t.Fatalf("renewal with an unchanged preflight digest refused: %v", err)
				}
				return
			}
			if renewal.Lane.PreflightPolicySHA256 == source {
				t.Fatal("fixture did not change the preflight digest")
			}
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("I.2 assembly with a drifted preflight digest (%s -> %s) = %v, want ErrRecoveryRequired", source[:12], renewal.Lane.PreflightPolicySHA256[:12], err)
			}
		})
	}
}
