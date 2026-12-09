//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// TestAssembleTransitionEvidenceSelfRelativePreflight runs the helper's I.2
// assembly (the code behind POST /v1/linux-runtime/transition-evidence) over
// protected, signed captures whose preflight digests are the helper's real
// version 2 digests: the source captures pin the source helper's release. The
// target is a fresh renewal on the target helper (epoch 3), as after W4's
// handoff. TestAssembleTransitionEvidenceRefusesPreflightDigestDrift pins the
// strict refusal of any digest change; this test shows that the version 2
// digest makes only the self re-pin leave the digest equal:
//   - self-repin: the renewal's config pins the target helper's own release,
//     as the handoff writes it; the digest is unchanged and the pair assembles;
//   - stale-pin / foreign-pin: the renewal's config pins the source release or a
//     third release; the digest differs and assembly refuses (the handler
//     answers 409, the node CLI prints "helper probe rejected").
func TestAssembleTransitionEvidenceSelfRelativePreflight(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root protected fixture")
	}
	foreign := strings.Repeat("f0", 32)
	for _, kind := range []string{"self-repin", "stale-pin", "foreign-pin"} {
		t.Run(kind, func(t *testing.T) {
			var sourceHelper, targetHelper, source string
			f, c, public, _, signer := transitionProtectedPreparationSignedFixture(t, func(e *CheckpointTransitionEvidence) {
				sourceHelper, targetHelper = e.Source.Root.HelperSHA256, e.Target.Root.HelperSHA256
				source = selfRelativePreflight(t, sourceHelper, sourceHelper)
				for _, g := range []*HostGeneration{&e.Source.Root, &e.Source.Qualification, &e.Target.Root, &e.Target.Qualification} {
					g.PreflightPolicySHA256 = source
				}
			})
			if sourceHelper == targetHelper || c.Evidence.Source.Root.PreflightPolicySHA256 != source || c.Evidence.Target.Qualification.PreflightPolicySHA256 != source {
				t.Fatal("fixture did not take the version 2 digests")
			}
			pin, err := pinQualificationWorkspace(f.p.Workspace)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pin.Close)
			template, err := readQualificationProvenance(pin, strings.Repeat("b2", 16))
			if err != nil {
				t.Fatal(err)
			}
			if template.Lane.HelperSHA256 != targetHelper {
				t.Fatal("renewal template is not on the target helper")
			}
			pinned := map[string]string{"self-repin": targetHelper, "stale-pin": sourceHelper, "foreign-pin": foreign}[kind]
			renewed := selfRelativePreflight(t, pinned, targetHelper)
			template.Root.PreflightPolicySHA256, template.Lane.PreflightPolicySHA256 = renewed, renewed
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
			if kind == "self-repin" {
				if renewed != source {
					t.Fatalf("self re-pin changed the digest %s -> %s", source[:12], renewed[:12])
				}
				if err != nil || got.TargetNodeGenerationSHA256 != renewal.Lane.hash() || got.Target.Qualification.HelperSHA256 != targetHelper || got.Source.Qualification.HelperSHA256 != sourceHelper {
					t.Fatalf("self re-pinned renewal refused: %v", err)
				}
				if err := ValidateCheckpointTransitionDiff(c.Policy, got); err != nil {
					t.Fatalf("assembled evidence fails the diff: %v", err)
				}
				return
			}
			if renewed == source {
				t.Fatal("a non-self pin kept the digest")
			}
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("non-self pin %s assembled: %v", kind, err)
			}
		})
	}
}
