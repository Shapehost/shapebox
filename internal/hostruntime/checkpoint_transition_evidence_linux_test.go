//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssembleTransitionEvidenceProtectedRecords(t *testing.T) {
	for _, kind := range []string{"valid", "missing-acceptance", "foreign-issuer", "changed-owner", "changed-manifest", "stale-observer", "source-target-swap", "unknown-capture", "replaced-root-retained-lane"} {
		t.Run(kind, func(t *testing.T) {
			f, c, public, observe := transitionProtectedPreparationFixture(t)
			q := TransitionEvidenceRequest{Version: 1, NodeID: c.Evidence.NodeID, Manifest: c.Manifest, PriorOwnership: c.PriorOwnership, Policy: c.Policy, SourceChallengeID: strings.Repeat("a1", 16), TargetChallengeID: strings.Repeat("b2", 16)}
			if !q.Valid() {
				t.Fatal("invalid selector fixture")
			}
			switch kind {
			case "replaced-root-retained-lane":
				// Replace only the root directory identity. Move its existing
				// children back unchanged, retaining the lane inode, signed
				// captures and original smoke journals. Never fabricate new
				// capture or acceptance preimages to match the new root.
				root := f.p.Workspace
				old := root + "-preserved"
				if err := os.Rename(root, old); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.RemoveAll(old) })
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
				children, err := os.ReadDir(old)
				if err != nil {
					t.Fatal(err)
				}
				for _, child := range children {
					if err := os.Rename(filepath.Join(old, child.Name()), filepath.Join(root, child.Name())); err != nil {
						t.Fatal(err)
					}
				}
				pin, err := pinQualificationWorkspace(f.qualification.profile.Workspace)
				if err != nil {
					t.Fatal(err)
				}
				if !pin.matches(c.Evidence.Source.Qualification) {
					t.Fatal("lane identity unexpectedly changed")
				}
				pin.Close()
			case "missing-acceptance":
				if err := os.Remove(filepath.Join(f.p.Workspace, "qualification-provenance", q.SourceChallengeID+".accepted.json")); err != nil {
					t.Fatal(err)
				}
			case "foreign-issuer":
				public = strings.Repeat("A", 43)
			case "changed-owner":
				q.PriorOwnership.Revision++
			case "changed-manifest":
				q.Manifest.CreatedAt = q.Manifest.CreatedAt.Add(-1)
			case "stale-observer":
				original := observe
				observe = func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
					g, c, e := original(ctx, p)
					g.HelperSHA256 = strings.Repeat("f", 64)
					return g, c, e
				}
			case "source-target-swap":
				q.SourceChallengeID, q.TargetChallengeID = q.TargetChallengeID, q.SourceChallengeID
			case "unknown-capture":
				q.SourceChallengeID = strings.Repeat("f", 32)
			}
			before, err := os.ReadFile(filepath.Join(f.managers[c.Manifest.Source.DiskOwnerOperationID].p.Workspace, "checkpoint-artifacts", c.Manifest.CheckpointID+".ownership.json"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := f.assembleTransitionEvidenceObserved(context.Background(), q, public, observe)
			if kind == "valid" {
				if err != nil || got.SHA256() != c.Evidence.SHA256() {
					t.Fatalf("assembled mismatch: %v", err)
				}
			} else if err == nil {
				t.Fatal("unsafe assembly accepted")
			}
			after, err := os.ReadFile(filepath.Join(f.managers[c.Manifest.Source.DiskOwnerOperationID].p.Workspace, "checkpoint-artifacts", c.Manifest.CheckpointID+".ownership.json"))
			if err != nil || string(before) != string(after) {
				t.Fatal("assembly mutated owner")
			}
		})
	}
}
func TestTransitionEvidenceSelectorsRefuseEnvironmentPreimages(t *testing.T) {
	var q TransitionEvidenceRequest
	if decode([]byte(`{"version":1,"source":{"root":{}}}`), &q) == nil {
		t.Fatal("caller environments accepted")
	}
	raw, _ := json.Marshal(q)
	if len(raw) == 0 {
		t.Fatal("encoding")
	}
}
