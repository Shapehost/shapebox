package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransitionProvenanceResolvesSignedProtectedCapture(t *testing.T) {
	for _, kind := range []string{"exact", "unsigned", "wrong-node", "missing-hash", "changed-environment", "replaced-root", "receipt-missing"} {
		t.Run(kind, func(t *testing.T) {
			f, p, c, signer := provenanceAcceptanceFixture(t)
			now := time.Now().UTC()
			grant, err := signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, now, now.Add(30*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if kind != "unsigned" {
				if _, err = f.AcceptQualificationProvenance(context.Background(), c, grant, signer.PublicKey()); err != nil {
					t.Fatal(err)
				}
			}
			pin, err := pinQualificationWorkspace(f.p.Workspace)
			if err != nil {
				t.Fatal(err)
			}
			defer pin.Close()
			env, err := p.EnvironmentForCompatibility(p.RootCompatibility)
			if err != nil {
				t.Fatal(err)
			}
			node := c.NodeID
			switch kind {
			case "wrong-node":
				node = "another-node"
			case "missing-hash":
				env.ProvenanceSHA256 = strings.Repeat("e", 64)
			case "changed-environment":
				env.Root.HelperSHA256 = strings.Repeat("e", 64)
			case "replaced-root":
				moved := f.p.Workspace + "-retained"
				if err = os.Rename(f.p.Workspace, moved); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.RemoveAll(moved) })
				if err = os.Mkdir(f.p.Workspace, 0700); err != nil {
					t.Fatal(err)
				}
			case "receipt-missing":
				if err = os.Remove(filepath.Join(f.qualification.profile.Workspace, "operations", c.ChallengeID+".receipt.json")); err != nil {
					t.Fatal(err)
				}
			}
			actual, accepted, err := f.resolveTransitionCaptureLocked(context.Background(), pin, env, node, signer.PublicKey())
			if kind == "exact" {
				if err != nil || actual.SHA256() != p.SHA256() || accepted.Acceptance.SHA256() != c.SHA256() {
					t.Fatal("protected exact resolution", err)
				}
			} else if err == nil {
				t.Fatal("unproven environment resolved")
			}
		})
	}
}
