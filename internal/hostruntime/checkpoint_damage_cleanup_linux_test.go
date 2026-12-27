//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func TestCheckpointCleanupDiagnosis(t *testing.T) {
	for _, kind := range []string{"before", "intent", "journal", "manifest", "alias", "retired_alias", "claim", "wrong_intent", "wrong_pin", "wrong_exit", "busy", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			q, s, r, _, _ := inventoryCheckpointFixtureClaim(t, nil, false, kind == "claim")
			root := q.FleetProfile.Workspace
			f := &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(root, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
			src := s.Manifest.Source
			owner := src.DiskOwnerOperationID
			workspace := filepath.Join(f.dir, owner)
			if kind != "alias" {
				// The inventory builder also stages an unclaimed resume route.
				// The pending direct delete has no such alias.
				if err := os.Remove(filepath.Join(f.dir, r.Command.Identity.OperationID+".json")); err != nil {
					t.Fatal(err)
				}
			}
			c := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("12", 16), MachineID: src.MachineID, NodeID: src.NodeID, NodeGenerationSHA256: src.NodeGenerationSHA256, StartOperationID: src.StartOperationID, StartCommandSHA256: src.StartCommandSHA256, DiskOwnerOperationID: owner, ProfileSHA256: src.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256()}}}
			target := CleanupDamageTarget{c, s}
			if !target.Valid() {
				t.Fatal("invalid cleanup fixture")
			}
			base := filepath.Join(workspace, "checkpoint-artifacts", s.Manifest.CheckpointID)
			changeIntegrityByte(t, filepath.Join(base, checkpoint.MemoryFileName))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := ""
			switch kind {
			case "before":
				want = checkpoint.DamageD1
			case "intent", "wrong_intent":
				if kind == "intent" {
					want = checkpoint.DamageD1
				} else {
					c.OperationID = strings.Repeat("13", 16)
				}
				inventoryJSON(t, workspace, "checkpoint-deletions/intent.json", c)
			case "manifest":
				changeIntegrityByte(t, filepath.Join(base, "manifest.json"))
				want = checkpoint.DamageD2
			case "journal":
				if err := os.WriteFile(base+".ownership.json", []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
				want = checkpoint.DamageUnclassified
			case "retired_alias":
				inventoryJSON(t, workspace, fleetRetiredRouteFamily+"/retained.json", c)
			case "wrong_pin":
				target.Cleanup.Checkpoints[0].ManifestSHA256 = strings.Repeat("b", 64)
			case "wrong_exit":
				target.Suspended.SourceExit.Runtime.StartTicks++
			case "busy":
				_, done, err := f.beginRecoveryObservationLocked(ctx, owner)
				if err != nil {
					t.Fatal(err)
				}
				defer done()
			case "canceled":
				cancel()
			}
			before := strictDamageTree(t, root)
			d, err := f.inspectCleanupDamage(ctx, target, func(context.Context, Profile) (checkpoint.Compatibility, error) { return s.Manifest.Compatibility, nil })
			if want != "" {
				if err != nil || !d.Valid() || d.Class != want || d.Trigger != checkpoint.DamageTriggerCleanup || checkpoint.DamageJournalHold(d) != (kind == "journal") {
					t.Fatal("cleanup diagnosis", d.Class, err)
				}
			} else if err == nil || d.CheckpointID != "" {
				t.Fatal("unexpected cleanup diagnosis", d.Class, err)
			}
			if !slices.Equal(before, strictDamageTree(t, root)) || (f.checkpointActivities[owner] != nil) != (kind == "busy") || len(f.managers) != 0 {
				t.Fatal("changed hold or leaked activity")
			}
		})
	}
}
