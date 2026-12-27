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

func TestCheckpointDamageCandidate(t *testing.T) {
	for _, kind := range []string{"checkpoint", "legacy", "owner_incident"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := newDamageFenceFixture(t, false)
			source := checkpoint.DamageSourceCheckpointDisks
			disk := filepath.Join(f.dir(), checkpoint.DataFileName)
			if kind == "owner_incident" {
				source = checkpoint.DamageSourceOwnerDisks
				id := f.resume.Manifest.Source.StartOperationID
				workspace := filepath.Join(f.root, "fleet", f.owner)
				jail := filepath.Join(workspace, filepath.Join(coldDiskComponents(id)...))
				disk = filepath.Join(jail, checkpoint.DataFileName)
				// Preserve both sealed inodes. The inventory fixture normally has
				// short retained files and a publication containing zero-filled disks.
				resizeInventoryDisks(t, f.q, f.owner, id, f.resume.Manifest.Artifacts.Root.Bytes)
				for _, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName} {
					bytes, err := os.ReadFile(filepath.Join(f.dir(), name))
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(filepath.Join(jail, name), bytes, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(f.dir()+".provenance.json", []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if kind == "legacy" {
				if err := os.Remove(f.dir() + ".provenance.json"); err != nil {
					t.Fatal(err)
				}
			} else {
				changeIntegrityByte(t, filepath.Join(f.dir(), checkpoint.StateFileName))
			}
			cmd := f.fenceCommand(t)
			receipt, err := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil)
			if err != nil {
				t.Fatal("fence", err)
			}
			next := f.resume.Identity
			next.MachineGeneration++
			next.AssignmentID = strings.Repeat("ab", 16)
			next.OperationID = strings.Repeat("cd", 16)
			c := CheckpointDamageCandidate{Version: 1, Fence: receipt.Result, FenceSHA256: receipt.Result.SHA256(), Identity: next, Source: source, IssuedAt: receipt.Result.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: CheckpointColdDiskConsistency}
			if !c.Valid() {
				t.Fatal("candidate", cmd.Observation.Diagnosis.Class, checkpoint.DamageRecoverySource(cmd.Observation.Diagnosis))
			}
			before := strictDamageTree(t, f.root)
			if err = f.fleet.verifyDamageCandidate(ctx, c, f.sameBoot); err != nil {
				t.Fatal("verification", err)
			}
			after := strictDamageTree(t, f.root)
			if len(after) != len(before) {
				t.Fatal("candidate changed the workspace")
			}
			for i := range before {
				if before[i] != after[i] && !strings.HasSuffix(before[i].path, ".lock") {
					t.Fatal("changed", before[i].path)
				}
			}
			for name, change := range map[string]func(*CheckpointDamageCandidate){
				"ack":        func(x *CheckpointDamageCandidate) { x.ProcessLossAcknowledged = false },
				"generation": func(x *CheckpointDamageCandidate) { x.Identity.MachineGeneration-- },
				"assignment": func(x *CheckpointDamageCandidate) { x.Identity.AssignmentID = f.resume.Identity.AssignmentID },
				"fence":      func(x *CheckpointDamageCandidate) { x.Identity.OperationID = cmd.OperationID },
				"receipt":    func(x *CheckpointDamageCandidate) { x.FenceSHA256 = "" },
				"time":       func(x *CheckpointDamageCandidate) { x.IssuedAt = x.IssuedAt.Add(-time.Nanosecond) },
				"source": func(x *CheckpointDamageCandidate) {
					x.Source = checkpoint.DamageSourceOwnerDisks
					if source == x.Source {
						x.Source = checkpoint.DamageSourceCheckpointDisks
					}
				},
			} {
				other := c
				change(&other)
				if other.Valid() {
					t.Fatal("accepted", name)
				}
			}
			other := c
			other.Fence.CompletedAt = other.Fence.CompletedAt.Add(time.Nanosecond)
			other.IssuedAt = other.Fence.CompletedAt
			other.FenceSHA256 = other.Fence.SHA256()
			if !other.Valid() || !errors.Is(f.fleet.verifyDamageCandidate(ctx, other, f.sameBoot), ErrRecoveryRequired) {
				t.Fatal("substituted receipt")
			}
			reboot := func(context.Context, Profile) (checkpoint.Compatibility, error) {
				host := f.resume.Manifest.Compatibility
				host.HostBootID = "fedcba98-7654-3210-fedc-ba9876543210"
				return host, nil
			}
			if !errors.Is(f.fleet.verifyDamageCandidate(ctx, c, reboot), ErrRecoveryRequired) {
				t.Fatal("other host boot")
			}
			if kind == "legacy" {
				changeIntegrityByte(t, f.dir()+".ownership.json")
			} else {
				changeIntegrityByte(t, disk)
			}
			if err = f.fleet.verifyDamageCandidate(ctx, c, f.sameBoot); err == nil {
				t.Fatal("changed disk or ownership journal")
			}
			if f.fleet.checkpointActivities[f.owner] != nil {
				t.Fatal("leaked owner activity")
			}
		})
	}
}
