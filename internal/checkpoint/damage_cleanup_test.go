package checkpoint

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCleanupDamageCorpus(t *testing.T) {
	for _, k := range damageKinds() {
		t.Run(k.name, func(t *testing.T) {
			if k.root && os.Geteuid() != 0 {
				t.Skip("requires root")
			}
			s, root, m := publishedDamageFixture(t)
			k.inject(t, root, m)
			exit := sourceProof(m)
			other := SourceDiskObservation{Status: SourceDiskDiffers}
			before := storeTree(t, root)
			d, err := s.InspectCleanupDamage(t.Context(), m, exit, damageSourceMatches, other)
			if err != nil || d.Class != k.class || d.SourceRoot != damageSourceMatches || d.SourceData != other || !CleanupDamageSourceExitMatches(d, m, exit) {
				t.Fatal("wrong cleanup diagnosis", d.Class, err)
			}
			if DamagePreclaimOwnership(d) || DamageSourceExitMatches(d, m, exit) || DamageEvidenceHistory(d, []DamageDiagnosis{d}, DefaultDamagePolicy()) {
				t.Fatal("cleanup observation admitted as preclaim")
			}
			if !equalTrees(before, storeTree(t, root)) {
				t.Fatal("cleanup diagnosis modified store")
			}
		})
	}
}

func TestCleanupDamageHolds(t *testing.T) {
	for _, kind := range []string{"missing_journal", "corrupt_journal", "claimed", "retired", "wrong_exit", "intent", "export", "canceled", "invalid_disk"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m := publishedDamageFixture(t)
			ctx := t.Context()
			exit := sourceProof(m)
			data := damageSourceMatches
			switch kind {
			case "missing_journal":
				unlinkObject(OwnershipObjectName)(t, root, m)
			case "corrupt_journal":
				if err := os.WriteFile(objectPath(root, m, OwnershipObjectName), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "claimed":
				if _, _, err := s.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility); err != nil {
					t.Fatal(err)
				}
			case "retired":
				if _, err := s.Retire(ctx, m.CheckpointID, m.SHA256()); err != nil {
					t.Fatal(err)
				}
			case "wrong_exit":
				exit.Runtime.StartTicks++
			case "intent", "export":
				name := m.CheckpointID + ".collection-intent.json"
				if kind == "export" {
					name = exportName(m.CheckpointID)
				}
				if err := os.WriteFile(filepath.Join(root, name), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "invalid_disk":
				data = SourceDiskObservation{}
			}
			damageOriginal(t, root, m, MemoryFileName)
			orphan := filepath.Join(root, ".checkpoint-owner-"+strings.Repeat("a", 32))
			if err := os.WriteFile(orphan, []byte("partial"), 0600); err != nil {
				t.Fatal(err)
			}
			before := storeTree(t, root)
			d, err := s.InspectCleanupDamage(ctx, m, exit, damageSourceMatches, data)
			if kind == "missing_journal" || kind == "corrupt_journal" {
				if err != nil || d.Trigger != DamageTriggerCleanup || !DamageJournalHold(d) || DamageFenceable(d) || DamageOperatorDisposal(d) || CleanupDamageSourceExitMatches(d, m, exit) {
					t.Fatal("journal damage escaped operator hold", err)
				}
			} else if err == nil || d.CheckpointID != "" || d.Objects[6].Observed != nil {
				t.Fatal("returned a partial or unbound diagnosis", err)
			}
			if !equalTrees(before, storeTree(t, root)) {
				t.Fatal("cleanup diagnosis modified store")
			}
		})
	}
}
