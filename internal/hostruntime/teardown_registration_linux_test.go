//go:build linux

package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func TestTeardownRegistration(t *testing.T) {
	check := func(t *testing.T, q RecoveryInventoryRequest, allow bool) {
		t.Helper()
		g, err := InspectTeardownInventory(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		checkTeardownRegistration(t, q, g, allow)
	}
	t.Run("warm-stop-and-checkpoint-delete", func(t *testing.T) {
		q, _, _ := teardownWarmFixture(t, false)
		check(t, q, false)
	})
	t.Run("deleted-local-fork", func(t *testing.T) {
		q, add := inventoryFixture(t)
		addOrdinaryTeardownPair(t, &q, add)
		check(t, q, false)
	})
	t.Run("ordinary-checkpoint-delete", func(t *testing.T) {
		check(t, newCheckpointDeletedInventory(t, "suspended").q, true)
	})
	t.Run("local-restore-and-unrelated-delete", func(t *testing.T) {
		r := newInventoryRestore(t)
		r.started(t)
		r.snapshotRestore(t, "prepared")
		owner := strings.Repeat("b", 32)
		r.q.Owners = append(r.q.Owners, RecoveryOwnerClaim{owner, strings.Repeat("d", 32), strings.Repeat("f", 32)})
		r.add(owner, owner, 65537)
		resizeTeardownDisks(t, r.q, owner, owner)
		m := teardownMachine(t, r.q, owner)
		stopped, err := m.StopAuthorized(t.Context(), owner, m.active.CommandSHA256, strings.Repeat("6", 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Delete(t.Context(), owner, stopped.CommandSHA256, deletedOwnerDeleteID); err != nil {
			t.Fatal(err)
		}
		check(t, r.q, true)
	})
}

func checkTeardownRegistration(t *testing.T, q RecoveryInventoryRequest, g RecoveryGraph, allow bool) {
	t.Helper()
	now := time.Now().UTC()
	current := q.OldGeneration
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	r := RecoveryRootRegistration{
		Version: 1, RegistrationID: strings.Repeat("3", 32), NodeID: q.NodeID,
		OldGeneration: q.OldGeneration, OldGenerationSHA256: q.OldGeneration.hash(),
		CurrentGeneration: current, CurrentGenerationSHA256: current.hash(),
		Root: q.Root, RootDescriptorSHA256: q.Root.SHA256(), GraphSHA256: g.SHA256(),
		IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	if !g.Valid() || !r.valid() || !r.generationGraphMatches(g) {
		t.Fatal("invalid registration fixture")
	}
	if got := r.ValidFor(g); got != allow {
		t.Fatalf("registration acceptance = %t, want %t", got, allow)
	}
}
