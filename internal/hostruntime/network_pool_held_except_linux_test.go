//go:build linux

package hostruntime

import (
	"context"
	"strings"
	"testing"
)

// TestReleasedHistoryExceptAdmitsExactlyTheOneHeldClaim: the w3pp-e4
// teardown's plan may see exactly the live session's active allocation; any
// other unreleased allocation, a staged one, a missing one, or a malformed
// ID refuses, and once the session closes the unmodified verifier passes.
func TestReleasedHistoryExceptAdmitsExactlyTheOneHeldClaim(t *testing.T) {
	requireForwarding(t)
	requirePoolTransactionLock(t)
	k := newPoolKernel()
	workspace := privatePoolWorkspace(t)
	held, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	a := poolFixture(t, k, workspace, held)
	b := poolFixture(t, k, workspace, other)
	ctx := context.Background()
	for _, n := range []*PersistentNetwork{a, b} {
		if e := n.Setup(ctx, 61001); e != nil {
			t.Fatal(e)
		}
	}
	if VerifyReleasedPersistentNetworkHistoryExcept(workspace, held) == nil {
		t.Fatal("a second unreleased allocation was accepted")
	}
	if e := b.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistory(workspace); e == nil {
		t.Fatal("the full verifier accepted the held allocation")
	}
	if e := VerifyReleasedPersistentNetworkHistoryExcept(workspace, held); e != nil {
		t.Fatalf("the one held allocation refused: %v", e)
	}
	for _, id := range []string{other, strings.Repeat("c", 32), "", strings.ToUpper(held), held + "0"} {
		if VerifyReleasedPersistentNetworkHistoryExcept(workspace, id) == nil {
			t.Errorf("held %q accepted", id)
		}
	}
	if e := a.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistory(workspace); e != nil {
		t.Fatal(e)
	}
	// With nothing held the exemption names a missing allocation: refused.
	if VerifyReleasedPersistentNetworkHistoryExcept(workspace, held) == nil {
		t.Fatal("an exemption of a released allocation was accepted")
	}
}

// TestReleasedHistoryExceptRefusesAStagedClaim: a restore's staged
// allocation is not a live session's claim.
func TestReleasedHistoryExceptRefusesAStagedClaim(t *testing.T) {
	n, _, _ := stagedFixture(t)
	if VerifyReleasedPersistentNetworkHistoryExcept(n.workspace, n.claim.ID) == nil {
		t.Fatal("a staged allocation was accepted as held")
	}
}
