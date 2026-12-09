//go:build linux

package hostruntime

// The staged, never-activated pool allocation of the M5 r4 abandon mode
// w5ppp-i5 (runbook "M-D: abandon teardown of the W5‴-stuck installation").
//
// W5‴ stopped at I.5 (30 November, docs/reports/m5-w5ppp-i5-diagnosis-
// 2026-11-30.md): the transition launch's guarded boot ran its restricted
// network setup for restore (SetupForRestorePreferringFreshSlot: intent and
// staged records, the namespace with its inner veth end and tap0, both
// nftables tables, the host end with its alias and address, link DOWN, no
// guest route), wrote prepared.json, and then its spawn guard refused before
// the jailer started. The deferred failure path keeps the cgroup, the
// namespace, the backing and prepared.json "for the separately authorized
// terminal lifecycle", and no terminal accepts that state (defect D2). The
// helper holds no session for it after the 409, so nothing in the product
// will ever release the allocation: neither the drain verifier
// (VerifyReleasedPersistentNetworkHistory refuses an unreleased entry) nor
// shapebox node network-recover (forwardingRuntimeResidue refuses any
// /run/netns/ac-* namespace, then the same drain verifier) accepts it, and
// neither releases anything.
//
// These three functions let that one reviewed teardown bind and release
// exactly that allocation, and nothing else:
//
//   - VerifyReleasedPersistentNetworkHistoryExceptStaged is the drain
//     verifier's pool half with exactly that one entry staged (intent and
//     staged records only: no activation intent, no active, no released);
//   - InspectStagedPersistentNetwork is the product's own closed-stage kernel
//     proof (verifyRestoreKernel(false): the namespace's recorded identity,
//     the host end at its ifindex with its alias and DOWN, the inner end and
//     tap0 at their ifindexes, UP, with exactly their addresses, nothing else
//     in the namespace, its default route only, no guest route, and the
//     whole pool inventory with that claim as the only owned entry). It is
//     read-only;
//   - ReleaseStagedPersistentNetwork re-proves that state and then runs the
//     product's own release (PersistentNetwork.Close with every object owned:
//     identity checks, the host end, tap0, the namespace table and its ARP
//     guard in one transaction, the host table, verifyGone, the released
//     record), and deletes the namespace after checking its identity and
//     that only lo is left in it, as a session's Stop does after Close. A
//     rerun after the released record only verifies absence (and finishes a
//     namespace deletion the first run did not reach). Any other state, such
//     as a release that stopped half way, refuses: that is a reviewed
//     decision, not something to guess.
//
// After the release the unmodified drain verifier and network-recover judge
// the pool and the host exactly as on the success path.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// VerifyReleasedPersistentNetworkHistoryExceptStaged is
// VerifyReleasedPersistentNetworkHistory with exactly one allocation,
// staged, still staged and never activated: its intent and staged records
// only (no activation intent, no active record, no released record). Every
// other allocation must be released, and staged must be present. Read-only
// and lock-free, like VerifyReleasedPersistentNetworkHistory, and never a
// substitute for it.
func VerifyReleasedPersistentNetworkHistoryExceptStaged(workspace, staged string) error {
	if !operationPattern.MatchString(staged) {
		return ErrInvalid
	}
	entries, e := readPool(workspace)
	if e != nil {
		return e
	}
	found := false
	for id, r := range entries {
		if r.Released {
			continue
		}
		if id != staged || r.Claim.ID != staged || !r.Staged || r.ActivationIntent || r.Active {
			return ErrRecoveryRequired
		}
		found = true
	}
	if !found {
		return ErrRecoveryRequired
	}
	return nil
}

// stagedNetwork rebuilds the staged allocation as its setup left it.
func stagedNetwork(workspace, staged string, executor func(context.Context, string, string, ...string) ([]byte, error), identity func() (ObjectIdentity, error)) (*PersistentNetwork, error) {
	if e := VerifyReleasedPersistentNetworkHistoryExceptStaged(workspace, staged); e != nil {
		return nil, e
	}
	entries, e := readPool(workspace)
	if e != nil {
		return nil, e
	}
	c := entries[staged].Claim
	if !c.stageValid() || c.Namespace != "ac-persistent-"+staged || c.Slot < 1 || c.Slot > persistentNetworkSlots || !operationPattern.MatchString(c.ID) {
		return nil, fmt.Errorf("%w: the staged allocation %s is not a complete staged claim", ErrRecoveryRequired, staged)
	}
	n, e := NewPersistentNetwork(workspace, staged, c.Namespace)
	if e != nil {
		return nil, e
	}
	n.net.executor = executor
	n.namespaceIdentity = identity
	n.claim = c
	n.net.uplink = c.Uplink
	n.allocated, n.staged = true, true
	return n, nil
}

func stagedClaimSHA256(c poolClaim) string {
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func stagedOf(n *PersistentNetwork) StagedPersistentNetwork {
	c := n.claim
	a := persistentPoolAddresses(c.Slot)
	return StagedPersistentNetwork{ID: c.ID, Namespace: c.Namespace, Slot: c.Slot, Owner: c.Owner, HostLink: n.net.outer, HostIfIndex: c.HostIfIndex,
		HostAddress: a.HostIP + "/30", HostTable: n.net.table, InnerIfIndex: c.InnerIfIndex, TapIfIndex: c.TapIfIndex, TapMAC: c.TapMAC,
		NamespaceDevice: c.NamespaceDevice, NamespaceInode: c.NamespaceInode, HostPolicySHA256: c.HostPolicySHA256,
		NamespacePolicySHA256: c.NamespacePolicySHA256, ClaimSHA256: stagedClaimSHA256(c)}
}

// InspectStagedPersistentNetwork proves, read-only, that the host holds
// exactly the one staged, closed allocation staged as the product's restore
// setup left it (verifyRestoreKernel with the gate closed) and reports it.
// It takes no lock and creates nothing: it reads the pool records and runs
// only "ip -j ... show", "ip -j netns list", "nft -j list" and, in the
// namespace, "ip netns exec <namespace> ip -j ... show" and "... nft -j list".
func InspectStagedPersistentNetwork(ctx context.Context, workspace, staged string) (StagedPersistentNetwork, error) {
	return inspectStagedPersistentNetwork(ctx, workspace, staged, nil, nil)
}

func inspectStagedPersistentNetwork(ctx context.Context, workspace, staged string, executor func(context.Context, string, string, ...string) ([]byte, error), identity func() (ObjectIdentity, error)) (StagedPersistentNetwork, error) {
	n, e := stagedNetwork(workspace, staged, executor, identity)
	if e != nil {
		return StagedPersistentNetwork{}, e
	}
	if e = n.verifyRestoreKernel(ctx, false); e != nil {
		return StagedPersistentNetwork{}, fmt.Errorf("%w: the staged allocation %s is not the product's closed stage: %w", ErrRecoveryRequired, staged, e)
	}
	return stagedOf(n), nil
}

// ReleaseStagedPersistentNetwork releases the one staged allocation staged,
// which must still be exactly want (InspectStagedPersistentNetwork at the
// teardown's plan), with the product's own Close and a namespace deletion.
// Run it only with the helper stopped: the allocation has no session.
func ReleaseStagedPersistentNetwork(ctx context.Context, workspace, staged string, want StagedPersistentNetwork) error {
	return releaseStagedPersistentNetwork(ctx, workspace, staged, want, nil, nil)
}

func releaseStagedPersistentNetwork(ctx context.Context, workspace, staged string, want StagedPersistentNetwork, executor func(context.Context, string, string, ...string) ([]byte, error), identity func() (ObjectIdentity, error)) error {
	if !operationPattern.MatchString(staged) || want.ID != staged {
		return ErrInvalid
	}
	entries, e := readPool(workspace)
	if e != nil {
		return e
	}
	r, ok := entries[staged]
	if !ok {
		return ErrRecoveryRequired
	}
	if !r.Released {
		n, e := stagedNetwork(workspace, staged, executor, identity)
		if e != nil {
			return e
		}
		if e = n.verifyRestoreKernel(ctx, false); e != nil {
			return fmt.Errorf("%w: the staged allocation %s is no longer the planned closed stage (a partial release needs review): %w", ErrRecoveryRequired, staged, e)
		}
		if got := stagedOf(n); got != want {
			return fmt.Errorf("%w: the staged allocation %s differs from the planned one", ErrRecoveryRequired, staged)
		}
		// Every object is the setup's: release them as the session that made
		// them would (Close re-checks every identity before each delete).
		n.net.linkOwned, n.net.tableOwned = true, true
		n.namespaceTableOwned, n.tapOwned = true, true
		if e = n.Close(ctx); e != nil {
			return fmt.Errorf("staged allocation %s release: %w", staged, e)
		}
		if entries, e = readPool(workspace); e != nil {
			return e
		}
		if r, ok = entries[staged]; !ok || !r.Released {
			return ErrRecoveryRequired
		}
	}
	// Released: the claim is the planned one; finish the namespace deletion
	// and verify that nothing of the allocation remains.
	if stagedClaimSHA256(r.Claim) != want.ClaimSHA256 || r.Claim.Namespace != want.Namespace {
		return fmt.Errorf("%w: the released allocation %s is not the planned claim", ErrRecoveryRequired, staged)
	}
	n, e := NewPersistentNetwork(workspace, staged, r.Claim.Namespace)
	if e != nil {
		return e
	}
	n.net.executor = executor
	n.namespaceIdentity = identity
	n.claim = r.Claim
	n.allocated, n.released = true, true
	if e = n.VerifyGone(ctx); e != nil {
		return e
	}
	present, e := n.namespacePresent(ctx)
	if e != nil {
		return e
	}
	if present {
		obj, e := n.restoreNamespaceIdentity()
		if e != nil {
			return e
		}
		if obj.Device != r.Claim.NamespaceDevice || obj.Inode != r.Claim.NamespaceInode {
			return fmt.Errorf("%w: namespace %s is not the staged allocation's (identity changed)", ErrRecoveryRequired, r.Claim.Namespace)
		}
		links, e := n.restoreLinks(ctx)
		if e != nil {
			return e
		}
		for name := range links {
			if name != "lo" {
				return fmt.Errorf("%w: namespace %s still holds %s", ErrRecoveryRequired, r.Claim.Namespace, name)
			}
		}
		if _, e = n.net.run(ctx, "", "/usr/sbin/ip", "netns", "delete", r.Claim.Namespace); e != nil {
			return e
		}
		if present, e = n.namespacePresent(ctx); e != nil {
			return e
		} else if present {
			return fmt.Errorf("%w: namespace %s remains after its deletion", ErrRecoveryRequired, r.Claim.Namespace)
		}
	}
	return nil
}
