package hostruntime

import (
	"sort"
	"time"
)

// Tenant network pool retention (docs/tenant-network-pool-retention.md).
//
// Every restricted tenant launch leaves an allocation in the shared pool
// <base>/persistent-network, and the pool refuses more than 1,024 allocation
// IDs (readPool, setup). Two readers bind a tenant allocation through its
// runtime's prepared ownership record, which the product never removes:
// persistent recovery (inspectNetwork hashes the active or staged record) and
// the reboot inventory (a restricted prepared ownership needs its claim). So
// a dead allocation is never deleted in place. Its released record is first
// copied, byte for byte, into the owner's private tombstone
// fleet/<owner>/persistent-network-released/<id>.json, and only then are its
// pool records removed, the released record last. Readers that need the
// claim accept the tombstone in its place.
//
// An allocation X of owner O is a victim only when all of these hold (design
// §2, D1 to D6), each checked under the locks the prune holds:
//
//   - D1: the pool holds X's complete released set with the active shape,
//     and the released record's bytes equal the active record's; or an
//     interrupted prune's midpoint whose tombstone already holds the
//     released bytes. A restore's stage-shaped set is kept in phase 1
//     (restore): the pool reader accepts no stage-shaped midpoint (the
//     service-install drain verifier refuses partial restore histories), and
//     the reboot inventory refuses staged claims in any form;
//   - D2: fleet/X.json is a valid restricted route of O, namespace
//     ac-persistent-X;
//   - D3: fleet/O/persistent/X.stopped.json is a valid cleaned stop of X's
//     route command, and no ordinary stopped recovery of X is open (the one
//     recovery path that does not itself refuse an operation with a stopped
//     record, persistent_recovery.go recoverStopped after its intent);
//   - D4: no fleet session is in flight, and O has no checkpoint activity,
//     pending snapshot, guest exec, checkpoint lifecycle fence or restart
//     record;
//   - D5: X is not O's live operation and no unreleased allocation shares
//     X's host link prefix;
//   - D6: the reboot recovery fence does not hold the root.
//
// Only the D3 (a) form, an ordinary persistent stop, is implemented. The
// checkpoint forms (b) and (c) live in persistent-checkpoints, which D4's
// checkpoint lifecycle fence refuses while it holds any record, so those
// owners are kept (owner_fenced) until the design resolves that conflict.
//
// The keep rules (design §4) then hold back the newest allocations: the
// tenantNetworkRetainNode newest released tenant allocations on the node, the
// tenantNetworkRetainOwner newest of each owner, and every allocation whose
// stop is younger than tenantNetworkMinAge. At most tenantNetworkBatch
// victims are removed per renewal, midpoints first, then the oldest stop.
const (
	tenantNetworkReleasedFamily = "persistent-network-released"
	tenantNetworkRetainOwner    = 2
	tenantNetworkRetainNode     = 16
	tenantNetworkMinAge         = 24 * time.Hour
	tenantNetworkBatch          = 64
	// tenantNetworkOccupancyReport is the pool allocation count at and above
	// which every renewal reports the pool's occupancy (3/4 of the cap).
	tenantNetworkOccupancyReport = persistentNetworkRecords * 3 / 4
)

// Reasons a released tenant allocation is kept. Fixed words only.
const (
	tenantKeptNewest       = "newest"
	tenantKeptRestore      = "restore"
	tenantKeptRecent       = "recent"
	tenantKeptBatch        = "batch"
	tenantKeptBaseShaped   = "base_shaped"
	tenantKeptByteMismatch = "byte_mismatch"
	tenantKeptNoRoute      = "no_route"
	tenantKeptNoTerminal   = "no_terminal"
	tenantKeptRecoveryOpen = "recovery_open"
	tenantKeptLinkReuse    = "link_reuse"
	tenantKeptOwnerFenced  = "owner_fenced"
	tenantKeptOwnerBusy    = "owner_in_flight"
	tenantKeptOwnerSkipped = "owner_skipped"
)

// tenantNetworkCandidate is one released tenant allocation in the pool, as
// the selection sees it.
type tenantNetworkCandidate struct {
	ID, Owner string
	// CreatedAt is the claim's allocation time (newest-allocation order).
	CreatedAt time.Time
	// Midpoint: an interrupted prune's set whose tombstone holds the
	// released bytes. It is resumed; the keep rules do not apply.
	Midpoint bool
	// Kept is the reason the allocation cannot be a victim ("" when D1 to D6
	// hold). Applies to complete sets only.
	Kept string
	// TerminalAt is the D3 stop time.
	TerminalAt time.Time
}

// tenantNetworkVictims selects the allocations to remove: every midpoint,
// then the complete sets that pass D1 to D6 and the keep rules, oldest stop
// first, at most limit in all. kept counts every other candidate by reason.
func tenantNetworkVictims(candidates []tenantNetworkCandidate, now time.Time, limit int) ([]string, map[string]int) {
	kept := map[string]int{}
	var midpoints, complete []tenantNetworkCandidate
	for _, c := range candidates {
		if c.Midpoint {
			midpoints = append(midpoints, c)
		} else {
			complete = append(complete, c)
		}
	}
	sort.Slice(midpoints, func(i, j int) bool { return midpoints[i].ID < midpoints[j].ID })
	sort.Slice(complete, func(i, j int) bool {
		a, b := complete[i], complete[j]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.After(b.CreatedAt)
		}
		return a.ID > b.ID
	})
	perOwner := map[string]int{}
	var dead []tenantNetworkCandidate
	for rank, c := range complete {
		perOwner[c.Owner]++
		switch {
		case rank < tenantNetworkRetainNode || perOwner[c.Owner] <= tenantNetworkRetainOwner:
			kept[tenantKeptNewest]++
		case c.Kept != "":
			kept[c.Kept]++
		case c.TerminalAt.IsZero() || c.TerminalAt.Add(tenantNetworkMinAge).After(now):
			kept[tenantKeptRecent]++
		default:
			dead = append(dead, c)
		}
	}
	sort.Slice(dead, func(i, j int) bool {
		a, b := dead[i], dead[j]
		if !a.TerminalAt.Equal(b.TerminalAt) {
			return a.TerminalAt.Before(b.TerminalAt)
		}
		return a.ID < b.ID
	})
	var out []string
	for _, c := range append(midpoints, dead...) {
		if len(out) >= limit {
			kept[tenantKeptBatch]++
			continue
		}
		out = append(out, c.ID)
	}
	return out, kept
}
