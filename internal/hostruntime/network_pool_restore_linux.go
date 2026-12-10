//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net/netip"
	"path/filepath"
	"time"
)

func (c poolClaim) stageValid() bool {
	return c.HostIfIndex > 0 && c.InnerIfIndex > 0 && c.TapIfIndex > 0 && c.InnerIfIndex != c.TapIfIndex && c.NamespaceDevice > 0 && c.NamespaceInode > 0 && digestPattern.MatchString(c.HostPolicySHA256) && digestPattern.MatchString(c.NamespacePolicySHA256)
}
func (n *PersistentNetwork) restoreNamespaceIdentity() (ObjectIdentity, error) {
	if n.namespaceIdentity != nil {
		return n.namespaceIdentity()
	}
	fd, e := openOwnershipPath(filepath.Join("/run/netns", n.claim.Namespace), unix.O_RDONLY)
	if e != nil {
		return ObjectIdentity{}, e
	}
	defer unix.Close(fd)
	obj, st, e := ownershipObjectFD(fd)
	var fs unix.Statfs_t
	if e != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.NSFS_MAGIC || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return ObjectIdentity{}, ErrRecoveryRequired
	}
	return obj, nil
}
func (n *PersistentNetwork) restoreStage() PersistentNetworkStage {
	raw, _ := json.Marshal(n.claim)
	sum := sha256.Sum256(raw)
	return PersistentNetworkStage{GatewayMAC: n.claim.TapMAC, Version: 1, OperationID: n.claim.ID, ClaimSHA256: hex.EncodeToString(sum[:]), Config: persistentPoolAddresses(n.claim.Slot).PersistentNetworkConfig}
}
func (n *PersistentNetwork) SetupForRestore(ctx context.Context, uid uint32) (PersistentNetworkStage, error) {
	return n.setupForRestore(ctx, uid, 0)
}
func (n *PersistentNetwork) SetupForRestorePreferringFreshSlot(ctx context.Context, uid uint32, sourceSlot int) (PersistentNetworkStage, error) {
	if sourceSlot < 1 || sourceSlot > persistentNetworkSlots {
		return PersistentNetworkStage{}, ErrInvalid
	}
	return n.setupForRestore(ctx, uid, sourceSlot)
}
func (n *PersistentNetwork) setupForRestore(ctx context.Context, uid uint32, avoidSlot int) (PersistentNetworkStage, error) {
	if e := n.setup(ctx, uid, true, avoidSlot); e != nil {
		return PersistentNetworkStage{}, e
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.staged || n.active || n.released {
		return PersistentNetworkStage{}, ErrRecoveryRequired
	}
	return n.restoreStage(), nil
}
func (n *PersistentNetwork) restoreLinks(ctx context.Context) (map[string]poolLink, error) {
	raw, e := n.net.ns(ctx, "", "/usr/sbin/ip", "-j", "address", "show")
	if e != nil {
		return nil, e
	}
	var links []poolLink
	if json.Unmarshal(raw, &links) != nil {
		return nil, ErrRecoveryRequired
	}
	out := map[string]poolLink{}
	for _, l := range links {
		if _, ok := out[l.Name]; ok {
			return nil, ErrRecoveryRequired
		}
		out[l.Name] = l
	}
	return out, nil
}
func linkUp(l poolLink) bool {
	for _, f := range l.Flags {
		if f == "UP" {
			return true
		}
	}
	return false
}
func exactIPv4(l poolLink, ip string) bool {
	count := 0
	for _, a := range l.Addresses {
		if a.Family == "inet" {
			count++
			if a.Local != ip || a.Prefix != 30 {
				return false
			}
		}
	}
	return count == 1
}
func (n *PersistentNetwork) verifyRestoreKernel(ctx context.Context, opened bool) error {
	if !n.claim.stageValid() {
		return ErrRecoveryRequired
	}
	obj, e := n.restoreNamespaceIdentity()
	if e != nil {
		return e
	}
	if obj.Device != n.claim.NamespaceDevice || obj.Inode != n.claim.NamespaceInode {
		return ErrRecoveryRequired
	}
	host, e := n.hostLink(ctx, n.net.outer)
	if e != nil {
		return e
	}
	if host == nil || host.Index != n.claim.HostIfIndex || host.Alias != HostLinkAliasPrefix+n.claim.ID || linkUp(*host) != opened {
		return ErrRecoveryRequired
	}
	// Reuse the complete pool policy/address/route inventory, including foreign
	// pool resource rejection, with the exact staged claim as an owned entry.
	entries, e := readPool(n.workspace)
	if e != nil {
		return e
	}
	r, ok := entries[n.claim.ID]
	if !ok || r.Released || poolBase(r.Claim) != poolBase(n.claim) || (r.Staged && r.Claim != n.claim) || (!r.Staged && r.Active) {
		return ErrRecoveryRequired
	}
	entries[n.claim.ID] = poolEntry{Claim: n.claim, Active: true}
	if _, e = n.preflightInventory(ctx, entries, n.claim.Owner, false); e != nil {
		return e
	}
	links, e := n.restoreLinks(ctx)
	if e != nil {
		return e
	}
	a := persistentPoolAddresses(n.claim.Slot)
	inner, tap := links[n.net.inner], links["tap0"]
	if (n.claim.TapMAC != "" && tap.MAC != n.claim.TapMAC) || inner.Index != n.claim.InnerIfIndex || tap.Index != n.claim.TapIfIndex || !linkUp(inner) || !linkUp(tap) || !exactIPv4(inner, a.PeerIP) || !exactIPv4(tap, a.Gateway) {
		return ErrRecoveryRequired
	}
	for name := range links {
		if name != "lo" && name != n.net.inner && name != "tap0" {
			return ErrRecoveryRequired
		}
	}
	raw, e := n.net.ns(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "default")
	if e != nil {
		return e
	}
	var routes []poolRoute
	if json.Unmarshal(raw, &routes) != nil || len(routes) != 1 || routes[0].Dev != n.net.inner || routes[0].Gateway != a.HostIP {
		return ErrRecoveryRequired
	}
	raw, e = n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
	if e != nil {
		return e
	}
	routes = nil
	if json.Unmarshal(raw, &routes) != nil {
		return ErrRecoveryRequired
	}
	found := 0
	for _, r := range routes {
		if r.Destination == a.GuestSubnet && r.Dev == n.net.outer && r.Gateway == a.PeerIP {
			found++
		}
	}
	want := 0
	if opened {
		want = 1
	}
	if found != want {
		return ErrRecoveryRequired
	}
	return nil
}
func (n *PersistentNetwork) verifyStageLocked(ctx context.Context, stage PersistentNetworkStage) error {
	if !n.allocated || !n.staged || n.active || n.released || stage != n.restoreStage() {
		return ErrRecoveryRequired
	}
	owner, e := poolOwner()
	if e != nil {
		return e
	}
	if owner != n.claim.Owner {
		return ErrRecoveryRequired
	}
	entries, e := readPool(n.workspace)
	if e != nil {
		return e
	}
	r, ok := entries[n.claim.ID]
	if !ok || !r.Staged || r.ActivationIntent || r.Active || r.Released || r.Claim != n.claim {
		return ErrRecoveryRequired
	}
	return n.verifyRestoreKernel(ctx, false)
}
func (n *PersistentNetwork) VerifyClosedForRestore(ctx context.Context, stage PersistentNetworkStage) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	return n.verifyStageLocked(ctx, stage)
}
func (n *PersistentNetwork) ActivateForRestore(ctx context.Context, stage PersistentNetworkStage) (activation PersistentNetworkActivation, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	lock, e := poolLock(ctx)
	if e != nil {
		return PersistentNetworkActivation{}, e
	}
	defer lock.Close()
	if n.active {
		owner, e := poolOwner()
		if e != nil {
			return PersistentNetworkActivation{}, e
		}
		entries, e := readPool(n.workspace)
		if e != nil {
			return PersistentNetworkActivation{}, e
		}
		r, ok := entries[n.claim.ID]
		if !ok || !n.staged || n.released || stage != n.restoreStage() || owner != n.claim.Owner || !r.Staged || !r.ActivationIntent || !r.Active || r.Released || r.Claim != n.claim {
			return PersistentNetworkActivation{}, ErrRecoveryRequired
		}
		if e = n.verifyRestoreKernel(ctx, true); e != nil {
			return PersistentNetworkActivation{}, e
		}
		return PersistentNetworkActivation{Version: 1, Stage: stage}, nil
	}
	if e = n.verifyStageLocked(ctx, stage); e != nil {
		return PersistentNetworkActivation{}, e
	}
	if e = writePool(n.workspace, ".activation-intent.json", n.claim); e != nil {
		return PersistentNetworkActivation{}, e
	}
	// The caller has durably verified the authenticated guest ACK. Keep the
	// activation intent even if a kernel command succeeds but its reply is lost.
	// A failed activation must close egress again, never become replayable.
	defer func() {
		if err != nil {
			bounded, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			closeErr := n.closeRestoreGate(bounded)
			if closeErr == nil {
				closeErr = n.verifyRestoreKernel(bounded, false)
			}
			if closeErr != nil {
				err = errors.Join(err, ErrRecoveryRequired, closeErr)
			}
		}
	}()
	if e = n.openRestoreGate(ctx); e != nil {
		return PersistentNetworkActivation{}, e
	}
	if e = n.verifyRestoreKernel(ctx, true); e != nil {
		return PersistentNetworkActivation{}, withHostDetail("restore activation kernel verification", e)
	}
	if e = writePool(n.workspace, ".active.json", n.claim); e != nil {
		return PersistentNetworkActivation{}, e
	}
	n.active = true
	return PersistentNetworkActivation{Version: 1, Stage: stage}, nil
}

// openRestoreGate is reached only after the activation intent and authenticated
// ACK. Route creation must follow link-up on real Linux; setup never calls this.
func (n *PersistentNetwork) openRestoreGate(ctx context.Context) error {
	if _, err := n.net.run(ctx, "", "/usr/sbin/ip", "link", "set", n.net.outer, "up"); err != nil {
		return withHostDetail("restore gate link up", err)
	}
	a := persistentPoolAddresses(n.claim.Slot)
	_, err := n.net.run(ctx, "", "/usr/sbin/ip", "route", "add", a.GuestSubnet, "via", a.PeerIP, "dev", n.net.outer)
	return withHostDetail("restore gate guest route", err)
}

// Close only the pinned owned gate, then remove only its exact guest route.
// Unknown identity or failed observation retains the intent for explicit drain.
func (n *PersistentNetwork) closeRestoreGate(ctx context.Context) error {
	host, err := n.hostLink(ctx, n.net.outer)
	if err != nil {
		return err
	}
	if host == nil || host.Index != n.claim.HostIfIndex || host.Alias != HostLinkAliasPrefix+n.claim.ID {
		return ErrRecoveryRequired
	}
	_, commandErr := n.net.run(ctx, "", "/usr/sbin/ip", "link", "set", n.net.outer, "down")
	host, err = n.hostLink(ctx, n.net.outer)
	if err != nil || host == nil || host.Index != n.claim.HostIfIndex || host.Alias != HostLinkAliasPrefix+n.claim.ID || linkUp(*host) {
		return errors.Join(ErrRecoveryRequired, commandErr, err)
	}
	a := persistentPoolAddresses(n.claim.Slot)
	raw, err := n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
	if err != nil {
		return err
	}
	var routes []poolRoute
	if json.Unmarshal(raw, &routes) != nil {
		return ErrRecoveryRequired
	}
	count := 0
	for _, r := range routes {
		if r.Destination == a.GuestSubnet {
			if r.Dev != n.net.outer || r.Gateway != a.PeerIP {
				return ErrRecoveryRequired
			}
			count++
		}
	}
	if count > 1 {
		return ErrRecoveryRequired
	}
	if count == 1 {
		if _, err = n.net.run(ctx, "", "/usr/sbin/ip", "route", "del", a.GuestSubnet, "via", a.PeerIP, "dev", n.net.outer); err != nil {
			return err
		}
	}
	raw, err = n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
	if err != nil {
		return err
	}
	routes = nil
	if json.Unmarshal(raw, &routes) != nil {
		return ErrRecoveryRequired
	}
	for _, r := range routes {
		if r.Destination == a.GuestSubnet {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// VerifyReleasedPersistentNetworkHistory validates all journal phases. Kernel
// absence must be checked separately by the forwarding owner before restoration.
//
// It is the only pool reader that does not take the pool lock: the service
// installer's drain verifier calls it from its own process, and taking the
// lock would create the helper's /run lock file. That is safe for the history
// prune. The prune only removes records, released ones last, so a read racing
// it can lose a file between the listing and its read (an error) or see a
// set with a removed released record (an unreleased allocation, refused). It
// can never pass a state that did not exist. And the drain verifier runs only
// with the runtime drained or under the recovery helper, neither of which
// runs a qualification lane. Every state an interrupted prune leaves, with
// every allocation released, passes.
func VerifyReleasedPersistentNetworkHistory(workspace string) error {
	entries, e := readPool(workspace)
	if e != nil {
		return e
	}
	for _, r := range entries {
		if !r.Released {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// VerifyReleasedPersistentNetworkHistoryExcept is
// VerifyReleasedPersistentNetworkHistory with exactly one allocation, held,
// still held by a live session: active (its intent and active records), not
// staged, no activation intent, not released. Every other allocation must be
// released, and held must be present. It exists for one reviewed lab
// teardown (the M5 r4 abandon mode w3pp-e4), whose abandoned source VMM still
// runs, paused, and so still holds its claim when the teardown plans; the
// unmodified verifier runs after the helper's stop released it. Read-only,
// lock-free like VerifyReleasedPersistentNetworkHistory, and never a
// substitute for it.
func VerifyReleasedPersistentNetworkHistoryExcept(workspace, held string) error {
	if !operationPattern.MatchString(held) {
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
		if id != held || r.Claim.ID != held || !r.Active || r.Staged || r.ActivationIntent {
			return ErrRecoveryRequired
		}
		found = true
	}
	if !found {
		return ErrRecoveryRequired
	}
	return nil
}

// InspectHeldPersistentNetwork proves, read-only, that the host holds
// exactly the one live allocation held and that its host objects are the ones
// the product's setup created for it. It exists for the M5 r4 abandon mode
// w3pp-e4, whose plan runs while the abandoned VMM still holds the claim
// (VerifyReleasedPersistentNetworkHistoryExcept); the teardown runs the
// unmodified verifiers after the helper's stop released it.
//
// It is the product's own owned-inventory proof (preflightInventory without
// a candidate, as qualificationPoolInventory runs it) over the pool with held
// the only unreleased allocation: the host table's digest is the recorded
// host policy and no other acpn_ table exists, the namespace table's digest
// is the recorded namespace policy, the host end has the recorded ifindex and
// alias and no other acpo/acpi link exists, the host end has exactly its
// HostIP/30, and every route into the pool ranges is the allocation's own.
// In addition, the IPv4 routes through the host end must be exactly the ones
// setup and the kernel create (the guest subnet via the peer and the
// connected transit subnet, both in main and present once; the host
// address's local route and the transit broadcast routes in local, at most
// once each), with no multipath next hop through it. The claim's process owner is the helper that
// created it, so the proof takes the recorded owner instead of this
// process's. It takes no lock and creates nothing: it reads the pool records
// and runs only "ip -j ... show", "nft -j list" and, in the namespace,
// "ip netns exec <namespace> nft -j list".
func InspectHeldPersistentNetwork(ctx context.Context, workspace, held string) (HeldPersistentNetwork, error) {
	return inspectHeldPersistentNetwork(ctx, workspace, held, nil)
}

func inspectHeldPersistentNetwork(ctx context.Context, workspace, held string, executor func(context.Context, string, string, ...string) ([]byte, error)) (HeldPersistentNetwork, error) {
	if e := VerifyReleasedPersistentNetworkHistoryExcept(workspace, held); e != nil {
		return HeldPersistentNetwork{}, e
	}
	entries, e := readPool(workspace)
	if e != nil {
		return HeldPersistentNetwork{}, e
	}
	c := entries[held].Claim
	if c.HostIfIndex <= 0 || c.Slot < 1 || c.Slot > persistentNetworkSlots || c.Namespace != "ac-persistent-"+held ||
		!digestPattern.MatchString(c.HostPolicySHA256) || !digestPattern.MatchString(c.NamespacePolicySHA256) {
		return HeldPersistentNetwork{}, fmt.Errorf("%w: the held allocation %s is not a complete active claim", ErrRecoveryRequired, held)
	}
	n, e := NewPersistentNetwork(workspace, held, c.Namespace)
	if e != nil {
		return HeldPersistentNetwork{}, e
	}
	n.net.executor = executor
	if _, e = n.preflightInventory(ctx, entries, c.Owner, false); e != nil {
		return HeldPersistentNetwork{}, e
	}
	a := persistentPoolAddresses(c.Slot)
	raw, e := n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
	if e != nil {
		return HeldPersistentNetwork{}, e
	}
	// The route inventory through the host end is exactly what setup and the
	// kernel create: the guest route via the peer (main table) and, for the
	// host end's one address, the connected transit route (main) and the
	// local and broadcast routes (local table; the network-address broadcast
	// is kernel-version dependent), each at most once. No other table, type,
	// prefix or multipath next hop through the host end is the allocation's.
	var routes []poolRoute
	if json.Unmarshal(raw, &routes) != nil {
		return HeldPersistentNetwork{}, ErrRecoveryRequired
	}
	transit := netip.MustParsePrefix(a.TransitSubnet)
	guest := netip.MustParsePrefix(a.GuestSubnet)
	host := netip.MustParseAddr(a.HostIP)
	network := transit.Addr()
	broadcast := network.Next().Next().Next()
	seen := map[string]int{}
	for _, r := range routes {
		for _, hop := range r.Nexthops {
			if hop.Dev == n.net.outer {
				return HeldPersistentNetwork{}, fmt.Errorf("%w: a multipath route %s has a next hop through the held host end %s, which setup never creates", ErrRecoveryRequired, r.Destination, n.net.outer)
			}
		}
		if r.Dev != n.net.outer {
			continue
		}
		p, e := poolPrefix(r.Destination)
		if e != nil {
			return HeldPersistentNetwork{}, e
		}
		main := (r.Table == "" || r.Table == "main") && (r.Type == "" || r.Type == "unicast")
		local := r.Table == "local" && r.Gateway == "" && p.Bits() == 32
		key := ""
		switch {
		case main && r.Gateway == "" && p == transit:
			key = "connected"
		case local && r.Type == "local" && p.Addr() == host:
			key = "local"
		case local && r.Type == "broadcast" && (p.Addr() == broadcast || p.Addr() == network):
			key = "broadcast " + p.Addr().String()
		case main && p == guest && r.Gateway == a.PeerIP:
			key = "guest"
		default:
			return HeldPersistentNetwork{}, fmt.Errorf("%w: route %s via %q dev %s (type %q, table %q) is not one the held allocation's setup created", ErrRecoveryRequired, r.Destination, r.Gateway, r.Dev, r.Type, r.Table)
		}
		if seen[key]++; seen[key] > 1 {
			return HeldPersistentNetwork{}, fmt.Errorf("%w: the held allocation's %s route %s dev %s is present more than once", ErrRecoveryRequired, key, r.Destination, r.Dev)
		}
	}
	if seen["guest"] != 1 {
		return HeldPersistentNetwork{}, fmt.Errorf("%w: the held allocation's guest route %s via %s dev %s is not present exactly once (%d)", ErrRecoveryRequired, a.GuestSubnet, a.PeerIP, n.net.outer, seen["guest"])
	}
	if seen["connected"] != 1 {
		return HeldPersistentNetwork{}, fmt.Errorf("%w: the held allocation's connected transit route %s dev %s is missing", ErrRecoveryRequired, a.TransitSubnet, n.net.outer)
	}
	return HeldPersistentNetwork{ID: held, Namespace: c.Namespace, Slot: c.Slot, HostLink: n.net.outer, HostIfIndex: c.HostIfIndex, HostAddress: a.HostIP + "/30",
		HostTable: n.net.table, HostPolicySHA256: c.HostPolicySHA256, NamespacePolicySHA256: c.NamespacePolicySHA256, GuestRoute: a.GuestSubnet + " via " + a.PeerIP}, nil
}
