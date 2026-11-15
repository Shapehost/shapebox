//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/sys/unix"
	"path/filepath"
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
	if host == nil || host.Index != n.claim.HostIfIndex || host.Alias != "agents-cloud:"+n.claim.ID || linkUp(*host) != opened {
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
	if found != 1 {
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
func (n *PersistentNetwork) ActivateForRestore(ctx context.Context, stage PersistentNetworkStage) (PersistentNetworkActivation, error) {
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
	if _, e = n.net.run(ctx, "", "/usr/sbin/ip", "link", "set", n.net.outer, "up"); e != nil {
		return PersistentNetworkActivation{}, e
	}
	if e = n.verifyRestoreKernel(ctx, true); e != nil {
		return PersistentNetworkActivation{}, e
	}
	if e = writePool(n.workspace, ".active.json", n.claim); e != nil {
		return PersistentNetworkActivation{}, e
	}
	n.active = true
	return PersistentNetworkActivation{Version: 1, Stage: stage}, nil
}

// VerifyReleasedPersistentNetworkHistory validates all journal phases. Kernel
// absence must be checked separately by the forwarding owner before restoration.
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
