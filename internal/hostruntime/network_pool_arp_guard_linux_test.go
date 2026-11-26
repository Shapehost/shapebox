//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// SEC-06 ARP guard lifecycle on the fake kernel (poolKernel): the guard is
// installed with the inet table in one transaction, bound by
// NamespacePolicySHA256, removed with it in one transaction, and its absence
// is part of VerifyGone. Allocations set up by a helper from before the guard
// keep their recorded digest and release exactly as before.

func setupARPGuardPool(t *testing.T, k *poolKernel, id string) *PersistentNetwork {
	t.Helper()
	requireForwarding(t)
	requirePoolTransactionLock(t)
	n := poolFixture(t, k, privatePoolWorkspace(t), strings.Repeat(id, 32))
	if e := n.Setup(context.Background(), 61001); e != nil {
		t.Fatal(e)
	}
	return n
}

func inetOnlyDigest(t *testing.T, k *poolKernel, n *PersistentNetwork) string {
	t.Helper()
	raw, e := k.run(context.Background(), "", "/usr/sbin/ip", "netns", "exec", n.claim.Namespace, "/usr/sbin/nft", "-j", "list", "table", "inet", n.net.table)
	if e != nil {
		t.Fatal(e)
	}
	digest, e := canonicalPoolTable(raw, n.net.table)
	if e != nil {
		t.Fatal(e)
	}
	return digest
}

func TestPersistentNetworkARPGuardInstalledBoundAndRemoved(t *testing.T) {
	k := newPoolKernel()
	n := setupARPGuardPool(t, k, "d")
	ctx := context.Background()
	a := persistentPoolAddresses(n.Slot())
	ns := n.claim.Namespace
	if got := k.tables[ns]["arp/"+n.net.table]; got != guestARPPolicy(n.net.table, "tap0", a.GuestIP, a.MAC) {
		t.Fatalf("namespace ARP guard not installed for the slot's address and MAC:\n%s", got)
	}
	if got := k.tables[ns][n.net.table]; got != poolPolicy(n.net.table, "tap0", n.net.inner, false, a, n.claim.Limits) {
		t.Fatal("namespace inet table changed by the ARP guard")
	}
	for key := range k.tables[""] {
		if strings.HasPrefix(key, "arp/") {
			t.Fatal("host namespace received an ARP table", key)
		}
	}
	installs := 0
	for _, entry := range k.nftLog {
		if strings.HasPrefix(entry, ns+"|-f -|") {
			installs++
			if !strings.Contains(entry, "table inet "+n.net.table+" {") || !strings.Contains(entry, "table arp "+n.net.table+" {") {
				t.Fatal("namespace tables were not installed in one transaction")
			}
		}
	}
	if installs != 1 {
		t.Fatalf("namespace policy loaded %d times", installs)
	}
	if n.claim.NamespacePolicySHA256 == inetOnlyDigest(t, k, n) {
		t.Fatal("namespace policy digest does not bind the ARP guard")
	}
	if digest, e := n.policyDigest(ctx, true); e != nil || digest != n.claim.NamespacePolicySHA256 {
		t.Fatal("namespace digest not reproducible", e)
	}
	k.nftLog = nil
	if e := n.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if _, ok := k.tables[ns]["arp/"+n.net.table]; ok {
		t.Fatal("release left the ARP guard")
	}
	if _, ok := k.tables[ns][n.net.table]; ok {
		t.Fatal("release left the inet table")
	}
	removed := false
	for _, entry := range k.nftLog {
		if strings.HasPrefix(entry, ns+"|") && strings.Contains(entry, "delete table") {
			if entry != ns+"|-f -|"+poolNamespaceDelete(n.net.table) || removed {
				t.Fatalf("namespace tables not removed by one transaction: %q", entry)
			}
			removed = true
		}
	}
	if !removed {
		t.Fatal("namespace tables were not removed")
	}
	if e := n.VerifyGone(ctx); e != nil {
		t.Fatal(e)
	}
	// A leftover guard alone is not "gone".
	k.tables[ns]["arp/"+n.net.table] = guestARPPolicy(n.net.table, "tap0", a.GuestIP, a.MAC)
	if e := n.VerifyGone(ctx); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("leftover ARP guard accepted as gone", e)
	}
}

// Changing, loosening or removing the ARP guard after setup changes the
// namespace digest: release refuses and deletes nothing.
func TestPersistentNetworkARPGuardTamperRequiresRecovery(t *testing.T) {
	for _, change := range []string{"removed", "sender-ip-rule-removed", "sender-mac-rule-removed", "foreign-address", "inet-removed"} {
		t.Run(change, func(t *testing.T) {
			k := newPoolKernel()
			n := setupARPGuardPool(t, k, "e")
			a := persistentPoolAddresses(n.Slot())
			ns, key := n.claim.Namespace, "arp/"+n.net.table
			guard := k.tables[ns][key]
			switch change {
			case "removed":
				delete(k.tables[ns], key)
			case "sender-ip-rule-removed":
				k.tables[ns][key] = strings.Replace(guard, ` iifname "tap0" arp saddr ip != `+a.GuestIP+` counter name arp_spoof_drops drop`+"\n", "", 1)
			case "sender-mac-rule-removed":
				k.tables[ns][key] = strings.Replace(guard, ` iifname "tap0" arp saddr ether != `+a.MAC+` counter name arp_spoof_drops drop`+"\n", "", 1)
			case "foreign-address":
				k.tables[ns][key] = strings.ReplaceAll(guard, a.GuestIP, persistentSpoofIP(n.Slot()))
			case "inet-removed":
				delete(k.tables[ns], n.net.table)
			}
			if k.tables[ns][key] == guard && change != "removed" && change != "inet-removed" {
				t.Fatal("tamper did not apply")
			}
			if e := n.Close(context.Background()); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("tampered namespace policy released", e)
			}
			if change != "removed" {
				if _, ok := k.tables[ns][key]; !ok {
					t.Fatal("release deleted a tampered ARP guard")
				}
			}
			if change != "inet-removed" {
				if _, ok := k.tables[ns][n.net.table]; !ok {
					t.Fatal("release deleted the inet table of a tampered namespace")
				}
			}
		})
	}
}

// Upgrade compatibility: an allocation set up by a helper from before the ARP
// guard holds only the inet table. Its recorded digest is the inet-only
// canonical digest, the new helper reproduces it, and release removes the
// inet table with the same single command as before.
func TestPersistentNetworkPreARPGuardAllocationReleasesUnchanged(t *testing.T) {
	k := newPoolKernel()
	k.legacyARP = true
	n := setupARPGuardPool(t, k, "f")
	ctx := context.Background()
	ns := n.claim.Namespace
	if _, ok := k.tables[ns]["arp/"+n.net.table]; ok {
		t.Fatal("legacy fake installed an ARP guard")
	}
	if n.claim.NamespacePolicySHA256 != inetOnlyDigest(t, k, n) {
		t.Fatal("inet-only namespace digest differs from the pre-guard digest")
	}
	k.legacyARP = false
	k.nftLog = nil
	if e := n.Close(ctx); e != nil {
		t.Fatal(e)
	}
	deletes := 0
	for _, entry := range k.nftLog {
		if strings.HasPrefix(entry, ns+"|") && strings.Contains(entry, "delete") {
			deletes++
			if entry != ns+"|delete table inet "+n.net.table+"|" {
				t.Fatalf("pre-guard release changed: %q", entry)
			}
		}
	}
	if deletes != 1 {
		t.Fatalf("pre-guard release issued %d namespace deletes", deletes)
	}
	if e := n.VerifyGone(ctx); e != nil {
		t.Fatal(e)
	}
}

func TestRecoveryNamespaceTableInventoryAcceptsOnlyOwnARPGuard(t *testing.T) {
	for _, good := range []string{
		`{"nftables":[{"table":{"family":"inet","name":"owned"}},{"table":{"family":"arp","name":"owned"}}]}`,
		`{"nftables":[{"metainfo":{}},{"table":{"family":"arp","name":"owned"}},{"table":{"family":"inet","name":"owned"}}]}`,
	} {
		if e := recoveryOnlyTable([]byte(good), "owned"); e != nil {
			t.Fatal(good, e)
		}
	}
	for _, bad := range []string{
		`{"nftables":[{"table":{"family":"arp","name":"owned"}}]}`,
		`{"nftables":[{"table":{"family":"inet","name":"owned"}},{"table":{"family":"arp","name":"foreign"}}]}`,
		`{"nftables":[{"table":{"family":"inet","name":"owned"}},{"table":{"family":"arp","name":"owned"}},{"table":{"family":"arp","name":"owned"}}]}`,
		`{"nftables":[{"table":{"family":"inet","name":"owned"}},{"table":{"family":"inet","name":"owned"}}]}`,
		`{"nftables":[{"table":{"family":"inet","name":"owned"}},{"table":{"family":"ip","name":"owned"}}]}`,
		`{"nftables":[{"table":{"family":"inet","name":"owned"}},{"table":{"family":"bridge","name":"owned"}}]}`,
		`{"nftables":[{"table":{"family":"netdev","name":"owned"}}]}`,
	} {
		if recoveryOnlyTable([]byte(bad), "owned") == nil {
			t.Fatal("unexpected namespace policy accepted", bad)
		}
	}
	if recoveryOnlyTable([]byte(`{"nftables":[{"table":{"family":"arp","name":"owned"}}]}`), "") == nil {
		t.Fatal("ARP table accepted in a namespace that must be empty")
	}
}
