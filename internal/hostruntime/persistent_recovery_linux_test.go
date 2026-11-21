//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRecoveryNeverConfusesReusedProcessIdentity(t *testing.T) {
	current, e := ownershipProcess(os.Getpid())
	if e != nil {
		t.Fatal(e)
	}
	if e = recoveryDead(current); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("live owner accepted", e)
	}
	reused := current
	reused.StartTicks++
	if e = recoveryDead(reused); e != nil {
		t.Fatal("different start time should establish old identity gone", e)
	}
	// This only observes the current process. No signal or PID adoption is used.
	again, e := ownershipProcess(os.Getpid())
	if e != nil || again != current {
		t.Fatal("identity changed", e)
	}
}
func TestRecoveryObjectSealRejectsSubstitutionAndOptionalAbsence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resource")
	if e := os.WriteFile(path, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	identity, _, e := ownershipObjectFD(int(f.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, path+".old"); e != nil {
		t.Fatal(e)
	}
	if opened, _, e := recoveryOpen(path, identity, false, true); e != nil || opened != nil {
		t.Fatal("expected absence rejected", e)
	}
	if _, _, e := recoveryOpen(path, identity, false, false); e == nil {
		t.Fatal("mandatory absence accepted")
	}
	if e = os.WriteFile(path, []byte("new"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e := recoveryOpen(path, identity, false, true); e == nil {
		t.Fatal("replacement accepted")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(path+".old", path); e != nil {
		t.Fatal(e)
	}
	if _, _, e := recoveryOpen(path, identity, false, true); e == nil {
		t.Fatal("symlink accepted")
	}
}
func TestRecoveryNamespaceScanRejectsTaskAndForeignDescriptor(t *testing.T) {
	proc := t.TempDir()
	target := filepath.Join(t.TempDir(), "namespace")
	if e := os.WriteFile(target, []byte("ns"), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(target)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	identity, _, e := ownershipObjectFD(int(f.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	base := filepath.Join(proc, strconv.Itoa(os.Getpid()))
	task := filepath.Join(base, "task", "1", "ns")
	fds := filepath.Join(base, "fd")
	for _, dir := range []string{task, fds} {
		if e = os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	// The scanner excludes precisely the recovery-owned descriptor, not all FDs
	// in its own process. A second reference blocks cleanup.
	own := filepath.Join(fds, strconv.Itoa(int(f.Fd())))
	if e = os.Symlink(target, own); e != nil {
		t.Fatal(e)
	}
	if e = recoveryNamespaceUnusedAt(context.Background(), proc, identity, int(f.Fd())); e != nil {
		t.Fatal(e)
	}
	other := filepath.Join(fds, "99999")
	if e = os.Symlink(target, other); e != nil {
		t.Fatal(e)
	}
	if e = recoveryNamespaceUnusedAt(context.Background(), proc, identity, int(f.Fd())); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("foreign descriptor accepted", e)
	}
	os.Remove(other)
	threadFDs := filepath.Join(filepath.Dir(task), "fd")
	if e = os.Mkdir(threadFDs, 0700); e != nil {
		t.Fatal(e)
	}
	threadRef := filepath.Join(threadFDs, "12345")
	if e = os.Symlink(target, threadRef); e != nil {
		t.Fatal(e)
	}
	if e = recoveryNamespaceUnusedAt(context.Background(), proc, identity, int(f.Fd())); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("unshared thread descriptor accepted", e)
	}
	os.Remove(threadRef)
	if e = os.Symlink(target, filepath.Join(task, "net")); e != nil {
		t.Fatal(e)
	}
	if e = recoveryNamespaceUnusedAt(context.Background(), proc, identity, int(f.Fd())); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("task namespace accepted", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = recoveryNamespaceUnusedAt(ctx, proc, identity, int(f.Fd())); !errors.Is(e, context.Canceled) {
		t.Fatal("cancellation ignored", e)
	}
}
func TestRecoveryCgroupRejectsTasksAndChildGroups(t *testing.T) {
	path := t.TempDir()
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	write := func(value string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(path, "cgroup.procs"), []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("123\n")
	if recoveryEmptyCgroup(f) == nil {
		t.Fatal("populated group accepted")
	}
	write("")
	if e = recoveryEmptyCgroup(f); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(path, "child"), 0700); e != nil {
		t.Fatal(e)
	}
	if recoveryEmptyCgroup(f) == nil {
		t.Fatal("child group accepted")
	}
}
func recoveryTestClaim() poolClaim {
	return poolClaim{ID: strings.Repeat("a", 32), Slot: 1, HostIfIndex: 42}
}
func TestRecoveryNamespaceTopologyRejectsForeignResources(t *testing.T) {
	claim := recoveryTestClaim()
	good := `[{"ifname":"lo","ifindex":1,"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},{"ifname":"tap0","ifindex":2,"linkinfo":{"info_kind":"tun"},"addr_info":[{"family":"inet","local":"10.252.0.5","prefixlen":30}]},{"ifname":"acpiaaaaaaaaaa","ifindex":3,"link_index":42,"linkinfo":{"info_kind":"veth"},"addr_info":[{"family":"inet","local":"10.253.0.6","prefixlen":30}]}]`
	if e := recoveryNamespaceTopology([]byte(good), claim, true); e != nil {
		t.Fatal("valid topology rejected", e)
	}
	for _, bad := range []string{strings.Replace(good, "tap0", "foreign", 1), strings.Replace(good, `"link_index":42`, `"link_index":43`, 1), strings.Replace(good, "10.252.0.5", "10.252.0.9", 1), strings.Replace(good, `"tun"`, `"bridge"`, 1)} {
		if recoveryNamespaceTopology([]byte(bad), claim, true) == nil {
			t.Fatal("unsafe topology accepted")
		}
	}
	if recoveryNamespaceTopology([]byte(good), claim, false) == nil {
		t.Fatal("inner veth accepted with absent host peer")
	}
}
func TestRecoveryRoutesRejectForeignRoutesAndSupportPartialDeletion(t *testing.T) {
	c := recoveryTestClaim()
	outer := "acpo" + c.ID[:10]
	inner := "acpi" + c.ID[:10]
	host := fmt.Sprintf(`[{"dst":"10.253.0.4/30","dev":%q},{"dst":"10.252.0.4/30","dev":%q,"gateway":"10.253.0.6"},{"dst":"default","dev":"eth0","gateway":"192.0.2.1"}]`, outer, outer)
	if e := recoveryRoutes([]byte(host), c, false, true); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{strings.Replace(host, "10.253.0.6", "10.253.0.7", 1), strings.Replace(host, outer, "foreign", 1)} {
		if recoveryRoutes([]byte(bad), c, false, true) == nil {
			t.Fatal("foreign route accepted")
		}
	}
	if recoveryRoutes([]byte(host), c, false, false) == nil {
		t.Fatal("routes remain after link absence")
	}
	if e := recoveryRoutes([]byte(`[{"dst":"default","dev":"eth0"}]`), c, false, false); e != nil {
		t.Fatal("unrelated default route rejected", e)
	}
	ns := fmt.Sprintf(`[{"dst":"default","dev":%q,"gateway":"10.253.0.5"},{"dst":"10.252.0.4/30","dev":"tap0"},{"dst":"10.253.0.4/30","dev":%q}]`, inner, inner)
	if e := recoveryRoutes([]byte(ns), c, true, true); e != nil {
		t.Fatal(e)
	}
	if recoveryRoutes([]byte(strings.Replace(ns, "10.252.0.4/30", "192.0.2.0/24", 1)), c, true, true) == nil {
		t.Fatal("foreign namespace route accepted")
	}
	if e := recoveryRoutes([]byte(`[{"dst":"10.252.0.4/30","dev":"tap0"}]`), c, true, false); e != nil {
		t.Fatal("partial link removal rejected", e)
	}
}
func TestRecoveryNamespaceTableInventory(t *testing.T) {
	for _, good := range []string{`{"nftables":[]}`, `{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"owned"}}]}`} {
		if e := recoveryOnlyTable([]byte(good), "owned"); e != nil {
			t.Fatal(e)
		}
	}
	for _, bad := range []string{`{}`, `{"nftables":[{"table":{"family":"inet","name":"foreign"}}]}`, `{"nftables":[{"rule":{}}]}`} {
		if recoveryOnlyTable([]byte(bad), "owned") == nil {
			t.Fatal("unexpected namespace policy accepted")
		}
	}
}
func TestRecoveryOwnerUsesRecordedHelperNotCurrentProcess(t *testing.T) {
	p := PersistentOwnership{BootID: "boot", Helper: ProcessIdentity{PID: 2000000234, StartTicks: 567}}
	first := recoveryOwner(p)
	p.Helper.StartTicks++
	if first == recoveryOwner(p) {
		t.Fatal("start identity not bound")
	}
	if len(first) != 64 {
		t.Fatal("invalid digest")
	}
}

func TestRecoveryNamespaceAliasSurvivesOriginalRemoval(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "original")
	alias := filepath.Join(dir, "alias")
	if e := os.WriteFile(original, []byte("namespace"), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(original)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	identity, _, e := ownershipObjectFD(int(f.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	if e = recoveryNamespaceAliases(context.Background(), dir, "original", identity); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(original, alias); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(original); e != nil {
		t.Fatal(e)
	}
	if e = recoveryNamespaceAliases(context.Background(), dir, "original", identity); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("alias survived original removal but was accepted", e)
	}
	if e = os.Remove(alias); e != nil {
		t.Fatal(e)
	}
	if e = recoveryNamespaceAliases(context.Background(), dir, "original", identity); e != nil {
		t.Fatal(e)
	}
}
func TestRecoveryReleasedClaimRemainsReplayable(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned pool journal")
	}
	workspace := t.TempDir()
	if e := os.Chmod(workspace, 0700); e != nil {
		t.Fatal(e)
	}
	claim := poolClaim{Version: 1, ID: strings.Repeat("a", 32), Namespace: "ac-persistent-" + strings.Repeat("a", 32), Slot: 1, Owner: strings.Repeat("b", 64), Uplink: "eth0", CreatedAt: time.Now().UTC(), HostPolicySHA256: strings.Repeat("c", 64), NamespacePolicySHA256: strings.Repeat("d", 64), HostIfIndex: 42}
	for _, phase := range []struct {
		suffix string
		value  poolClaim
	}{{".intent.json", poolBase(claim)}, {".active.json", claim}, {".released.json", claim}} {
		if e := writePool(workspace, phase.suffix, phase.value); e != nil {
			t.Fatal(e)
		}
	}
	entries, e := readPool(workspace)
	if e != nil {
		t.Fatal(e)
	}
	entry := entries[claim.ID]
	if !entry.Active || !entry.Released || entry.Claim != claim {
		t.Fatal("released claim lost immutable active proof")
	}
	if e = writePool(workspace, ".released.json", claim); e != nil {
		t.Fatal("exact release replay rejected", e)
	}
}
