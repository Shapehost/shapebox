//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Recovery never signals a process or adopts a runtime. All filesystem objects
// remain pinned until cleanup ends. Like other root lifecycle operations, this
// requires no concurrent privileged actor changing mounts/network objects.
type recoveryResources struct {
	work, jail, root, data, cgroup, namespace *os.File
	nsPath, cgPath                            string
	network                                   *PersistentNetwork
	claim                                     poolClaim
	hostLink, hostTable                       bool
	// tombstoned: the claim came from the owner's tenant network tombstone
	// (released and pruned from the pool).
	tombstoned bool
}

func (r *recoveryResources) close() {
	for _, f := range []*os.File{r.work, r.jail, r.root, r.data, r.cgroup, r.namespace} {
		if f != nil {
			f.Close()
		}
	}
}
func recoveryOpen(path string, expected ObjectIdentity, directory, optional bool) (*os.File, unix.Stat_t, error) {
	flags := unix.O_RDONLY | unix.O_NONBLOCK
	if directory {
		flags |= unix.O_DIRECTORY
	}
	fd, e := openOwnershipPath(path, flags)
	if optional && os.IsNotExist(e) {
		return nil, unix.Stat_t{}, nil
	}
	if e != nil {
		return nil, unix.Stat_t{}, e
	}
	obj, st, e := ownershipObjectFD(fd)
	if e != nil || obj != expected {
		unix.Close(fd)
		return nil, st, ErrRecoveryRequired
	}
	return os.NewFile(uintptr(fd), path), st, nil
}
func recoveryDead(identity ProcessIdentity) error {
	current, e := ownershipProcess(identity.PID)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if current == identity {
		return ErrRecoveryRequired
	}
	return nil
}
func recoveryOwner(r PersistentOwnership) string {
	sum := sha256.Sum256([]byte(r.BootID + ":" + strconv.Itoa(r.Helper.PID) + ":" + strconv.FormatUint(r.Helper.StartTicks, 10)))
	return hex.EncodeToString(sum[:])
}
func recoveryReadDir(path string, limit int) ([]os.DirEntry, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	entries, e := f.ReadDir(limit + 1)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(entries) > limit {
		return nil, ErrRecoveryRequired
	}
	return entries, nil
}
func recoveryNamespaceUnused(ctx context.Context, identity ObjectIdentity, ownFD int) error {
	return recoveryNamespaceUnusedAt(ctx, "/proc", identity, ownFD)
}
func recoveryNamespaceUnusedAt(ctx context.Context, procRoot string, identity ObjectIdentity, ownFD int) error {
	processes, e := recoveryReadDir(procRoot, 32768)
	if e != nil {
		return e
	}
	total := 0
	for _, process := range processes {
		if e = ctx.Err(); e != nil {
			return e
		}
		pid, pe := strconv.Atoi(process.Name())
		if pe != nil || pid < 1 {
			continue
		}
		base := filepath.Join(procRoot, process.Name())
		tasks, e := recoveryReadDir(base+"/task", 4096)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		for _, task := range tasks {
			if e = ctx.Err(); e != nil {
				return e
			}
			obj, _, e := ownershipProcObject(base+"/task/"+task.Name()+"/ns/net", unix.O_RDONLY)
			if os.IsNotExist(e) {
				continue
			}
			if e != nil {
				return e
			}
			if obj == identity {
				return ErrRecoveryRequired
			}
		}
		fdPaths := []string{base + "/fd"}
		for _, task := range tasks {
			fdPaths = append(fdPaths, base+"/task/"+task.Name()+"/fd")
		}
		for _, fdPath := range fdPaths {
			fds, e := recoveryReadDir(fdPath, 65536)
			if os.IsNotExist(e) {
				continue
			}
			if e != nil {
				return e
			}
			total += len(fds)
			if total > 131072 {
				return ErrRecoveryRequired
			}
			for _, entry := range fds {
				if e = ctx.Err(); e != nil {
					return e
				}
				if pid == os.Getpid() && entry.Name() == strconv.Itoa(ownFD) {
					continue
				}
				var st unix.Stat_t
				e = unix.Stat(fdPath+"/"+entry.Name(), &st)
				if os.IsNotExist(e) {
					continue
				}
				if e != nil {
					return e
				}
				if (ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}) == identity {
					return ErrRecoveryRequired
				}
			}
		}
	}
	return nil
}
func recoveryEmptyCgroup(f *os.File) error {
	if f == nil {
		return nil
	}
	path := "/proc/self/fd/" + strconv.Itoa(int(f.Fd()))
	raw, e := os.ReadFile(path + "/cgroup.procs")
	if e != nil || strings.TrimSpace(string(raw)) != "" {
		return ErrRecoveryRequired
	}
	entries, e := recoveryReadDir(path, 256)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func inspectRecoveryResources(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) (r *recoveryResources, err error) {
	return inspectRecoveryResourcesMode(ctx, p, prepared, &launched, false)
}
func inspectRecoveryResourcesMode(ctx context.Context, p Profile, prepared PersistentOwnership, launched *LaunchedOwnership, containedLive bool) (r *recoveryResources, err error) {
	return inspectRecoveryResourcesLocation(ctx, p, prepared, launched, containedLive, false)
}

func inspectRecoveryResourcesLocation(ctx context.Context, p Profile, prepared PersistentOwnership, launched *LaunchedOwnership, containedLive, ambiguousQuarantine bool) (r *recoveryResources, err error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if os.Geteuid() != 0 || prepared.Validate() != nil || (launched != nil && launched.Validate(prepared) != nil) || prepared.ProfileSHA256 != profileHash(p) || prepared.RuntimeProfileSHA256 != p.RuntimeShape().SHA256() || prepared.RuntimeUID != p.UID || prepared.RuntimeGID != p.GID || prepared.NetworkMode != persistentNetworkMode(p) {
		return nil, ErrRecoveryRequired
	}
	maximum := p.RuntimeShape().DiskMiB << 20
	if prepared.RootSize > maximum || prepared.DataSize > maximum-prepared.RootSize {
		return nil, ErrRecoveryRequired
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || strings.TrimSpace(string(boot)) != prepared.BootID {
		return nil, ErrRecoveryRequired
	}
	if e = recoveryHelperGone(ctx, prepared.Helper); e != nil {
		return nil, e
	}
	if launched != nil {
		if e = recoveryDead(launched.Process); e != nil {
			return nil, e
		}
	}
	r = &recoveryResources{}
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	work, locationErr := transitionRecoveryWorkRoot(p, prepared, ambiguousQuarantine)
	if locationErr != nil {
		return r, locationErr
	}
	jail := filepath.Join(work, "jails", "firecracker", prepared.OperationID, "root")
	var st unix.Stat_t
	r.work, st, e = recoveryOpen(work, prepared.Work, true, false)
	if e != nil {
		return r, e
	}
	if st.Uid != 0 || st.Mode&07777 != 0700 {
		return r, ErrRecoveryRequired
	}
	r.jail, st, e = recoveryOpen(jail, prepared.Jail, true, false)
	if e != nil {
		return r, e
	}
	if (st.Uid != 0 && st.Uid != p.UID) || st.Mode&0022 != 0 {
		return r, ErrRecoveryRequired
	}
	for _, item := range []struct {
		name     string
		identity ObjectIdentity
		size     int64
		target   **os.File
	}{{"root.ext4", prepared.RootDisk, prepared.RootSize, &r.root}, {"data.ext4", prepared.DataDisk, prepared.DataSize, &r.data}} {
		f, ds, e := recoveryOpen(filepath.Join(jail, item.name), item.identity, false, false)
		if e != nil {
			return r, e
		}
		*item.target = f
		if ds.Mode&unix.S_IFMT != unix.S_IFREG || ds.Mode&07777 != 0600 || ds.Uid != p.UID || ds.Gid != p.GID || ds.Nlink != 1 || ds.Size != item.size {
			return r, ErrRecoveryRequired
		}
	}
	r.cgPath = filepath.Join(persistentCgroup, prepared.OperationID)
	r.cgroup, st, e = recoveryOpen(r.cgPath, prepared.Cgroup, true, !containedLive)
	if e != nil {
		return r, e
	}
	if r.cgroup != nil && (st.Uid != 0 || st.Mode&0022 != 0) {
		return r, ErrRecoveryRequired
	}
	if !containedLive {
		if e = recoveryEmptyCgroup(r.cgroup); e != nil {
			return r, e
		}
	}
	r.nsPath = filepath.Join(recoveryNetnsDir, "ac-persistent-"+prepared.OperationID)
	if e = r.pinNamespace(ctx, prepared, containedLive); e != nil {
		return r, e
	}

	if prepared.NetworkMode == "restricted_ipv4_egress" {
		if e = r.inspectNetwork(ctx, p, prepared); e != nil {
			return r, e
		}
	} else if r.namespace != nil {
		if e = r.inspectIsolatedNamespace(ctx); e != nil {
			return r, e
		}
	}
	return r, nil
}

// recoveryNetnsDir holds the named network namespaces (ip netns).
const recoveryNetnsDir = "/run/netns"

// pinNamespace opens the create's namespace at r.nsPath by its pinned
// identity: the nsfs (dev, inode) and, for a record that has one, the
// namespace cookie (LNX-22). Absence is accepted only when it is optional
// and no process or descriptor still reaches the pinned inode. Once the
// namespace is held its inode cannot be reused, so the unused and alias
// scans below compare against the same namespace.
func (r *recoveryResources) pinNamespace(ctx context.Context, prepared PersistentOwnership, containedLive bool) error {
	var st unix.Stat_t
	var e error
	r.namespace, st, e = recoveryOpen(r.nsPath, prepared.Namespace, false, !containedLive)
	if e != nil {
		return e
	}
	if r.namespace == nil {
		if e = recoveryNamespaceUnused(ctx, prepared.Namespace, -1); e != nil {
			return e
		}
	}
	if r.namespace != nil {
		var fs unix.Statfs_t
		if unix.Fstatfs(int(r.namespace.Fd()), &fs) != nil || fs.Type != unix.NSFS_MAGIC || st.Uid != 0 {
			return ErrRecoveryRequired
		}
		if e = recoveryNamespaceCookie(r.namespace, prepared.NamespaceCookie); e != nil {
			return e
		}
		if !containedLive {
			if e = recoveryNamespaceUnused(ctx, prepared.Namespace, int(r.namespace.Fd())); e != nil {
				return e
			}
		}
	}
	return recoveryNamespaceAliases(ctx, filepath.Dir(r.nsPath), filepath.Base(r.nsPath), prepared.Namespace)
}
func (r *recoveryResources) inspectIsolatedNamespace(ctx context.Context) error {
	n := &smokeNetwork{namespace: filepath.Base(r.nsPath)}
	raw, e := n.ns(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
	if e != nil {
		return e
	}
	var links []poolLink
	if json.Unmarshal(raw, &links) != nil || len(links) != 1 || links[0].Name != "lo" {
		return ErrRecoveryRequired
	}
	raw, e = n.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
	if e != nil {
		return e
	}
	return recoveryOnlyTable(raw, "")
}
func recoveryOnlyTable(raw []byte, expected string) error {
	_, e := recoveryNamespaceTables(raw, expected, false)
	return e
}

// recoveryNamespaceTables is recoveryOnlyTable that, when probe is set, also
// accepts the deny-probe table (SEC-59, network_deny_probe_linux.go) beside
// the claim's inet table, and reports whether it is present; the caller
// must then prove its exact shape.
func recoveryNamespaceTables(raw []byte, expected string, probe bool) (bool, error) {
	var doc struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Objects == nil {
		return false, ErrRecoveryRequired
	}
	// The claim's namespace holds its inet table and, since SEC-06, the
	// arp-family guard of the same name (guestARPPolicy); nothing else. The
	// guard never exists without its inet table: one transaction installs and
	// one removes both. The deny-probe table exists only while the claim's
	// inet table does.
	seen := map[string]bool{}
	probed := false
	for _, obj := range doc.Objects {
		for kind, data := range obj {
			if kind == "metainfo" {
				continue
			}
			if kind != "table" {
				return false, ErrRecoveryRequired
			}
			var table struct{ Family, Name string }
			if json.Unmarshal(data, &table) != nil {
				return false, ErrRecoveryRequired
			}
			if probe && table.Family == "inet" && table.Name == denyProbeTable && !probed {
				probed = true
				continue
			}
			if (table.Family != "inet" && table.Family != "arp") || table.Name != expected || expected == "" || seen[table.Family] {
				return false, ErrRecoveryRequired
			}
			seen[table.Family] = true
		}
	}
	if (seen["arp"] || probed) && !seen["inet"] {
		return false, ErrRecoveryRequired
	}
	return probed, nil
}

// recoveryNetworkClaim resolves the network claim a prepared ownership binds
// and the exact bytes its NetworkClaimSHA256 hashes: the pool's active (or,
// for a restore, staged) record, or, once the tenant network prune removed
// that record (the allocation absent from the pool, or a midpoint without
// it), the owner's tombstone (tenant_network_retention_linux.go). A tombstone
// is a released claim: recovery then requires every kernel object absent and
// never writes the pool again. Called with the pool lock held.
func recoveryNetworkClaim(p Profile, prepared PersistentOwnership) (poolEntry, []byte, bool, error) {
	entries, present, _, e := readPoolRecordBytes(p.networkWorkspace)
	if e != nil {
		return poolEntry{}, nil, false, e
	}
	id := prepared.OperationID
	entry, ok := entries[id]
	suffix := ".active.json"
	if ok && entry.Staged {
		suffix = ".staged.json"
	}
	named := false
	for _, kind := range present[id] {
		named = named || kind == suffix
	}
	if !ok || (entry.Released && !named) {
		raw, claim, e := readTenantNetworkTombstone(p.Workspace, id)
		if e != nil {
			return poolEntry{}, nil, false, ErrRecoveryRequired
		}
		if ok && claim != entry.Claim {
			return poolEntry{}, nil, false, ErrRecoveryRequired
		}
		return poolEntry{Claim: claim, Active: true, Released: true}, raw, true, nil
	}
	if (!entry.Active && !entry.Staged) || !entry.Claim.valid() {
		return poolEntry{}, nil, false, ErrRecoveryRequired
	}
	raw, e := readJournalMode(filepath.Join(p.networkWorkspace, "persistent-network", id+suffix), true)
	if e != nil {
		return poolEntry{}, nil, false, e
	}
	return entry, raw, false, nil
}

// recordNetworkReleased writes the drained allocation's released pool record
// (a replay finds it in place). A tombstoned allocation was released and
// pruned: writePool must never recreate it in the pool. Called with the pool
// lock held.
func (r *recoveryResources) recordNetworkReleased(p Profile) error {
	if r.tombstoned {
		return nil
	}
	return writePool(p.networkWorkspace, ".released.json", r.claim)
}

func (r *recoveryResources) inspectNetwork(ctx context.Context, p Profile, prepared PersistentOwnership) error {
	entry, raw, tombstoned, e := recoveryNetworkClaim(p, prepared)
	if e != nil {
		return e
	}
	claim := entry.Claim
	if entry.Staged && (claim.NamespaceDevice != prepared.Namespace.Device || claim.NamespaceInode != prepared.Namespace.Inode) {
		return ErrRecoveryRequired
	}
	r.tombstoned = tombstoned
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != prepared.NetworkClaimSHA256 || claim.Owner != recoveryOwner(prepared) || claim.Namespace != filepath.Base(r.nsPath) || claim.HostIfIndex < 1 || !digestPattern.MatchString(claim.HostPolicySHA256) || !digestPattern.MatchString(claim.NamespacePolicySHA256) {
		return ErrRecoveryRequired
	}
	n, e := NewPersistentNetwork(p.networkWorkspace, claim.ID, claim.Namespace)
	if e != nil {
		return e
	}
	n.claim = claim
	n.allocated = true
	n.active = entry.Active
	n.staged = entry.Staged
	r.network = n
	r.claim = claim
	link, e := n.hostLink(ctx, n.net.outer)
	if e != nil {
		return e
	}
	r.hostLink = link != nil
	if link != nil && (link.Index != claim.HostIfIndex || link.Alias != HostLinkAliasPrefix+claim.ID) {
		return ErrRecoveryRequired
	}
	inner, e := n.hostLink(ctx, n.net.inner)
	if e != nil || inner != nil {
		return ErrRecoveryRequired
	}
	raw, e = n.net.run(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
	if e != nil {
		return e
	}
	r.hostTable, e = tablePresent(raw, n.net.table)
	if e != nil {
		return e
	}
	if r.hostTable {
		digest, e := n.policyDigest(ctx, false)
		if e != nil || digest != claim.HostPolicySHA256 {
			return ErrRecoveryRequired
		}
	}
	if r.namespace != nil {
		if e = n.recoveryNamespaceFirewall(ctx); e != nil {
			return e
		}
		raw, e = n.net.ns(ctx, "", "/usr/sbin/ip", "-j", "-d", "address", "show")
		if e != nil {
			return e
		}
		if e = recoveryNamespaceTopology(raw, claim, r.hostLink); e != nil {
			return e
		}
	} else if r.hostLink {
		return ErrRecoveryRequired
	}
	if e = r.inspectNetworkRoutes(ctx); e != nil {
		return e
	}
	if entry.Released && (r.namespace != nil || r.hostLink || r.hostTable) {
		return ErrRecoveryRequired
	}
	return nil
}

// recoveryNamespaceFirewall proves the claim namespace's tables: the claim's
// inet table (its recorded digest, with the ARP guard when present) and,
// beside it, at most a deny-probe table left by a crash mid-probe, which must
// be exactly the table this claim's probe installs (SEC-59). Draining deletes
// the namespace and with it every proven table.
func (n *PersistentNetwork) recoveryNamespaceFirewall(ctx context.Context) error {
	raw, e := n.net.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
	if e != nil {
		return e
	}
	probe, e := recoveryNamespaceTables(raw, n.net.table, true)
	if e != nil {
		return e
	}
	if probe {
		data, e := n.net.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "table", "inet", denyProbeTable)
		if e != nil {
			return e
		}
		if e = validateDenyProbeTable(data, denyProbeFlows(poolDenyProbeAddresses(n.claim.Slot))); e != nil {
			return e
		}
	}
	present, e := tablePresent(raw, n.net.table)
	if e != nil {
		return e
	}
	// policyDigest includes the ARP guard when present; recoveryNamespaceTables
	// already refused a guard without its inet table.
	if present {
		digest, e := n.policyDigest(ctx, true)
		if e != nil || digest != n.claim.NamespacePolicySHA256 {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func recoveryNamespaceTopology(raw []byte, claim poolClaim, hostPresent bool) error {
	var links []struct {
		poolLink
		LinkIndex int `json:"link_index"`
		Info      struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if json.Unmarshal(raw, &links) != nil || len(links) < 1 || len(links) > 3 {
		return ErrRecoveryRequired
	}
	a := persistentPoolAddresses(claim.Slot)
	seen := map[string]bool{}
	for _, link := range links {
		if seen[link.Name] {
			return ErrRecoveryRequired
		}
		seen[link.Name] = true
		expected := ""
		switch link.Name {
		case "lo":
		case "tap0":
			if link.Info.Kind != "tun" || (claim.TapIfIndex > 0 && link.Index != claim.TapIfIndex) || (claim.TapMAC != "" && link.MAC != claim.TapMAC) {
				return ErrRecoveryRequired
			}
			expected = a.Gateway
		case "acpi" + claim.ID[:10]:
			if !hostPresent || link.Info.Kind != "veth" || link.LinkIndex != claim.HostIfIndex || (claim.InnerIfIndex > 0 && link.Index != claim.InnerIfIndex) {
				return ErrRecoveryRequired
			}
			expected = a.PeerIP
		default:
			return ErrRecoveryRequired
		}
		ipv4 := 0
		for _, address := range link.Addresses {
			if address.Family == "inet" {
				ipv4++
				if link.Name == "lo" {
					if address.Local != "127.0.0.1" || address.Prefix != 8 {
						return ErrRecoveryRequired
					}
				} else if address.Local != expected || address.Prefix != 30 {
					return ErrRecoveryRequired
				}
			} else if address.Family == "inet6" {
				ip, e := netip.ParseAddr(address.Local)
				if e != nil || !(ip.IsLoopback() && link.Name == "lo" || ip.IsLinkLocalUnicast() && link.Name == "tap0") {
					return ErrRecoveryRequired
				}
			} else {
				return ErrRecoveryRequired
			}
		}
		if link.Name != "lo" && ipv4 != 1 {
			return ErrRecoveryRequired
		}
	}
	if !seen["lo"] || !seen["tap0"] || hostPresent != seen["acpi"+claim.ID[:10]] {
		return ErrRecoveryRequired
	}
	return nil
}
func validatePersistentRecoveryResources(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	r, e := inspectRecoveryResources(ctx, p, prepared, launched)
	if r != nil {
		defer r.close()
	}
	return e
}
func recoverPersistentResources(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	r, e := inspectRecoveryResources(ctx, p, prepared, launched)
	if e != nil {
		return e
	}
	defer r.close()
	return drainRecoveryResources(ctx, p, prepared, r)
}

// interruptedStartAbsent proves that a create which died before its
// prepared ownership left nothing in the kernel and no network claim: the
// netns and cgroup names are absent (persistentDeleteResourcesAbsent) and the
// pool holds no record of the operation. The pool claim intent precedes every
// host network object (PersistentNetwork.setup), so no claim also means no
// veth, TAP or nft table. Nothing is removed.
func interruptedStartAbsent(ctx context.Context, p Profile, id string) error {
	if !operationPattern.MatchString(id) {
		return ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := persistentDeleteResourcesAbsent(id); e != nil {
		return e
	}
	if p.networkWorkspace == "" {
		if persistentNetworkMode(p) != "isolated_no_nic" {
			return ErrRecoveryRequired
		}
		return nil
	}
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	entries, present, _, e := readPoolRecordBytes(p.networkWorkspace)
	if e != nil {
		return e
	}
	if _, ok := entries[id]; ok || len(present[id]) != 0 {
		return ErrRecoveryRequired
	}
	return nil
}

// validateInterruptedStartResources and recoverInterruptedStartResources are
// the dead-owner proofs with an optional launch record: without one the
// pinned cgroup must be empty or gone and the namespace unused.
func validateInterruptedStartResources(ctx context.Context, p Profile, prepared PersistentOwnership, launched *LaunchedOwnership) error {
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	r, e := inspectRecoveryResourcesMode(ctx, p, prepared, launched, false)
	if r != nil {
		defer r.close()
	}
	return e
}
func recoverInterruptedStartResources(ctx context.Context, p Profile, prepared PersistentOwnership, launched *LaunchedOwnership) error {
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	r, e := inspectRecoveryResourcesMode(ctx, p, prepared, launched, false)
	if e != nil {
		return e
	}
	defer r.close()
	return drainRecoveryResources(ctx, p, prepared, r)
}
func drainRecoveryResources(ctx context.Context, p Profile, prepared PersistentOwnership, r *recoveryResources) error {
	var e error
	// No mutation occurs until all present resources have passed the full proof.
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = r.root.Sync(); e != nil {
		return e
	}
	if e = r.data.Sync(); e != nil {
		return e
	}
	if r.network != nil {
		n := r.network
		if r.hostLink {
			if e = ctx.Err(); e != nil {
				return e
			}
			if _, e = n.net.run(ctx, "", "/usr/sbin/ip", "link", "del", n.net.outer); e != nil {
				return e
			}
		}
		if r.hostTable {
			if e = ctx.Err(); e != nil {
				return e
			}
			if _, e = n.net.run(ctx, "", "/usr/sbin/nft", "delete", "table", "inet", n.net.table); e != nil {
				return e
			}
		}
	}
	if r.namespace != nil {
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = recoveryNamespaceUnused(ctx, prepared.Namespace, int(r.namespace.Fd())); e != nil {
			return e
		}
		current, _, e := recoveryOpen(r.nsPath, prepared.Namespace, false, false)
		if e != nil {
			return e
		}
		current.Close()
		if _, e = networkCommand(ctx, "", "/usr/sbin/ip", "netns", "delete", filepath.Base(r.nsPath)); e != nil {
			return e
		}
		r.namespace.Close()
		r.namespace = nil
	}
	if r.cgroup != nil {
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = recoveryEmptyCgroup(r.cgroup); e != nil {
			return e
		}
		current, _, e := recoveryOpen(r.cgPath, prepared.Cgroup, true, false)
		if e != nil {
			return e
		}
		current.Close()
		if e = os.Remove(r.cgPath); e != nil {
			return e
		}
	}
	for _, path := range []string{r.nsPath, r.cgPath} {
		if _, e = os.Lstat(path); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
	}
	if r.network != nil {
		if e = r.network.verifyGoneLocked(ctx); e != nil {
			return e
		}
		if e = r.recordNetworkReleased(p); e != nil {
			return e
		}
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	return errors.Join(r.jail.Sync(), r.work.Sync())
}

func (r *recoveryResources) inspectNetworkRoutes(ctx context.Context) error {
	n := r.network
	raw, e := n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-d", "address", "show")
	if e != nil {
		return e
	}
	var links []struct {
		poolLink
		Info struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if json.Unmarshal(raw, &links) != nil {
		return ErrRecoveryRequired
	}
	found := false
	a := persistentPoolAddresses(r.claim.Slot)
	for _, link := range links {
		if link.Name != n.net.outer {
			continue
		}
		if found || !r.hostLink || link.Index != r.claim.HostIfIndex || link.Alias != HostLinkAliasPrefix+r.claim.ID || link.Info.Kind != "veth" {
			return ErrRecoveryRequired
		}
		found = true
		if len(link.Addresses) != 1 || link.Addresses[0].Family != "inet" || link.Addresses[0].Local != a.HostIP || link.Addresses[0].Prefix != 30 {
			return ErrRecoveryRequired
		}
	}
	if found != r.hostLink {
		return ErrRecoveryRequired
	}
	raw, e = n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
	if e != nil {
		return e
	}
	if e = recoveryRoutes(raw, r.claim, false, r.hostLink); e != nil {
		return e
	}
	if r.namespace != nil {
		raw, e = n.net.ns(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
		if e != nil {
			return e
		}
		if e = recoveryRoutes(raw, r.claim, true, r.hostLink); e != nil {
			return e
		}
	}
	return nil
}
func recoveryRoutes(raw []byte, claim poolClaim, namespace, hostPresent bool) error {
	var routes []poolRoute
	if json.Unmarshal(raw, &routes) != nil {
		return ErrRecoveryRequired
	}
	a := persistentPoolAddresses(claim.Slot)
	guest := netip.MustParsePrefix(a.GuestSubnet)
	transit := netip.MustParsePrefix(a.TransitSubnet)
	outer := "acpo" + claim.ID[:10]
	inner := "acpi" + claim.ID[:10]
	for _, route := range routes {
		prefix, e := poolPrefix(route.Destination)
		if e != nil {
			return e
		}
		if namespace {
			if route.Destination == "default" {
				if !hostPresent || route.Dev != inner || route.Gateway != a.HostIP {
					return ErrRecoveryRequired
				}
				continue
			}
			allowed := netip.Prefix{}
			switch route.Dev {
			case "lo":
				allowed = netip.MustParsePrefix("127.0.0.0/8")
			case "tap0":
				allowed = guest
			case inner:
				if !hostPresent {
					return ErrRecoveryRequired
				}
				allowed = transit
			default:
				return ErrRecoveryRequired
			}
			if route.Gateway != "" || prefix.Bits() < allowed.Bits() || !allowed.Contains(prefix.Addr()) {
				return ErrRecoveryRequired
			}
		} else {
			overlap := prefix.Bits() > 0 && (prefix.Overlaps(guest) || prefix.Overlaps(transit))
			if route.Dev != outer && !overlap {
				continue
			}
			if !hostPresent || route.Dev != outer {
				return ErrRecoveryRequired
			}
			if prefix.Bits() >= transit.Bits() && transit.Contains(prefix.Addr()) && route.Gateway == "" {
				continue
			}
			if prefix.Masked() == guest && route.Gateway == a.PeerIP {
				continue
			}
			return ErrRecoveryRequired
		}
	}
	return nil
}

// Always inspect named aliases, including retries where the original mount was
// already removed. Missing original name is not proof that the namespace died.
func recoveryNamespaceAliases(ctx context.Context, directory, original string, identity ObjectIdentity) error {
	aliases, e := recoveryReadDir(directory, 1024)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	for _, alias := range aliases {
		if e = ctx.Err(); e != nil {
			return e
		}
		if alias.Name() == original {
			continue
		}
		var st unix.Stat_t
		if e = unix.Stat(filepath.Join(directory, alias.Name()), &st); e != nil {
			return e
		}
		if (ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}) == identity {
			return ErrRecoveryRequired
		}
	}
	return nil
}
