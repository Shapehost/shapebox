//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// unpinnedKernel is the kernel side of N3's LNX-18 recovery
// (interrupted_create_n3.go): a create that died between `ip netns add` and
// its prepared record left some of a network namespace, a pool claim, a host
// veth, an nft table, a TAP and a cgroup, all named from the operation id and
// none with a recorded identity. Under an attribution, every object present
// is validated by its exact derived name before anything is removed, the
// removal re-checks each identity, and the claim is released only after the
// network is verified gone. Like other root lifecycle operations, it assumes
// no concurrent privileged actor creates `ac`-prefixed objects; under option
// (b) the evidence record attests that for the boot.
//
// The zero value is production. Tests replace the command executor and the
// roots, and the namespace and cgroup seams that need a real nsfs or
// cgroupfs; every decision is in run, observe and drain.
type unpinnedKernel struct {
	exec                                   func(context.Context, string, string, ...string) ([]byte, error)
	cgroupRoot, legacyCgroupRoot, netnsDir string
	procRoot                               string
	// namespace verifies a present namespace file: nsfs, root-owned, used by
	// no process or descriptor, and bound under no other name.
	namespace func(context.Context, *os.File, ObjectIdentity, string) error
	// cgroupRemove removes an empty runtime cgroup.
	cgroupRemove func(string) error
	// helperCgroupProcs reads cgroup.procs of the helper's own cgroup
	// (option (b)).
	helperCgroupProcs func() (string, error)
}

func interruptedUnpinnedResources(ctx context.Context, p Profile, id string, a unpinnedAttribution, drain bool) error {
	return unpinnedKernel{}.run(ctx, p, id, a, drain)
}

func (k unpinnedKernel) withDefaults() unpinnedKernel {
	if k.exec == nil {
		k.exec = networkCommand
	}
	if k.cgroupRoot == "" {
		k.cgroupRoot = persistentCgroup
	}
	if k.legacyCgroupRoot == "" {
		k.legacyCgroupRoot = legacyPersistentCgroup
	}
	if k.netnsDir == "" {
		k.netnsDir = "/run/netns"
	}
	if k.procRoot == "" {
		k.procRoot = "/proc"
	}
	if k.namespace == nil {
		dir := k.netnsDir
		k.namespace = func(ctx context.Context, f *os.File, identity ObjectIdentity, name string) error {
			var fs unix.Statfs_t
			var st unix.Stat_t
			if unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type != unix.NSFS_MAGIC || unix.Fstat(int(f.Fd()), &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG {
				return ErrRecoveryRequired
			}
			if e := recoveryNamespaceUnused(ctx, identity, int(f.Fd())); e != nil {
				return e
			}
			return recoveryNamespaceAliases(ctx, dir, name, identity)
		}
	}
	if k.cgroupRemove == nil {
		k.cgroupRemove = os.Remove
	}
	if k.helperCgroupProcs == nil {
		k.helperCgroupProcs = helperSupervisorProcs
	}
	return k
}

// unpinnedObserved is the window's state, pinned between the proof and the
// removal.
type unpinnedObserved struct {
	cgPath, nsPath   string
	cgroup, ns       *os.File
	cgID, nsID       ObjectIdentity
	entry            *poolEntry
	network          *PersistentNetwork
	outer, inner     *poolLink
	table            bool
	tableHandle      int
	namespaceTable   bool
	namespaceLinkSet map[string]bool
}

func (o *unpinnedObserved) close() {
	for _, f := range []*os.File{o.cgroup, o.ns} {
		if f != nil {
			f.Close()
		}
	}
}

func (k unpinnedKernel) run(ctx context.Context, p Profile, id string, a unpinnedAttribution, drain bool) error {
	k = k.withDefaults()
	if !operationPattern.MatchString(id) {
		return ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	boot, e := n3BootID()
	if e != nil {
		return e
	}
	// Kernel objects never survive a reboot; a cross-boot window is LNX-02.
	if !ownershipBoot.MatchString(a.BootID) || boot != a.BootID {
		return ErrRecoveryRequired
	}
	switch a.Kind {
	case AttributionKernelIntent:
		// The creating helper is dead. Its window children held the owner
		// lock the caller holds now, so none survives (N3 (a)).
		if !a.Helper.Valid() || a.Evidence != nil {
			return ErrRecoveryRequired
		}
		if e = recoveryDead(a.Helper); e != nil {
			return e
		}
	case AttributionOperatorEvidence:
		// No kernel intent: no recorded helper, and the window's children
		// did not hold the owner lock. No process may be left in the
		// helper's unit except this helper and its own children.
		if a.Evidence == nil || a.Helper != (ProcessIdentity{}) {
			return ErrRecoveryRequired
		}
		if e = k.noOrphanHelperChildren(ctx); e != nil {
			return e
		}
	default:
		return ErrRecoveryRequired
	}
	if p.networkWorkspace != "" {
		lock, e := poolLock(ctx)
		if e != nil {
			return e
		}
		defer lock.Close()
	}
	o, e := k.observe(ctx, p, id, a)
	if o != nil {
		defer o.close()
	}
	if e != nil || !drain {
		return e
	}
	return k.drain(ctx, p, id, o)
}

// observe validates every object present, under the pool lock. No mutation.
func (k unpinnedKernel) observe(ctx context.Context, p Profile, id string, a unpinnedAttribution) (*unpinnedObserved, error) {
	name := "ac-persistent-" + id
	o := &unpinnedObserved{cgPath: filepath.Join(k.cgroupRoot, id), nsPath: filepath.Join(k.netnsDir, name)}
	if _, e := os.Lstat(filepath.Join(k.legacyCgroupRoot, id)); !os.IsNotExist(e) {
		return o, ErrRecoveryRequired
	}
	f, e := openOwnershipPath(o.cgPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK)
	if e == nil {
		o.cgroup = os.NewFile(uintptr(f), o.cgPath)
		var st unix.Stat_t
		if o.cgID, st, e = ownershipObjectFD(f); e != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			return o, ErrRecoveryRequired
		}
		if e = recoveryEmptyCgroup(o.cgroup); e != nil {
			return o, e
		}
	} else if !os.IsNotExist(e) {
		return o, e
	}
	if f, e = openOwnershipPath(o.nsPath, unix.O_RDONLY|unix.O_NONBLOCK); e == nil {
		o.ns = os.NewFile(uintptr(f), o.nsPath)
		if o.nsID, _, e = ownershipObjectFD(f); e != nil {
			return o, ErrRecoveryRequired
		}
		if e = k.namespace(ctx, o.ns, o.nsID, name); e != nil {
			return o, e
		}
	} else if !os.IsNotExist(e) {
		return o, e
	}
	restricted := persistentNetworkMode(p) == "restricted_ipv4_egress"
	if p.networkWorkspace != "" {
		entries, e := readPool(p.networkWorkspace)
		if e != nil {
			return o, e
		}
		if entry, ok := entries[id]; ok {
			o.entry = &entry
		}
		// A pruned allocation is never this window's (no terminal exists).
		if _, _, e := readTenantNetworkTombstone(p.Workspace, id); !os.IsNotExist(e) {
			return o, ErrRecoveryRequired
		}
	} else if restricted {
		return o, ErrRecoveryRequired
	}
	if o.entry != nil {
		c := o.entry.Claim
		if !restricted || o.entry.Staged || o.entry.ActivationIntent || c.ID != id || c.Namespace != name || !c.valid() {
			return o, ErrRecoveryRequired
		}
		switch a.Kind {
		case AttributionKernelIntent:
			if c.Owner != helperPoolOwner(a.BootID, a.Helper) {
				return o, ErrRecoveryRequired
			}
		case AttributionOperatorEvidence:
			// The claim's writer is no live process.
			live, e := k.poolOwnerLive(ctx, a.BootID, c.Owner)
			if e != nil || live {
				return o, ErrRecoveryRequired
			}
		}
	}
	if restricted {
		n, e := NewPersistentNetwork(p.networkWorkspace, id, name)
		if e != nil {
			return o, e
		}
		n.net.executor = k.exec
		if o.entry != nil {
			n.claim = o.entry.Claim
			n.allocated = true
			n.active = o.entry.Active
			n.released = o.entry.Released
		}
		o.network = n
		if o.outer, e = n.hostLink(ctx, n.net.outer); e != nil {
			return o, e
		}
		if o.inner, e = n.hostLink(ctx, n.net.inner); e != nil {
			return o, e
		}
		raw, e := k.exec(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
		if e != nil {
			return o, e
		}
		if o.tableHandle, o.table, e = unpinnedTableHandle(raw, n.net.table); e != nil {
			return o, e
		}
		// The claim intent precedes every host network object, and a
		// released claim was verified gone.
		if (o.outer != nil || o.inner != nil || o.table) && (o.entry == nil || o.entry.Released) {
			return o, ErrRecoveryRequired
		}
		if o.outer != nil {
			if o.outer.Alias != "" && o.outer.Alias != HostLinkAliasPrefix+id {
				return o, ErrRecoveryRequired
			}
			if o.entry.Active && (o.outer.Index != o.entry.Claim.HostIfIndex || o.outer.Alias != HostLinkAliasPrefix+id) {
				return o, ErrRecoveryRequired
			}
		}
		if o.inner != nil && o.inner.Alias != "" {
			return o, ErrRecoveryRequired
		}
		if o.table && o.entry.Active {
			digest, e := n.policyDigest(ctx, false)
			if e != nil || digest != o.entry.Claim.HostPolicySHA256 {
				return o, ErrRecoveryRequired
			}
		}
	}
	if o.ns != nil {
		inside := &smokeNetwork{namespace: name, executor: k.exec}
		raw, e := inside.ns(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
		if e != nil {
			return o, e
		}
		var links []poolLink
		if json.Unmarshal(raw, &links) != nil {
			return o, ErrRecoveryRequired
		}
		o.namespaceLinkSet = map[string]bool{}
		for _, link := range links {
			allowed := link.Name == "lo" || (o.network != nil && o.entry != nil && (link.Name == o.network.net.inner || link.Name == "tap0"))
			if !allowed || o.namespaceLinkSet[link.Name] {
				return o, ErrRecoveryRequired
			}
			o.namespaceLinkSet[link.Name] = true
		}
		raw, e = inside.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
		if e != nil {
			return o, e
		}
		if o.network != nil && o.entry != nil {
			if e = recoveryOnlyTable(raw, o.network.net.table); e != nil {
				return o, e
			}
			if o.namespaceTable, e = tablePresent(raw, o.network.net.table); e != nil {
				return o, e
			}
			if o.namespaceTable && o.entry.Active {
				digest, e := o.network.policyDigest(ctx, true)
				if e != nil || digest != o.entry.Claim.NamespacePolicySHA256 {
					return o, ErrRecoveryRequired
				}
			}
		} else if e = unpinnedNoTables(raw); e != nil {
			// Without a claim the namespace holds no table at all.
			return o, e
		}
	}
	if a.Kind == AttributionOperatorEvidence {
		// The reviewer approved exactly these objects. One approved and
		// since removed (a replay after a partial drain) is absent; one
		// present that was not approved, or with another identity, refuses.
		v := a.Evidence
		if (o.ns != nil && (v.Namespace == nil || *v.Namespace != o.nsID)) || (o.cgroup != nil && (v.Cgroup == nil || *v.Cgroup != o.cgID)) || (o.outer != nil && v.HostLinkIndex != o.outer.Index) || (o.table && v.HostTableHandle != o.tableHandle) || (o.inner != nil && o.outer == nil) {
			return o, ErrRecoveryRequired
		}
	}
	return o, nil
}

// drain removes what observe proved, re-checking each identity first, then
// verifies the window empty and releases the claim.
func (k unpinnedKernel) drain(ctx context.Context, p Profile, id string, o *unpinnedObserved) error {
	step := func(label string, run func() error) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		return durableNamespace("kernel", "kernel:unpinned-"+label, run)
	}
	if n := o.network; n != nil {
		if o.outer != nil {
			if e := step("veth", func() error {
				link, e := n.hostLink(ctx, n.net.outer)
				if e != nil || link == nil || link.Index != o.outer.Index {
					return ErrRecoveryRequired
				}
				_, e = k.exec(ctx, "", "/usr/sbin/ip", "link", "del", n.net.outer)
				return e
			}); e != nil {
				return e
			}
		} else if o.inner != nil {
			if e := step("veth-peer", func() error {
				link, e := n.hostLink(ctx, n.net.inner)
				if e != nil || link == nil || link.Index != o.inner.Index {
					return ErrRecoveryRequired
				}
				_, e = k.exec(ctx, "", "/usr/sbin/ip", "link", "del", n.net.inner)
				return e
			}); e != nil {
				return e
			}
		}
		if o.table {
			if e := step("host-table", func() error {
				raw, e := k.exec(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
				if e != nil {
					return e
				}
				handle, present, e := unpinnedTableHandle(raw, n.net.table)
				if e != nil || !present || handle != o.tableHandle {
					return ErrRecoveryRequired
				}
				_, e = k.exec(ctx, "", "/usr/sbin/nft", "delete", "table", "inet", n.net.table)
				return e
			}); e != nil {
				return e
			}
		}
	}
	if o.ns != nil {
		if e := step("netns", func() error {
			if e := k.namespace(ctx, o.ns, o.nsID, filepath.Base(o.nsPath)); e != nil {
				return e
			}
			current, _, e := recoveryOpen(o.nsPath, o.nsID, false, false)
			if e != nil {
				return e
			}
			current.Close()
			_, e = k.exec(ctx, "", "/usr/sbin/ip", "netns", "delete", filepath.Base(o.nsPath))
			return e
		}); e != nil {
			return e
		}
		o.ns.Close()
		o.ns = nil
	}
	if o.cgroup != nil {
		if e := step("cgroup", func() error {
			if e := recoveryEmptyCgroup(o.cgroup); e != nil {
				return e
			}
			current, _, e := recoveryOpen(o.cgPath, o.cgID, true, false)
			if e != nil {
				return e
			}
			current.Close()
			return k.cgroupRemove(o.cgPath)
		}); e != nil {
			return e
		}
	}
	for _, path := range []string{o.nsPath, o.cgPath, filepath.Join(k.legacyCgroupRoot, id)} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
	}
	if o.network != nil {
		if e := o.network.verifyGoneLocked(ctx); e != nil {
			return e
		}
	}
	if o.entry != nil && !o.entry.Released {
		if e := ctx.Err(); e != nil {
			return e
		}
		return writePool(p.networkWorkspace, ".released.json", o.entry.Claim)
	}
	return nil
}

// unpinnedNoTables refuses any table in `nft -j list tables`.
func unpinnedNoTables(raw []byte) error {
	var doc struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Objects == nil {
		return ErrRecoveryRequired
	}
	for _, obj := range doc.Objects {
		for kind := range obj {
			if kind != "metainfo" {
				return ErrRecoveryRequired
			}
		}
	}
	return nil
}

// unpinnedTableHandle finds the inet table name in `nft -j list tables`.
func unpinnedTableHandle(raw []byte, name string) (int, bool, error) {
	var doc struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Objects == nil {
		return 0, false, ErrRecoveryRequired
	}
	for _, obj := range doc.Objects {
		data := obj["table"]
		if data == nil {
			continue
		}
		var v struct {
			Family, Name string
			Handle       int
		}
		if json.Unmarshal(data, &v) != nil {
			return 0, false, ErrRecoveryRequired
		}
		if v.Family == "inet" && v.Name == name {
			if v.Handle < 1 {
				return 0, false, ErrRecoveryRequired
			}
			return v.Handle, true, nil
		}
	}
	return 0, false, nil
}

// poolOwnerLive reports whether any live process of this boot has the pool
// owner value owner (poolOwner: boot, PID and start time).
func (k unpinnedKernel) poolOwnerLive(ctx context.Context, boot, owner string) (bool, error) {
	entries, e := recoveryReadDir(k.procRoot, 32768)
	if e != nil {
		return false, e
	}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return false, e
		}
		pid, pe := strconv.Atoi(entry.Name())
		if pe != nil || pid < 2 {
			continue
		}
		raw, e := os.ReadFile(filepath.Join(k.procRoot, entry.Name(), "stat"))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return false, e
		}
		identity, e := parseOwnershipProcessStat(raw, pid)
		if e != nil {
			return false, e
		}
		if helperPoolOwner(boot, identity) == owner {
			return true, nil
		}
	}
	return false, nil
}

// noOrphanHelperChildren: every process in the helper's own cgroup is this
// helper or one of its children. A child of a dead helper is reparented, so
// it fails this check while it lives.
func (k unpinnedKernel) noOrphanHelperChildren(ctx context.Context) error {
	raw, e := k.helperCgroupProcs()
	if e != nil {
		return e
	}
	self := os.Getpid()
	seen := false
	for _, field := range strings.Fields(string(raw)) {
		if e = ctx.Err(); e != nil {
			return e
		}
		// Only the kernel's canonical decimal form: a "+5" or "05" that
		// Atoi accepts would name no /proc entry and be skipped as gone.
		pid, e := strconv.Atoi(field)
		if e != nil || pid < 1 || strconv.Itoa(pid) != field {
			return ErrRecoveryRequired
		}
		if pid == self {
			seen = true
			continue
		}
		stat, e := os.ReadFile(filepath.Join(k.procRoot, strconv.Itoa(pid), "stat"))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		last := bytes.LastIndex(stat, []byte(") "))
		if last < 0 {
			return ErrRecoveryRequired
		}
		fields := strings.Fields(string(stat[last+2:]))
		if len(fields) < 2 {
			return ErrRecoveryRequired
		}
		if ppid, e := strconv.Atoi(fields[1]); e != nil || ppid != self {
			return ErrRecoveryRequired
		}
	}
	if !seen {
		return ErrRecoveryRequired
	}
	return nil
}

// helperSupervisorProcs is the production helperCgroupProcs. The helper
// serves from its delegated supervisor leaf (PrepareDelegatedCgroups moves it
// there and verifyDelegatedCgroups requires it before any persistent create),
// so the leaf is a constant path rather than one read back from
// /proc/self/cgroup; a helper anywhere else refuses.
func helperSupervisorProcs() (string, error) {
	member, e := cgroupRead("/proc/self/cgroup")
	if e != nil {
		return "", e
	}
	if !helperSupervisorMember(member) {
		return "", ErrRecoveryRequired
	}
	return cgroupRead(filepath.Join(DelegatedCgroupRoot, "supervisor", "cgroup.procs"))
}

// helperSupervisorMember: /proc/self/cgroup names exactly the delegated
// supervisor leaf (the kernel ends the line with a newline).
func helperSupervisorMember(raw string) bool {
	return strings.TrimSpace(raw) == "0::"+delegatedCgroupRelative+"/supervisor"
}

// DraftUnpinnedCreateEvidence is the read-only first step of LNX-18 option
// (b)'s operator procedure (docs/lnx-01-interrupted-create.md, "Operator
// procedure for LNX-18 (b)"). It observes the live objects of one
// interrupted create's window by their derived names and returns an
// UnpinnedCreateEvidence draft that carries this host, this boot and each
// present object's identity. The draft is deliberately incomplete: the
// reviewer must check the objects, attest condition 5 and name themselves
// and the ticket before the record is valid. It changes nothing.
func DraftUnpinnedCreateEvidence(ctx context.Context, operationID, commandSHA256 string) (UnpinnedCreateEvidence, error) {
	return unpinnedKernel{}.draft(ctx, operationID, commandSHA256)
}

func (k unpinnedKernel) draft(ctx context.Context, id, command string) (UnpinnedCreateEvidence, error) {
	k = k.withDefaults()
	var v UnpinnedCreateEvidence
	if !operationPattern.MatchString(id) || !digestPattern.MatchString(command) {
		return v, ErrInvalid
	}
	boot, e := n3BootID()
	if e != nil {
		return v, e
	}
	host, e := n3Hostname()
	if e != nil {
		return v, e
	}
	v = UnpinnedCreateEvidence{Version: 1, Scope: "lnx18_unpinned_create_evidence", OperationID: id, CommandSHA256: command, Hostname: host, BootID: boot}
	for _, item := range []struct {
		path  string
		flags int
		dst   **ObjectIdentity
	}{
		{filepath.Join(k.netnsDir, "ac-persistent-"+id), unix.O_RDONLY | unix.O_NONBLOCK, &v.Namespace},
		{filepath.Join(k.cgroupRoot, id), unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NONBLOCK, &v.Cgroup},
	} {
		fd, e := openOwnershipPath(item.path, item.flags)
		if e == unix.ENOENT {
			continue
		}
		if e != nil {
			return v, e
		}
		identity, _, e := ownershipObjectFD(fd)
		unix.Close(fd)
		if e != nil {
			return v, e
		}
		*item.dst = &identity
	}
	raw, e := k.exec(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
	if e != nil {
		return v, e
	}
	var links []poolLink
	if json.Unmarshal(raw, &links) != nil {
		return v, ErrRecoveryRequired
	}
	for _, link := range links {
		if link.Name == "acpo"+id[:10] {
			v.HostLinkIndex = link.Index
		}
	}
	if raw, e = k.exec(ctx, "", "/usr/sbin/nft", "-j", "list", "tables"); e != nil {
		return v, e
	}
	handle, present, e := unpinnedTableHandle(raw, "acpn_"+id[:12])
	if e != nil {
		return v, e
	}
	if present {
		v.HostTableHandle = handle
	}
	return v, nil
}
