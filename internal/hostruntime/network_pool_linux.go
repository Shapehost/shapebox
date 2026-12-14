//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var poolInterfacePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

type poolClaim struct {
	TapMAC                string    `json:"tap_mac,omitempty"`
	Version               int       `json:"version"`
	ID                    string    `json:"id"`
	Namespace             string    `json:"namespace"`
	Slot                  int       `json:"slot"`
	Owner                 string    `json:"owner"`
	Uplink                string    `json:"uplink"`
	CreatedAt             time.Time `json:"created_at"`
	HostPolicySHA256      string    `json:"host_policy_sha256,omitempty"`
	NamespacePolicySHA256 string    `json:"namespace_policy_sha256,omitempty"`
	HostIfIndex           int       `json:"host_ifindex,omitempty"`
	InnerIfIndex          int       `json:"inner_ifindex,omitempty"`
	TapIfIndex            int       `json:"tap_ifindex,omitempty"`
	NamespaceDevice       uint64    `json:"namespace_device,omitempty"`
	NamespaceInode        uint64    `json:"namespace_inode,omitempty"`
	// Limits is the complete per-guest limit set rendered into the namespace
	// table and bound by NamespacePolicySHA256. It is journaled in the intent,
	// before any kernel mutation. Zero only in claims written before limits.
	Limits runtimeprofile.NetworkLimits `json:"limits,omitzero"`
}
type poolEntry struct {
	Claim                    poolClaim
	Active, Released         bool
	Staged, ActivationIntent bool
}
type PersistentNetwork struct {
	mu                                                              sync.Mutex
	workspace                                                       string
	net                                                             *smokeNetwork
	claim                                                           poolClaim
	allocated, active, released                                     bool
	staged                                                          bool
	namespaceIdentity                                               func() (ObjectIdentity, error)
	namespaceTableOwned, tapOwned, namespaceUncertain, tapUncertain bool
	// allowRetry enables the bounded allow-probe retry. Only the
	// qualification lane's network sets it, and only when the smoke profile
	// opts in (newProfilePersistentNetwork); sessions and checkpoint resume
	// keep single-shot probes.
	allowRetry bool
	// probeExec and probeSleep replace the guest exec and the retry pause
	// in tests; nil means poolProbeExec (guestExec for restore-network) and
	// sleepContext.
	probeExec  func(context.Context, string, string, []string) ([]byte, error)
	probeSleep func(context.Context, time.Duration) error
}

func NewPersistentNetwork(workspace, id, namespace string) (*PersistentNetwork, error) {
	if !validPoolIdentity(workspace, id, namespace) {
		return nil, ErrInvalid
	}
	return &PersistentNetwork{workspace: workspace, claim: poolClaim{Version: 1, ID: id, Namespace: namespace, Limits: runtimeprofile.DefaultNetworkLimits()}, net: &smokeNetwork{namespace: namespace, outer: "acpo" + id[:10], inner: "acpi" + id[:10], table: "acpn_" + id[:12]}}, nil
}
func (n *PersistentNetwork) GuestConfig() PersistentNetworkConfig {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.allocated {
		return PersistentNetworkConfig{}
	}
	return persistentPoolAddresses(n.claim.Slot).PersistentNetworkConfig
}
func (n *PersistentNetwork) Slot() int { n.mu.Lock(); defer n.mu.Unlock(); return n.claim.Slot }

// SetLimits selects the profile's limits before allocation. Unset fields take
// their defaults; out-of-bounds limits are refused. Without a call, setup
// applies runtimeprofile.DefaultNetworkLimits, never an unlimited table.
func (n *PersistentNetwork) SetLimits(l runtimeprofile.NetworkLimits) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	l = l.Effective()
	if n.allocated || n.released || !l.Complete() {
		return ErrInvalid
	}
	n.claim.Limits = l
	return nil
}

// newProfilePersistentNetwork is the pool network for a runtime launch: it
// carries the profile's effective guest limits. Restores pass the checkpoint's
// own profile, so a restored guest keeps the limits its source was admitted
// with. A profile with invalid limits is refused here, as the smoke network
// refuses it, rather than reaching SetLimits as an all-default zero value.
func newProfilePersistentNetwork(p Profile, id, namespace string) (*PersistentNetwork, error) {
	limits := p.RuntimeShape().EffectiveNetworkLimits()
	if !limits.Complete() {
		return nil, ErrInvalid
	}
	n, e := NewPersistentNetwork(p.networkWorkspace, id, namespace)
	if e != nil {
		return nil, e
	}
	if e = n.SetLimits(limits); e != nil {
		return nil, e
	}
	n.allowRetry = allowRetryEnabled(p)
	return n, nil
}

// Limits reports the limits journaled for this allocation (zero before
// allocation or for an allocation journaled before limits existed).
func (n *PersistentNetwork) Limits() runtimeprofile.NetworkLimits {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.allocated {
		return runtimeprofile.NetworkLimits{}
	}
	return n.claim.Limits
}
func poolOwner() (string, error) {
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return "", e
	}
	raw, e := os.ReadFile("/proc/self/stat")
	if e != nil {
		return "", e
	}
	i := strings.LastIndex(string(raw), ") ")
	if i < 0 {
		return "", ErrRecoveryRequired
	}
	parts := strings.Fields(string(raw)[i+2:])
	if len(parts) < 20 {
		return "", ErrRecoveryRequired
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(string(boot)) + ":" + strconv.Itoa(os.Getpid()) + ":" + parts[19]))
	return hex.EncodeToString(sum[:]), nil
}
func poolLock(ctx context.Context) (*os.File, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	fd, e := unix.Open("/run/shapebox-helper-network.lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "persistent network transaction")
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ownedByCurrentUser(st) {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	for {
		e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if e == nil {
			return f, nil
		}
		if e != unix.EWOULDBLOCK && e != unix.EAGAIN {
			f.Close()
			return nil, e
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			f.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// createPoolJournal is the pool directory step of the claim writer
// (SEC-90): the workspace pinned and checked on its descriptor (a private
// directory of the current user), the pool directory created below it and
// the workspace entry fsynced through the descriptor, then the pool
// directory opened beneath it and checked on its descriptor. A symlink or
// another object where either directory belongs is ErrRecoveryRequired.
func createPoolJournal(workspace string) (*os.File, error) {
	root, e := openJournalRoot(workspace)
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	defer root.Close()
	if st, e := journalStat(root); e != nil || !journalPrivateDirectory(st) {
		return nil, ErrRecoveryRequired
	}
	return createPoolBeneath(root)
}

// createPoolBeneath creates the pool directory below the pinned and checked
// workspace descriptor, fsyncs the workspace entry through it, and opens
// and checks the pool directory beneath it.
func createPoolBeneath(root *os.File) (*os.File, error) {
	e := unix.Mkdirat(int(root.Fd()), "persistent-network", 0o700)
	runtime.KeepAlive(root)
	if e != nil && !errors.Is(e, unix.EEXIST) {
		return nil, &os.PathError{Op: "mkdirat", Path: filepath.Join(root.Name(), "persistent-network"), Err: e}
	}
	if e = syncJournalDir(root); e != nil {
		return nil, e
	}
	return openPoolBeneath(root)
}

// openPoolBeneath opens the pool directory below the pinned workspace and
// checks it on its descriptor. A missing pool directory is returned as is.
func openPoolBeneath(root *os.File) (*os.File, error) {
	dir, e := openJournalBeneath(root, "persistent-network")
	if journalLinkRefused(e) {
		return nil, ErrRecoveryRequired
	}
	if e != nil {
		return nil, e
	}
	if st, e := journalStat(dir); e != nil || !journalPrivateDirectory(st) {
		dir.Close()
		return nil, ErrRecoveryRequired
	}
	return dir, nil
}

// openPoolJournal is createPoolJournal for a reader (SEC-86): the pool
// directory opened beneath the pinned workspace, with the same checks on
// both descriptors. A missing pool directory is returned as is.
func openPoolJournal(workspace string) (*os.File, error) {
	root, e := openJournalRoot(workspace)
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	defer root.Close()
	if st, e := journalStat(root); e != nil || !journalPrivateDirectory(st) {
		return nil, ErrRecoveryRequired
	}
	return openPoolBeneath(root)
}
func poolBase(c poolClaim) poolClaim {
	c.HostPolicySHA256 = ""
	c.NamespacePolicySHA256 = ""
	c.TapMAC = ""
	c.HostIfIndex = 0
	c.InnerIfIndex = 0
	c.TapIfIndex = 0
	c.NamespaceDevice = 0
	c.NamespaceInode = 0
	return c
}
func (c poolClaim) valid() bool {
	return c.Version == 1 && operationPattern.MatchString(c.ID) && validPoolNamespace(c.ID, c.Namespace) && c.Slot >= 1 && c.Slot <= persistentNetworkSlots && digestPattern.MatchString(c.Owner) && !c.CreatedAt.IsZero() && poolInterfacePattern.MatchString(c.Uplink) && (c.Limits == (runtimeprofile.NetworkLimits{}) || c.Limits.Complete())
}
func readPool(workspace string) (map[string]poolEntry, error) {
	out, _, e := readPoolRecords(workspace)
	return out, e
}

// poolRetiring accepts the record sets a retention prune leaves while it
// removes a released allocation: the qualification history prune
// (qualification_history_retention_linux.go) and the tenant network prune
// (tenant_network_retention_linux.go). Both remove every earlier record first
// and the released record last, with a directory fsync between, so every set
// they can leave (process death or power loss) still holds the released
// record. That record is written only after the allocation's kernel objects
// were verified gone, so it alone proves the claim holds no slot. Only claims
// with the active shape qualify (qualification claims never stage, and the
// tenant prune never removes a restore's stage-shaped set), and every record
// still present must be the one the full set would hold: the intent is the
// released claim's base, and the active record equals the released one. A
// complete set is not a midpoint and is read by the ordinary rules. readPool
// never looks for the tenant prune's tombstone (the pool has no owner); the
// tenant readers that need the claim do.
func poolRetiring(id string, parts map[string]poolClaim) (poolEntry, bool) {
	released, ok := parts[".released.json"]
	if !ok || !validPoolNamespace(id, released.Namespace) {
		return poolEntry{}, false
	}
	_, intent := parts[".intent.json"]
	_, active := parts[".active.json"]
	if intent && active {
		return poolEntry{}, false
	}
	if released.InnerIfIndex != 0 || released.TapIfIndex != 0 || released.NamespaceDevice != 0 || released.NamespaceInode != 0 || released.TapMAC != "" || released.HostIfIndex < 1 || !digestPattern.MatchString(released.HostPolicySHA256) || !digestPattern.MatchString(released.NamespacePolicySHA256) {
		return poolEntry{}, false
	}
	for kind, claim := range parts {
		switch kind {
		case ".intent.json":
			if claim != poolBase(released) {
				return poolEntry{}, false
			}
		case ".active.json", ".released.json":
			if claim != released {
				return poolEntry{}, false
			}
		default:
			return poolEntry{}, false
		}
	}
	return poolEntry{Claim: released, Active: true, Released: true}, true
}

// readPoolRecords is readPool that also reports which record names each
// allocation has on disk (the retention prune removes exactly those).
func readPoolRecords(workspace string) (map[string]poolEntry, map[string][]string, error) {
	out, present, _, e := readPoolRecordBytes(workspace)
	return out, present, e
}

// readPoolRecordBytes is readPoolRecords that also returns every record's
// exact bytes by ID and record name (the tenant prune compares and copies
// them; readPoolRecords compares decoded claims only).
func readPoolRecordBytes(workspace string) (map[string]poolEntry, map[string][]string, map[string]map[string][]byte, error) {
	dir, e := openPoolJournal(workspace)
	if os.IsNotExist(e) {
		return map[string]poolEntry{}, map[string][]string{}, map[string]map[string][]byte{}, nil
	}
	if e != nil {
		return nil, nil, nil, e
	}
	defer dir.Close()
	return readPoolRecordBytesAt(dir)
}

// readPoolRecordBytesAt is readPoolRecordBytes below the pool directory
// descriptor dir, opened and checked by the caller (SEC-90: the
// qualification history prune reads and edits the pool below one
// descriptor).
func readPoolRecordBytesAt(dir *os.File) (map[string]poolEntry, map[string][]string, map[string]map[string][]byte, error) {
	out := map[string]poolEntry{}
	present := map[string][]string{}
	raws := map[string]map[string][]byte{}
	entries, e := dir.ReadDir(persistentNetworkRecords*5 + 1)
	if e != nil && e != io.EOF {
		return nil, nil, nil, e
	}
	if len(entries) > persistentNetworkRecords*5 {
		return nil, nil, nil, ErrRecoveryRequired
	}
	records := map[string]map[string]poolClaim{}
	for _, entry := range entries {
		name := entry.Name()
		kind := ""
		for _, suffix := range []string{".intent.json", ".staged.json", ".activation-intent.json", ".active.json", ".released.json"} {
			if strings.HasSuffix(name, suffix) {
				kind = suffix
				break
			}
		}
		id := strings.TrimSuffix(name, kind)
		if kind == "" || !operationPattern.MatchString(id) {
			return nil, nil, nil, ErrRecoveryRequired
		}
		raw, e := readJournalAt(dir, name, true)
		if e != nil {
			return nil, nil, nil, e
		}
		var claim poolClaim
		if decode(raw, &claim) != nil || !claim.valid() || claim.ID != id {
			return nil, nil, nil, ErrRecoveryRequired
		}
		present[id] = append(present[id], kind)
		if raws[id] == nil {
			raws[id] = map[string][]byte{}
		}
		raws[id][kind] = raw
		if records[id] == nil {
			records[id] = map[string]poolClaim{}
		}
		records[id][kind] = claim
	}
	if len(records) > persistentNetworkRecords {
		return nil, nil, nil, ErrRecoveryRequired
	}
	slots := map[int]bool{}
	links := map[string]bool{}
	for id, parts := range records {
		if r, ok := poolRetiring(id, parts); ok {
			out[id] = r
			continue
		}
		intent, ok := parts[".intent.json"]
		if !ok || intent != poolBase(intent) {
			return nil, nil, nil, ErrRecoveryRequired
		}
		r := poolEntry{Claim: intent}
		for _, claim := range parts {
			if poolBase(claim) != intent {
				return nil, nil, nil, ErrRecoveryRequired
			}
		}
		if staged, ok := parts[".staged.json"]; ok {
			if !staged.stageValid() {
				return nil, nil, nil, ErrRecoveryRequired
			}
			r.Claim = staged
			r.Staged = true
		}
		if activation, ok := parts[".activation-intent.json"]; ok {
			if !r.Staged || activation != r.Claim {
				return nil, nil, nil, ErrRecoveryRequired
			}
			r.ActivationIntent = true
		}
		if active, ok := parts[".active.json"]; ok {
			if r.Staged {
				if !r.ActivationIntent || active != r.Claim {
					return nil, nil, nil, ErrRecoveryRequired
				}
			} else if active.InnerIfIndex != 0 || active.TapIfIndex != 0 || active.NamespaceDevice != 0 || active.NamespaceInode != 0 || active.TapMAC != "" {
				return nil, nil, nil, ErrRecoveryRequired
			}

			if !digestPattern.MatchString(active.HostPolicySHA256) || !digestPattern.MatchString(active.NamespacePolicySHA256) || active.HostIfIndex < 1 {
				return nil, nil, nil, ErrRecoveryRequired
			}
			r.Claim = active
			r.Active = true
		}
		if released, ok := parts[".released.json"]; ok {
			if released != r.Claim {
				return nil, nil, nil, ErrRecoveryRequired
			}
			r.Released = true
		}
		if !r.Released {
			link := "acpo" + id[:10]
			if slots[intent.Slot] || links[link] {
				return nil, nil, nil, ErrRecoveryRequired
			}
			slots[intent.Slot] = true
			links[link] = true
		}
		out[id] = r
	}
	for id := range present {
		sort.Strings(present[id])
	}
	if e = syncJournalDir(dir); e != nil {
		return nil, nil, nil, e
	}
	return out, present, raws, nil
}

// writePool publishes the claim record c.ID+suffix, or replays an identical
// one, below the pool directory descriptor (SEC-90): createPoolJournal
// creates and checks the directory beneath the pinned workspace, and the
// record is read, created and fsynced relative to it, with the same durable
// steps as by path (the replay's record and directory barriers, then one
// more directory barrier; or the exclusive create and its barrier).
func writePool(workspace, suffix string, c poolClaim) error {
	dir, e := createPoolJournal(workspace)
	if e != nil {
		return e
	}
	defer dir.Close()
	name := c.ID + suffix
	if raw, e := readJournalAt(dir, name, true); e == nil {
		if e = syncJournalDir(dir); e != nil {
			return e
		}
		var saved poolClaim
		if decode(raw, &saved) != nil || saved != c {
			return ErrProfileConflict
		}
		return syncJournalDir(dir)
	} else if !os.IsNotExist(e) {
		return e
	}
	return writeExclusiveAt(dir, name, c)
}

// canonicalPoolTable removes only volatile observation fields. Every policy
// expression, chain hook/policy, set, interface, and address remains bound.
func canonicalPoolTable(data []byte, table string) (string, error) {
	selected, e := canonicalPoolObjects(data, "inet", table)
	if e != nil {
		return "", e
	}
	return poolObjectsDigest(selected)
}
func poolObjectsDigest(selected []any) (string, error) {
	raw, e := json.Marshal(selected)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// canonicalPoolObjects selects one family's table and its objects from an nft
// JSON listing, without volatile observation fields.
func canonicalPoolObjects(data []byte, family, table string) ([]any, error) {
	var doc map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	if decoder.Decode(&doc) != nil {
		return nil, ErrRecoveryRequired
	}
	objects, ok := doc["nftables"].([]any)
	if !ok {
		return nil, ErrRecoveryRequired
	}
	selected := []any{}
	found := false
	var normalize func(any) any
	normalize = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			y := map[string]any{}
			for k, val := range x {
				if k != "handle" && k != "packets" && k != "bytes" {
					y[k] = normalize(val)
				}
			}
			return y
		case []any:
			y := make([]any, len(x))
			for i, val := range x {
				y[i] = normalize(val)
			}
			return y
		default:
			return v
		}
	}
	for _, object := range objects {
		m, ok := object.(map[string]any)
		if !ok {
			return nil, ErrRecoveryRequired
		}
		for kind, value := range m {
			if kind == "metainfo" {
				continue
			}
			v, ok := value.(map[string]any)
			if !ok {
				return nil, ErrRecoveryRequired
			}
			belongs := v["family"] == family && v["table"] == table
			if kind == "table" {
				belongs = v["family"] == family && v["name"] == table
				if belongs {
					found = true
				}
			}
			if belongs {
				selected = append(selected, normalize(map[string]any{kind: v}))
			}
		}
	}
	if !found {
		return nil, ErrRecoveryRequired
	}
	return selected, nil
}
func (n *PersistentNetwork) policyDigest(ctx context.Context, namespace bool) (string, error) {
	var data []byte
	var e error
	if namespace {
		data, e = n.net.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "table", "inet", n.net.table)
	} else {
		data, e = n.net.run(ctx, "", "/usr/sbin/nft", "-j", "list", "table", "inet", n.net.table)
	}
	if e != nil {
		return "", e
	}
	selected, e := canonicalPoolObjects(data, "inet", n.net.table)
	if e != nil {
		return "", e
	}
	if !namespace {
		return poolObjectsDigest(selected)
	}
	// SEC-06: a namespace installed by this helper also holds the arp-family
	// guard with the same name, loaded in the same transaction; its objects
	// are appended so NamespacePolicySHA256 binds both tables. A namespace
	// installed before the ARP guard holds only the inet table and keeps its
	// recorded digest, which covers exactly that table.
	arp, e := n.namespaceARPGuard(ctx)
	if e != nil {
		return "", e
	}
	if arp {
		if data, e = n.net.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "table", "arp", n.net.table); e != nil {
			return "", e
		}
		guard, e := canonicalPoolObjects(data, "arp", n.net.table)
		if e != nil {
			return "", e
		}
		selected = append(selected, guard...)
	}
	return poolObjectsDigest(selected)
}

func poolNamespaceDelete(table string) string {
	return fmt.Sprintf("delete table inet %[1]s\ndelete table arp %[1]s\n", table)
}

// namespaceARPGuard reports whether the VM namespace holds this claim's
// arp-family guard table (guestARPPolicy).
func (n *PersistentNetwork) namespaceARPGuard(ctx context.Context) (bool, error) {
	raw, e := n.net.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
	if e != nil {
		return false, e
	}
	return familyTablePresent(raw, "arp", n.net.table)
}

type poolLink struct {
	Flags     []string `json:"flags,omitempty"`
	Name      string   `json:"ifname"`
	Index     int      `json:"ifindex"`
	Alias     string   `json:"ifalias,omitempty"`
	MAC       string   `json:"address,omitempty"`
	Addresses []struct {
		Family, Local string
		Prefix        int `json:"prefixlen"`
	} `json:"addr_info"`
}
type poolRoute struct {
	Destination string `json:"dst"`
	Dev         string `json:"dev"`
	Gateway     string `json:"gateway"`
	// Type, Table and Nexthops are read by InspectHeldPersistentNetwork
	// only (iproute2 omits a unicast type and the main table).
	Type     string        `json:"type,omitempty"`
	Table    string        `json:"table,omitempty"`
	Nexthops []poolNexthop `json:"nexthops,omitempty"`
}
type poolNexthop struct {
	Dev string `json:"dev"`
}

func poolPrefix(destination string) (netip.Prefix, error) {
	if destination == "" || destination == "default" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), nil
	}
	p, e := netip.ParsePrefix(destination)
	if e == nil {
		return p, nil
	}
	a, e := netip.ParseAddr(destination)
	if e != nil {
		return p, e
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}
func poolOverlap(p netip.Prefix) bool {
	return p.Addr().Is4() && p.Bits() != 0 && (p.Overlaps(netip.MustParsePrefix("10.252.0.0/24")) || p.Overlaps(netip.MustParsePrefix("10.253.0.0/24")))
}
func (n *PersistentNetwork) preflight(ctx context.Context, entries map[string]poolEntry, owner string) (uplink string, err error) {
	return n.preflightInventory(ctx, entries, owner, true)
}

// preflightInventory validates shared kernel ownership without mutating it.
// checkCandidate is false for existing owned inventory inspection, which has no
// newly created namespace. Setup always uses preflight and checks its candidate.
func (n *PersistentNetwork) preflightInventory(ctx context.Context, entries map[string]poolEntry, owner string, checkCandidate bool) (uplink string, err error) {
	stage := "forwarding"
	defer func() {
		if err != nil {
			err = withHostDetail("network preflight "+stage, fmt.Errorf("persistent network preflight %s: %w", stage, err))
		}
	}()
	forward, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if e != nil || strings.TrimSpace(string(forward)) != "1" {
		return "", errors.New("host forwarding requires explicit prior provisioning")
	}
	stage = "default-route"
	raw, e := n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "default")
	if e != nil {
		return "", e
	}
	var defaults []poolRoute
	if json.Unmarshal(raw, &defaults) != nil || len(defaults) != 1 {
		return "", ErrRecoveryRequired
	}
	uplink = defaults[0].Dev
	if !poolInterfacePattern.MatchString(uplink) {
		return "", ErrRecoveryRequired
	}
	stage = "host-firewall-observation"
	raw, e = n.net.run(ctx, "", "/usr/sbin/nft", "-j", "list", "ruleset")
	if e != nil {
		return "", e
	}
	rules := raw
	owned := map[string]poolClaim{}
	ownedLinks := map[string]poolClaim{}
	for id, entry := range entries {
		if entry.Released {
			continue
		}
		stage = "owned-allocation-binding"
		if (!entry.Active && !entry.Staged) || (entry.ActivationIntent && !entry.Active) || entry.Claim.Owner != owner || entry.Claim.Uplink != uplink {
			return "", ErrRecoveryRequired
		}
		other, _ := NewPersistentNetwork(n.workspace, id, entry.Claim.Namespace)
		other.net.executor = n.net.executor
		stage = "owned-host-policy"
		digest, e := canonicalPoolTable(rules, other.net.table)
		if e != nil || digest != entry.Claim.HostPolicySHA256 {
			return "", ErrRecoveryRequired
		}
		stage = "owned-namespace-policy"
		digest, e = other.policyDigest(ctx, true)
		if e != nil || digest != entry.Claim.NamespacePolicySHA256 {
			return "", ErrRecoveryRequired
		}
		owned[other.net.table] = entry.Claim
		ownedLinks[other.net.outer] = entry.Claim
	}
	stage = "unrelated-firewall"
	var document struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(rules, &document) != nil || document.Objects == nil {
		return "", ErrRecoveryRequired
	}
	forwardChains := map[string]bool{}
	for _, obj := range document.Objects {
		if raw := obj["table"]; raw != nil {
			var v struct{ Family, Name string }
			if json.Unmarshal(raw, &v) != nil {
				return "", ErrRecoveryRequired
			}
			if checkCandidate && v.Name == n.net.table {
				return "", ErrRecoveryRequired
			}
			if strings.HasPrefix(v.Name, "acpn_") {
				if _, ok := owned[v.Name]; !ok {
					return "", ErrRecoveryRequired
				}
			}
		}
		if raw := obj["chain"]; raw != nil {
			var v struct{ Family, Table, Name, Hook, Policy string }
			if json.Unmarshal(raw, &v) != nil {
				return "", ErrRecoveryRequired
			}
			if v.Hook == "forward" {
				if _, ok := owned[v.Table]; ok && v.Family == "inet" {
					continue
				}
				if v.Policy != "accept" {
					return "", errors.New("unrelated forwarding policy requires integration")
				}
				forwardChains[v.Family+"/"+v.Table+"/"+v.Name] = true
			}
		}
	}
	for _, obj := range document.Objects {
		if raw := obj["rule"]; raw != nil {
			var v struct{ Family, Table, Chain string }
			if json.Unmarshal(raw, &v) != nil || forwardChains[v.Family+"/"+v.Table+"/"+v.Chain] {
				return "", errors.New("unrelated forwarding rules require integration")
			}
		}
	}
	// Address dumps omit interface aliases on real iproute2. Read identity from
	// detailed link inventory, then correlate addresses by the same ifindex.
	stage = "host-link-observation"
	raw, e = n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-d", "link", "show")
	if e != nil {
		return "", e
	}
	var identities []poolLink
	if json.Unmarshal(raw, &identities) != nil {
		return "", ErrRecoveryRequired
	}
	identityByName := map[string]poolLink{}
	for _, link := range identities {
		if _, duplicate := identityByName[link.Name]; duplicate {
			return "", ErrRecoveryRequired
		}
		identityByName[link.Name] = link
		if strings.HasPrefix(link.Name, "acpo") || strings.HasPrefix(link.Name, "acpi") {
			if _, known := ownedLinks[link.Name]; !known {
				return "", ErrRecoveryRequired
			}
		}
		if checkCandidate && (link.Name == n.net.outer || link.Name == n.net.inner) {
			return "", ErrRecoveryRequired
		}
	}
	stage = "owned-interface-identity"
	for name, claim := range ownedLinks {
		link, exists := identityByName[name]
		if entry := entries[claim.ID]; entry.Staged && linkUp(link) != entry.Active {
			return "", ErrRecoveryRequired
		}
		if !exists || link.Index != claim.HostIfIndex || link.Alias != HostLinkAliasPrefix+claim.ID {
			return "", ErrRecoveryRequired
		}
	}
	stage = "host-address-observation"
	raw, e = n.net.run(ctx, "", "/usr/sbin/ip", "-j", "address", "show")
	if e != nil {
		return "", e
	}
	var links []poolLink
	if json.Unmarshal(raw, &links) != nil {
		return "", ErrRecoveryRequired
	}
	seen := map[string]bool{}
	for _, link := range links {
		if checkCandidate && (link.Name == n.net.outer || link.Name == n.net.inner) {
			return "", ErrRecoveryRequired
		}
		claim, owned := ownedLinks[link.Name]
		if owned {
			stage = "owned-interface-address-identity"
			identity, exists := identityByName[link.Name]
			if !exists || link.Index != identity.Index || link.Index != claim.HostIfIndex {
				return "", ErrRecoveryRequired
			}
		}
		stage = "address-overlap"
		for _, address := range link.Addresses {
			if address.Family != "inet" {
				continue
			}
			p, e := poolPrefix(address.Local + "/" + strconv.Itoa(address.Prefix))
			if e != nil {
				return "", e
			}
			if owned {
				if address.Local != persistentPoolAddresses(claim.Slot).HostIP || address.Prefix != 30 || seen[link.Name] {
					return "", ErrRecoveryRequired
				}
				seen[link.Name] = true
			} else if poolOverlap(p) {
				return "", errors.New("persistent pool address overlap")
			}
		}
	}
	stage = "owned-interface-presence"
	if len(seen) != len(ownedLinks) {
		return "", ErrRecoveryRequired
	}
	stage = "route-overlap"
	raw, e = n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
	if e != nil {
		return "", e
	}
	var routes []poolRoute
	if json.Unmarshal(raw, &routes) != nil {
		return "", ErrRecoveryRequired
	}
	for _, route := range routes {
		p, e := poolPrefix(route.Destination)
		if e != nil {
			return "", e
		}
		if !poolOverlap(p) {
			continue
		}
		claim, ok := ownedLinks[route.Dev]
		if !ok {
			return "", errors.New("persistent pool route overlap")
		}
		a := persistentPoolAddresses(claim.Slot)
		transit := netip.MustParsePrefix(a.TransitSubnet)
		guest := netip.MustParsePrefix(a.GuestSubnet)
		if p.Bits() >= transit.Bits() && transit.Contains(p.Addr()) && route.Gateway == "" {
			continue
		}
		if p.Masked() == guest && route.Gateway == a.PeerIP {
			continue
		}
		return "", ErrRecoveryRequired
	}
	if !checkCandidate {
		return uplink, nil
	}
	// The caller supplies a newly owned namespace; any pre-existing policy or
	// interface beyond loopback is uncertainty, not something to overwrite.
	stage = "new-namespace-firewall"
	raw, e = n.net.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "ruleset")
	if e != nil {
		return "", e
	}
	if json.Unmarshal(raw, &document) != nil || document.Objects == nil {
		return "", ErrRecoveryRequired
	}
	for _, obj := range document.Objects {
		for kind := range obj {
			if kind != "metainfo" {
				return "", ErrRecoveryRequired
			}
		}
	}
	stage = "new-namespace-links"
	raw, e = n.net.ns(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
	if e != nil {
		return "", e
	}
	links = nil
	if json.Unmarshal(raw, &links) != nil {
		return "", ErrRecoveryRequired
	}
	for _, link := range links {
		if link.Name != "lo" {
			return "", ErrRecoveryRequired
		}
	}
	return uplink, nil
}

func (n *PersistentNetwork) Setup(ctx context.Context, uid uint32) error {
	return n.setup(ctx, uid, false, 0)
}
func (n *PersistentNetwork) setup(ctx context.Context, uid uint32, restore bool, avoidSlot int) (err error) {
	stage := "request"
	defer func() {
		if err != nil {
			err = withHostDetail("network setup "+stage, fmt.Errorf("persistent network setup %s: %w", stage, err))
		}
	}()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.allocated || n.released || uid == 0 || avoidSlot < 0 || avoidSlot > persistentNetworkSlots || !n.claim.Limits.Complete() {
		return ErrInvalid
	}
	stage = "transaction-lock"
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	stage = "allocation-journal"
	entries, e := readPool(n.workspace)
	if e != nil {
		return e
	}
	if _, exists := entries[n.claim.ID]; exists {
		return ErrRecoveryRequired
	}
	// Defense in depth (tenant network retention, design R2): an allocation
	// the tenant prune removed from the pool left its owner's tombstone, and
	// its ID is never set up again. The owner's persistent history and the
	// exclusive route write are the primary reuse guards.
	stage = "pruned-allocation"
	if pruned, e := tenantNetworkTombstoned(n.workspace, n.claim.ID); e != nil {
		return e
	} else if pruned {
		return ErrRecoveryRequired
	}
	stage = "allocation-journal"
	if len(entries) >= persistentNetworkRecords {
		return ErrRecoveryRequired
	}
	stage = "process-owner"
	owner, e := poolOwner()
	if e != nil {
		return e
	}
	used := map[int]bool{}
	for _, entry := range entries {
		if !entry.Released {
			used[entry.Claim.Slot] = true
		}
	}
	slot := persistentPreferredSlot(used, avoidSlot)
	if slot == 0 {
		return ErrBusy
	}
	stage = "preflight"
	uplink, e := n.preflight(ctx, entries, owner)
	if e != nil {
		return e
	}
	n.claim.Slot = slot
	n.claim.Owner = owner
	n.claim.Uplink = uplink
	n.claim.CreatedAt = time.Now().UTC()
	n.net.uplink = uplink
	stage = "allocation-intent"
	if e = writePool(n.workspace, ".intent.json", n.claim); e != nil {
		return e
	}
	n.allocated = true
	stage = "namespace-policy"
	a := persistentPoolAddresses(slot)
	if _, e = n.net.ns(ctx, poolNamespacePolicy(n.net.table, n.net.inner, a, n.claim.Limits), "/usr/sbin/nft", "-f", "-"); e != nil {
		n.namespaceUncertain = true
		return e
	}
	n.namespaceTableOwned = true
	if n.claim.NamespacePolicySHA256, e = n.policyDigest(ctx, true); e != nil {
		return e
	}
	stage = "host-policy"
	if _, e = n.net.run(ctx, poolPolicy(n.net.table, n.net.outer, uplink, true, a, n.claim.Limits), "/usr/sbin/nft", "-f", "-"); e != nil {
		n.net.tableUncertain = true
		return e
	}
	n.net.tableOwned = true
	if n.claim.HostPolicySHA256, e = n.policyDigest(ctx, false); e != nil {
		return e
	}
	ip := func(args ...string) error { _, e := n.net.run(ctx, "", "/usr/sbin/ip", args...); return e }
	nsip := func(args ...string) error { _, e := n.net.ns(ctx, "", "/usr/sbin/ip", args...); return e }
	stage = "veth-creation"
	if e = ip("link", "add", n.net.outer, "type", "veth", "peer", "name", n.net.inner); e != nil {
		n.net.linkUncertain = true
		return e
	}
	n.net.linkOwned = true
	stage = "veth-observation"
	link, e := n.hostLink(ctx, n.net.outer)
	if e != nil || link == nil {
		return ErrRecoveryRequired
	}
	n.claim.HostIfIndex = link.Index
	stage = "interface-configuration"
	for _, args := range [][]string{{"link", "set", n.net.outer, "alias", HostLinkAliasPrefix + n.claim.ID}, {"link", "set", n.net.inner, "netns", n.claim.Namespace}, {"address", "add", a.HostIP + "/30", "dev", n.net.outer}} {
		if e = ip(args...); e != nil {
			return e
		}
	}
	if e = nsip("address", "add", a.PeerIP+"/30", "dev", n.net.inner); e != nil {
		return e
	}
	if e = nsip("tuntap", "add", "tap0", "mode", "tap", "user", strconv.FormatUint(uint64(uid), 10)); e != nil {
		n.tapUncertain = true
		return e
	}
	n.tapOwned = true
	if e = nsip("address", "add", a.Gateway+"/30", "dev", "tap0"); e != nil {
		return e
	}
	if _, e = n.net.run(ctx, "", "/usr/sbin/sysctl", "-q", "-w", "net.ipv6.conf."+n.net.outer+".disable_ipv6=1"); e != nil {
		return e
	}
	for _, name := range []string{n.net.inner, "tap0"} {
		value := "1"
		if name == "tap0" {
			value = "0"
		}
		if _, e = n.net.ns(ctx, "", "/usr/sbin/sysctl", "-q", "-w", "net.ipv6.conf."+name+".disable_ipv6="+value); e != nil {
			return e
		}
		if e = nsip("link", "set", name, "up"); e != nil {
			return e
		}
	}
	if _, e = n.net.ns(ctx, "", "/usr/sbin/sysctl", "-q", "-w", "net.ipv4.ip_forward=1"); e != nil {
		return e
	}
	if !restore {
		if e = ip("link", "set", n.net.outer, "up"); e != nil {
			return e
		}
	}
	if e = nsip("route", "add", "default", "via", a.HostIP, "dev", n.net.inner); e != nil {
		return e
	}
	// Linux refuses a gateway route through a DOWN device. Restores retain
	// the closed link and no guest route until authenticated rebind activation.
	if !restore {
		if e = ip("route", "add", a.GuestSubnet, "via", a.PeerIP, "dev", n.net.outer); e != nil {
			return e
		}
	}
	if restore {
		obj, e := n.restoreNamespaceIdentity()
		if e != nil {
			return e
		}
		n.claim.NamespaceDevice = obj.Device
		n.claim.NamespaceInode = obj.Inode
		links, e := n.restoreLinks(ctx)
		if e != nil {
			return e
		}
		n.claim.InnerIfIndex = links[n.net.inner].Index
		n.claim.TapIfIndex = links["tap0"].Index
		n.claim.TapMAC = links["tap0"].MAC
		if e = n.verifyRestoreKernel(ctx, false); e != nil {
			return e
		}
		if e = writePool(n.workspace, ".staged.json", n.claim); e != nil {
			return e
		}
		n.staged = true
		return nil
	}
	stage = "active-publication"
	if e = writePool(n.workspace, ".active.json", n.claim); e != nil {
		return e
	}
	n.active = true
	return nil
}
func (n *PersistentNetwork) hostLink(ctx context.Context, name string) (*poolLink, error) {
	raw, e := n.net.run(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
	if e != nil {
		return nil, e
	}
	var links []poolLink
	if json.Unmarshal(raw, &links) != nil {
		return nil, ErrRecoveryRequired
	}
	for _, link := range links {
		if link.Name == name {
			return &link, nil
		}
	}
	return nil, nil
}
func (n *PersistentNetwork) namespacePresent(ctx context.Context) (bool, error) {
	raw, e := n.net.run(ctx, "", "/usr/sbin/ip", "-j", "netns", "list")
	if e != nil {
		return false, e
	}
	entries, e := parseNetnsList(raw)
	if e != nil {
		return false, e
	}
	for _, entry := range entries {
		if entry.Name == n.claim.Namespace {
			return true, nil
		}
	}
	return false, nil
}

type netnsEntry struct {
	Name string `json:"name"`
}

// parseNetnsList reads "ip -j netns list". iproute2 prints nothing at all (no
// "[]") when the host has no named network namespace, so output that is empty
// after trimming whitespace is the empty list. Any other output must be a JSON
// array; anything else fails closed.
func parseNetnsList(raw []byte) ([]netnsEntry, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var entries []netnsEntry
	if json.Unmarshal(raw, &entries) != nil || entries == nil {
		return nil, ErrRecoveryRequired
	}
	return entries, nil
}
func tablePresent(data []byte, name string) (bool, error) {
	return familyTablePresent(data, "inet", name)
}
func familyTablePresent(data []byte, family, name string) (bool, error) {
	var doc struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return false, ErrRecoveryRequired
	}
	for _, obj := range doc.Objects {
		if raw := obj["table"]; raw != nil {
			var v struct{ Family, Name string }
			if json.Unmarshal(raw, &v) != nil {
				return false, ErrRecoveryRequired
			}
			if v.Family == family && v.Name == name {
				return true, nil
			}
		}
	}
	return false, nil
}
func (n *PersistentNetwork) verifyGoneLocked(ctx context.Context) error {
	for _, name := range []string{n.net.outer, n.net.inner} {
		link, e := n.hostLink(ctx, name)
		if e != nil {
			return e
		}
		if link != nil {
			return ErrRecoveryRequired
		}
	}
	raw, e := n.net.run(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
	if e != nil {
		return e
	}
	present, e := tablePresent(raw, n.net.table)
	if e != nil || present {
		return ErrRecoveryRequired
	}
	raw, e = n.net.run(ctx, "", "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all")
	if e != nil {
		return e
	}
	var routes []poolRoute
	if json.Unmarshal(raw, &routes) != nil {
		return ErrRecoveryRequired
	}
	for _, route := range routes {
		if route.Dev == n.net.outer || route.Dev == n.net.inner {
			return ErrRecoveryRequired
		}
		if n.allocated && !n.released {
			p, e := poolPrefix(route.Destination)
			if e != nil {
				return e
			}
			a := persistentPoolAddresses(n.claim.Slot)
			if p.Bits() > 0 && (p.Overlaps(netip.MustParsePrefix(a.GuestSubnet)) || p.Overlaps(netip.MustParsePrefix(a.TransitSubnet))) {
				return ErrRecoveryRequired
			}
		}
	}
	exists, e := n.namespacePresent(ctx)
	if e != nil {
		return e
	}
	if !exists {
		return nil
	}
	raw, e = n.net.ns(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
	if e != nil {
		return e
	}
	var links []poolLink
	if json.Unmarshal(raw, &links) != nil {
		return ErrRecoveryRequired
	}
	for _, link := range links {
		if link.Name == n.net.inner || link.Name == "tap0" {
			return ErrRecoveryRequired
		}
	}
	raw, e = n.net.ns(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
	if e != nil {
		return e
	}
	present, e = tablePresent(raw, n.net.table)
	if e != nil || present {
		return ErrRecoveryRequired
	}
	present, e = familyTablePresent(raw, "arp", n.net.table)
	if e != nil || present {
		return ErrRecoveryRequired
	}
	present, e = tablePresent(raw, denyProbeTable)
	if e != nil || present {
		return ErrRecoveryRequired
	}
	return nil
}
func (n *PersistentNetwork) VerifyGone(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.verifyGoneLocked(ctx)
}
func (n *PersistentNetwork) Close(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.allocated {
		return nil
	}
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	if n.released {
		return n.verifyGoneLocked(ctx)
	}
	// Failed resource-creation commands can only be cleared by observed absence.
	// A residue from an ambiguous command is never silently adopted or removed.
	if e = n.net.verifyUncertain(ctx); e != nil {
		return e
	}
	namespace, e := n.namespacePresent(ctx)
	if e != nil {
		return e
	}
	if namespace && n.claim.NamespaceInode != 0 {
		obj, e := n.restoreNamespaceIdentity()
		if e != nil {
			return e
		}
		if obj.Device != n.claim.NamespaceDevice || obj.Inode != n.claim.NamespaceInode {
			return ErrRecoveryRequired
		}
		links, e := n.restoreLinks(ctx)
		if e != nil {
			return e
		}
		if tap, ok := links["tap0"]; ok && tap.Index != n.claim.TapIfIndex {
			return ErrRecoveryRequired
		}
		if inner, ok := links[n.net.inner]; ok && inner.Index != n.claim.InnerIfIndex {
			return ErrRecoveryRequired
		}
	}
	if namespace && (n.namespaceUncertain || n.tapUncertain) {
		if e = n.verifyGoneLocked(ctx); e != nil {
			return e
		}
	}
	if n.net.linkOwned {
		link, e := n.hostLink(ctx, n.net.outer)
		if e != nil {
			return e
		}
		if link != nil {
			if n.claim.HostIfIndex < 1 || link.Index != n.claim.HostIfIndex || (n.claim.NamespaceInode != 0 && link.Alias != HostLinkAliasPrefix+n.claim.ID) {
				return ErrRecoveryRequired
			}
			if _, e = n.net.run(ctx, "", "/usr/sbin/ip", "link", "del", n.net.outer); e != nil {
				return e
			}
		}
		n.net.linkOwned = false
	}
	if namespace && n.tapOwned {
		if _, e = n.net.ns(ctx, "", "/usr/sbin/ip", "link", "del", "tap0"); e != nil {
			return e
		}
		n.tapOwned = false
	}
	if namespace && n.namespaceTableOwned {
		// A deny-probe table left by a failed removal is removed only if it
		// is exactly the table this claim's probe installs (SEC-59).
		if e = releaseDenyProbeTable(ctx, n.net.ns, denyProbeFlows(poolDenyProbeAddresses(n.claim.Slot))); e != nil {
			return e
		}
		digest, e := n.policyDigest(ctx, true)
		if e != nil || digest != n.claim.NamespacePolicySHA256 {
			return ErrRecoveryRequired
		}
		arp, e := n.namespaceARPGuard(ctx)
		if e != nil {
			return e
		}
		if arp {
			// One transaction removes both tables, as one installed them.
			_, e = n.net.ns(ctx, poolNamespaceDelete(n.net.table), "/usr/sbin/nft", "-f", "-")
		} else {
			_, e = n.net.ns(ctx, "", "/usr/sbin/nft", "delete", "table", "inet", n.net.table)
		}
		if e != nil {
			return e
		}
		n.namespaceTableOwned = false
	}
	if n.net.tableOwned {
		digest, e := n.policyDigest(ctx, false)
		if e != nil || digest != n.claim.HostPolicySHA256 {
			return ErrRecoveryRequired
		}
		if _, e = n.net.run(ctx, "", "/usr/sbin/nft", "delete", "table", "inet", n.net.table); e != nil {
			return e
		}
		n.net.tableOwned = false
	}
	if e = n.verifyGoneLocked(ctx); e != nil {
		return e
	}
	entries, e := readPool(n.workspace)
	if e != nil {
		return e
	}
	entry, ok := entries[n.claim.ID]
	if !ok || poolBase(entry.Claim) != poolBase(n.claim) {
		return ErrRecoveryRequired
	}
	if e = writePool(n.workspace, ".released.json", entry.Claim); e != nil {
		return e
	}
	n.released = true
	return nil
}

// Probe configures the guest and exercises both positive egress and enforced
// denies. The guest's assigned MAC/IP are restored even after a failed probe.
func (n *PersistentNetwork) Probe(ctx context.Context, vsock string) (result *NetworkEvidence, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.active || n.released {
		return nil, ErrRecoveryRequired
	}
	a := persistentPoolAddresses(n.claim.Slot)
	result = &NetworkEvidence{Mode: "restricted_ipv4_egress"}
	if n.claim.Limits.Complete() {
		limits := n.claim.Limits
		result.Limits = &limits
	}
	exec, restore := poolProbeExec, guestExec
	if n.probeExec != nil {
		exec, restore = n.probeExec, n.probeExec
	}
	call := func(id string, args ...string) error {
		result.FailedStage = id
		_, e := exec(ctx, vsock, id, append([]string{"/bin/busybox"}, args...))
		return e
	}
	result.FailedStage = "gateway-mac-observation"
	links, e := n.net.ns(ctx, "", "/usr/sbin/ip", "-j", "link", "show")
	if e != nil {
		return result, e
	}
	gatewayMAC, e := poolGatewayMAC(links)
	if e != nil {
		return result, e
	}
	configure := poolGuestConfiguration(a, gatewayMAC)
	if e := call("net-config", "sh", "-c", configure); e != nil {
		return result, e
	}
	defer func() {
		restoreCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, e := restore(restoreCtx, vsock, "restore-network", []string{"/bin/busybox", "sh", "-c", configure + "; /bin/busybox sysctl -q -w net.ipv6.conf.eth0.disable_ipv6=1"})
		if e != nil {
			result.FailedStage = "restore-network"
			result.IPv6Observation = ""
			err = errors.Join(err, e)
		}
	}()
	// The allow probes, in order. Only they may retry, and only on an
	// opted-in qualification network (network_allow_probe.go).
	sleep := n.probeSleep
	if sleep == nil {
		sleep = sleepContext
	}
	if e := runAllowProbes(ctx, result, n.claim.ID, n.allowRetry, allowProbeSeams{
		exec: func(c context.Context, stage string) error {
			_, e := exec(c, vsock, stage, append([]string{"/bin/busybox"}, poolAllowProbeArgs[stage]...))
			return e
		},
		counters: n.allowProbeCounters,
		now:      time.Now,
		sleep:    sleep,
		report:   allowProbeRetryReport(ctx),
	}); e != nil {
		return result, e
	}
	// SEC-59: each deny probe must prove its own drop, counted by a table
	// that exists for the deny phase only (network_deny_probe_linux.go).
	flows := denyProbeFlows(poolDenyProbeAddresses(n.claim.Slot))
	result.FailedStage = "deny-probe-table"
	attempted, e := installDenyProbeTable(ctx, n.net.ns, flows)
	if attempted {
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if e := removeDenyProbeTable(cleanupCtx, n.net.ns); e != nil {
				result.FailedStage = "deny-probe-cleanup"
				result.IPv6Observation = ""
				err = errors.Join(err, e)
			}
		}()
	}
	if e != nil {
		return result, e
	}
	evidence := denyProbeEvidence{ns: n.net.ns, flows: flows, counters: n.net.counters, call: call}
	negative := func(id, counter string, args ...string) error {
		o, e := evidence.run(ctx, id, counter, args...)
		result.recordIPv6Observation(id, o, e)
		if e != nil {
			return e
		}
		if !o.proven {
			remaining := int64(-1)
			if deadline, ok := ctx.Deadline(); ok {
				remaining = time.Until(deadline).Milliseconds()
			}
			return fmt.Errorf("negative network probe lacks enforced drop evidence (execution_failed=%t, counter_before=%d, counter_after=%d, own_flow_entered=%d, own_flow_passed=%d, deadline_remaining_ms=%d, execution=%v, snapshot=%s)", o.execution != nil, o.before[counter], o.after[counter], o.entered, o.passed, remaining, o.execution, poolProbeSnapshot(vsock))
		}
		result.Counters = o.after
		return nil
	}
	for _, probe := range []struct {
		id, ip, port, counter string
		passed                *bool
	}{{"private-deny", "10.0.0.1", "443", "private_drops", &result.PrivateDenied}, {"metadata-deny", "169.254.169.254", "80", "private_drops", &result.MetadataDenied}, {"gateway-deny", a.Gateway, "22", "host_drops", &result.GatewayDenied}, {"port-deny", "1.1.1.1", "22", "other_drops", &result.OtherPortDenied}} {
		if e := negative(probe.id, probe.counter, "nc", "-w", "1", probe.ip, probe.port); e != nil {
			return result, e
		}
		*probe.passed = true
	}
	// Pick another slot, even when it has no guest: the deny counter proves the
	// packet is blocked before routing rather than relying on absent peers.
	other := n.claim.Slot%persistentNetworkSlots + 1
	if e := negative("inter-vm-deny", "private_drops", "nc", "-w", "1", persistentPoolAddresses(other).GuestIP, "443"); e != nil {
		return result, e
	}
	interVM := uint64(1)
	spoofIP := persistentSpoofIP(n.claim.Slot)
	if e := call("spoof-ip-config", "sh", "-c", fmt.Sprintf("set -eu; /bin/busybox ip addr del %s dev eth0; /bin/busybox ip addr add %s/24 dev eth0; /bin/busybox ip route replace default via %s; %s", a.GuestCIDR, spoofIP, a.Gateway, poolGatewayNeighbor(a, gatewayMAC))); e != nil {
		return result, e
	}
	if e := negative("spoof-ip-deny", "ip_spoof_drops", "nc", "-w", "1", "1.1.1.1", "443"); e != nil {
		return result, e
	}
	result.SpoofedIPDenied = true
	if e := call("ipv6-config", "sh", "-c", "/bin/busybox sysctl -q -w net.ipv6.conf.eth0.disable_ipv6=0; /bin/busybox ip -6 addr add 2001:db8::2/64 dev eth0"); e != nil {
		return result, e
	}
	if e := negative("ipv6-deny", "ipv6_drops", "ping6", "-I", "eth0", "-c", "1", "-W", "1", "2001:db8::1"); e != nil {
		return result, e
	}
	result.IPv6Denied = true
	if e := call("restore-ip", "sh", "-c", poolSpoofMACConfiguration(a, gatewayMAC)); e != nil {
		return result, e
	}
	if e := negative("spoof-mac-deny", "mac_spoof_ipv4_drops", "nc", "-w", "1", "1.1.1.1", "443"); e != nil {
		return result, e
	}
	result.SpoofedMACDenied = true
	result.Counters["inter_vm_drops"] = interVM
	result.FailedStage = ""
	return result, nil
}

var poolAllowProbeArgs = map[string][]string{
	"dns-allow":    {"nslookup", "example.com", "1.1.1.1"},
	"http-allow":   {"wget", "-T", "2", "-q", "-O", "/dev/null", "http://example.com"},
	"tcp443-allow": {"nc", "-w", "1", "1.1.1.1", "443"},
}

// allowProbeCounters reads every named counter of both claim tables named
// acpn_<id12>: the VM-namespace table ("ns/") and the host-namespace table
// ("host/"). The retry precondition compares the full map.
func (n *PersistentNetwork) allowProbeCounters(ctx context.Context) (map[string]uint64, error) {
	out := map[string]uint64{}
	for _, table := range []struct {
		prefix string
		read   func(context.Context, string, string, ...string) ([]byte, error)
	}{{"ns/", n.net.ns}, {"host/", n.net.run}} {
		data, e := table.read(ctx, "", "/usr/sbin/nft", "-j", "list", "table", "inet", n.net.table)
		if e != nil {
			return nil, e
		}
		counters, e := parseNetworkCounters(data)
		if e != nil {
			return nil, e
		}
		for name, value := range counters {
			out[table.prefix+name] = value
		}
	}
	return out, nil
}

// Pin the known namespace TAP destination so a spoof test sends an IP packet
// immediately after a guest link reset. ARP failure is not firewall evidence.
func poolGatewayMAC(data []byte) (string, error) {
	var links []poolLink
	if json.Unmarshal(data, &links) != nil {
		return "", ErrRecoveryRequired
	}
	found := ""
	for _, link := range links {
		if link.Name != "tap0" {
			continue
		}
		if found != "" {
			return "", ErrRecoveryRequired
		}
		mac, e := net.ParseMAC(link.MAC)
		if e != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			return "", ErrRecoveryRequired
		}
		found = mac.String()
	}
	if found == "" {
		return "", ErrRecoveryRequired
	}
	return found, nil
}
func poolGatewayNeighbor(a poolAddresses, gatewayMAC string) string {
	// The pinned BusyBox supports arp -s; its ip neigh only supports show/flush.
	// Omitting arp's optional temp flag installs a permanent neighbor entry.
	return fmt.Sprintf("/bin/busybox arp -i eth0 -s %s %s", a.Gateway, gatewayMAC)
}
func poolGuestConfiguration(a poolAddresses, gatewayMAC string) string {
	return fmt.Sprintf("set -eu; /bin/busybox ip link set eth0 down; /bin/busybox ip link set eth0 address %s; /bin/busybox ip -4 addr flush dev eth0; /bin/busybox ip link set eth0 up; /bin/busybox ip addr add %s dev eth0; /bin/busybox ip route replace default via %s; %s; echo nameserver 1.1.1.1 > /etc/resolv.conf", a.MAC, a.GuestCIDR, a.Gateway, poolGatewayNeighbor(a, gatewayMAC))
}
func poolSpoofMACConfiguration(a poolAddresses, gatewayMAC string) string {
	return poolGuestConfiguration(a, gatewayMAC) + "; /bin/busybox ip link set eth0 down; /bin/busybox ip link set eth0 address " + poolSpoofMAC + "; /bin/busybox ip link set eth0 up; /bin/busybox ip route replace default via " + a.Gateway + "; " + poolGatewayNeighbor(a, gatewayMAC)
}

func poolDiagnosticText(raw []byte, limit int) string {
	if len(raw) <= limit {
		if quoted := strconv.Quote(string(raw)); len(quoted) <= limit {
			return quoted
		}
	}
	if limit < 5 {
		return "..."
	}
	low, high := 0, len(raw)
	if high > limit {
		high = limit
	}
	for low < high {
		middle := (low + high + 1) / 2
		if len(strconv.Quote(string(raw[:middle]))) <= limit-3 {
			low = middle
		} else {
			high = middle - 1
		}
	}
	return strconv.Quote(string(raw[:low])) + "..."
}
func poolProbeResultError(response guestprotocol.Response) error {
	e := response.Exec
	if e == nil {
		return fmt.Errorf("network guest result missing (response_error=%s)", poolDiagnosticText([]byte(response.Error), 256))
	}
	if e.ExitCode != 0 || e.TimedOut || e.Canceled || e.Truncated || len(e.Stdout)+len(e.Stderr) > 4096 {
		failure := fmt.Errorf("network guest execution failed (exit=%d, timed_out=%t, canceled=%t, truncated=%t, stderr=%s)", e.ExitCode, e.TimedOut, e.Canceled, e.Truncated, poolDiagnosticText(e.Stderr, 1024))
		if e.Canceled || e.Truncated || len(e.Stdout)+len(e.Stderr) > 4096 {
			return failure
		}
		// Only a complete, well-formed command failure is typed: it is the
		// one failure an allow probe may retry.
		return &allowProbeCommandFailure{ExitCode: e.ExitCode, TimedOut: e.TimedOut, err: failure}
	}
	return nil
}

// Diagnostic detail is limited to these fixed network probe commands; the
// general guest execution API deliberately retains its existing error contract.
func poolProbeExec(ctx context.Context, path, id string, argv []string) ([]byte, error) {
	uid, gid := uint32(0), uint32(0)
	response, e := guestRequest(ctx, path, guestprotocol.Request{Version: 1, ID: id, Op: "exec", Exec: &guestprotocol.ExecRequest{Argv: argv, UID: &uid, GID: &gid, Env: []string{}, Cwd: "/", TimeoutMS: 3000, MaxOutputBytes: 4096}})
	if e != nil {
		return nil, fmt.Errorf("network guest request failed (response_error=%s): %w", poolDiagnosticText([]byte(response.Error), 256), e)
	}
	if e = poolProbeResultError(response); e != nil {
		return nil, e
	}
	return response.Exec.Stdout, nil
}
func poolProbeSnapshot(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	uid, gid := uint32(0), uint32(0)
	script := "echo ADDRESSES; /bin/busybox ip -4 addr show dev eth0; echo ROUTES; /bin/busybox ip -4 route show; /bin/busybox ip -4 route get 1.1.1.1; echo NEIGHBORS; /bin/busybox arp -n; echo LINK; /bin/busybox ip link show dev eth0"
	response, e := guestRequest(ctx, path, guestprotocol.Request{Version: 1, ID: "network-failure-snapshot", Op: "exec", Exec: &guestprotocol.ExecRequest{Argv: []string{"/bin/busybox", "sh", "-c", script}, UID: &uid, GID: &gid, Env: []string{}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 2048}})
	if e != nil {
		return "unavailable"
	}
	if response.Exec == nil {
		return "missing"
	}
	result := response.Exec
	return fmt.Sprintf("{exit:%d,timed_out:%t,canceled:%t,truncated:%t,stdout:%s,stderr:%s}", result.ExitCode, result.TimedOut, result.Canceled, result.Truncated, poolDiagnosticText(result.Stdout, 1536), poolDiagnosticText(result.Stderr, 512))
}
