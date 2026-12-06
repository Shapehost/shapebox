//go:build linux

package hostruntime

// The production kernel side of N3's LNX-18 recovery (unpinnedKernel), driven
// with a scripted `ip`/`nft` executor, a regular file for the namespace and a
// plain directory for the cgroup. What the scripted host cannot model (nsfs,
// a live namespace user, cgroupfs rmdir) is behind unpinnedKernel's seams and
// is covered by the installed-host run (LW4), not here.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type unpinnedHost struct {
	t                  *testing.T
	id, nsPath         string
	outer, inner       *poolLink
	table              int
	nsLinks            []string
	nsTable            bool
	linkReads, swapAt  int
	calls, mutations   []string
	namespaceRefusesAt int
	namespaceCalls     int
}

func (h *unpinnedHost) exec(_ context.Context, _ string, binary string, args ...string) ([]byte, error) {
	cmd := filepath.Base(binary) + " " + strings.Join(args, " ")
	h.calls = append(h.calls, cmd)
	ns := "ip netns exec ac-persistent-" + h.id + " "
	outer, inner, table := "acpo"+h.id[:10], "acpi"+h.id[:10], "acpn_"+h.id[:12]
	tables := func(present bool, handle int) []byte {
		objects := []map[string]any{{"metainfo": map[string]any{"version": "1.0.6"}}}
		if present {
			objects = append(objects, map[string]any{"table": map[string]any{"family": "inet", "name": table, "handle": handle}})
		}
		raw, _ := json.Marshal(map[string]any{"nftables": objects})
		return raw
	}
	switch cmd {
	case "ip -j link show":
		h.linkReads++
		if h.swapAt != 0 && h.linkReads > h.swapAt && h.outer != nil {
			h.outer.Index++
		}
		var links []poolLink
		for _, l := range []*poolLink{h.outer, h.inner} {
			if l != nil {
				links = append(links, *l)
			}
		}
		return json.Marshal(links)
	case "nft -j list tables":
		return tables(h.table != 0, h.table), nil
	case ns + "/usr/sbin/ip -j link show":
		var links []poolLink
		for i, name := range h.nsLinks {
			links = append(links, poolLink{Name: name, Index: i + 1})
		}
		return json.Marshal(links)
	case ns + "/usr/sbin/nft -j list tables":
		return tables(h.nsTable, 3), nil
	case "ip link del " + outer:
		h.mutations = append(h.mutations, cmd)
		h.outer, h.inner = nil, nil
		return nil, nil
	case "ip link del " + inner:
		h.mutations = append(h.mutations, cmd)
		h.inner = nil
		return nil, nil
	case "nft delete table inet " + table:
		h.mutations = append(h.mutations, cmd)
		h.table = 0
		return nil, nil
	case "ip netns delete ac-persistent-" + h.id:
		h.mutations = append(h.mutations, cmd)
		h.nsLinks, h.nsTable = nil, false
		return nil, os.Remove(h.nsPath)
	case "ip -j -4 route show table all":
		return []byte("[]"), nil
	case "ip -j netns list":
		if _, e := os.Lstat(h.nsPath); e == nil {
			return []byte(`[{"name":"ac-persistent-` + h.id + `"}]`), nil
		}
		return []byte("[]"), nil
	case "nft -j list table inet " + table:
		// An active claim's policy digest: this scripted table is not it.
		return tables(true, h.table), nil
	}
	h.t.Errorf("unexpected command %q", cmd)
	return nil, errors.New("unexpected command")
}

type unpinnedFixture struct {
	t        *testing.T
	id, boot string
	p        Profile
	k        unpinnedKernel
	h        *unpinnedHost
	a        unpinnedAttribution
	claim    poolClaim
	nsID     ObjectIdentity
	cgID     ObjectIdentity
	cgPath   string
	helper   string
}

// newUnpinnedFixture is the fullest W1 state of a restricted create: the
// namespace with the veth peer, the TAP and its table, the claim intent, the
// host veth and table, and an empty cgroup, all made by a dead helper.
func newUnpinnedFixture(t *testing.T) *unpinnedFixture {
	t.Helper()
	requirePoolTransactionLock(t)
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		t.Fatal(e)
	}
	id := hex.EncodeToString(b)
	base := t.TempDir()
	if e := os.Chmod(base, 0755); e != nil {
		t.Fatal(e)
	}
	for _, d := range []string{"cg", "legacy", "netns", "helper"} {
		if e := os.Mkdir(filepath.Join(base, d), 0755); e != nil {
			t.Fatal(e)
		}
	}
	ws := t.TempDir()
	if e := os.Chmod(ws, 0700); e != nil {
		t.Fatal(e)
	}
	dead := createInterruptSleeper(t)
	helper, e := ownershipProcess(dead.Process.Pid)
	if e != nil {
		t.Fatal(e)
	}
	createInterruptStop(dead)
	boot, e := n3BootID()
	if e != nil {
		t.Fatal(e)
	}
	f := &unpinnedFixture{t: t, id: id, boot: boot}
	f.p = Profile{Workspace: ws, PersistentNetworkMode: "restricted_ipv4_egress", networkWorkspace: privatePoolWorkspace(t)}
	f.claim = poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: helperPoolOwner(boot, helper), Uplink: "eth0", CreatedAt: time.Now().UTC()}
	if e = writePool(f.p.networkWorkspace, ".intent.json", f.claim); e != nil {
		t.Fatal(e)
	}
	nsPath := filepath.Join(base, "netns", "ac-persistent-"+id)
	if e = os.WriteFile(nsPath, []byte("ns"), 0600); e != nil {
		t.Fatal(e)
	}
	if f.nsID, e = createObject(nsPath); e != nil {
		t.Fatal(e)
	}
	f.cgPath = filepath.Join(base, "cg", id)
	if e = os.Mkdir(f.cgPath, 0755); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(f.cgPath, "cgroup.procs"), nil, 0644); e != nil {
		t.Fatal(e)
	}
	if f.cgID, e = createObject(f.cgPath); e != nil {
		t.Fatal(e)
	}
	f.helper = filepath.Join(base, "helper")
	if e = os.WriteFile(filepath.Join(f.helper, "cgroup.procs"), []byte(fmt.Sprintf("%d\n", os.Getpid())), 0644); e != nil {
		t.Fatal(e)
	}
	f.h = &unpinnedHost{t: t, id: id, nsPath: nsPath, outer: &poolLink{Name: "acpo" + id[:10], Index: 7, Alias: "agents-cloud:" + id}, table: 5, nsLinks: []string{"lo", "acpi" + id[:10], "tap0"}, nsTable: true}
	f.k = unpinnedKernel{exec: f.h.exec, cgroupRoot: filepath.Join(base, "cg"), legacyCgroupRoot: filepath.Join(base, "legacy"), netnsDir: filepath.Join(base, "netns"),
		namespace: func(_ context.Context, file *os.File, identity ObjectIdentity, name string) error {
			f.h.namespaceCalls++
			if f.h.namespaceRefusesAt != 0 && f.h.namespaceCalls >= f.h.namespaceRefusesAt {
				return ErrRecoveryRequired
			}
			if got, e := createObject(file.Name()); e != nil || got != identity || name != "ac-persistent-"+id {
				t.Errorf("namespace seam called with %v %s", identity, name)
			}
			return nil
		},
		cgroupRemove: func(path string) error {
			if e := os.Remove(filepath.Join(path, "cgroup.procs")); e != nil {
				return e
			}
			return os.Remove(path)
		},
		helperCgroupProcs: func() (string, error) { return cgroupRead(filepath.Join(f.helper, "cgroup.procs")) },
	}
	f.a = unpinnedAttribution{Kind: AttributionKernelIntent, SHA256: strings.Repeat("1", 64), BootID: boot, Helper: helper}
	return f
}

func (f *unpinnedFixture) run(drain bool) error {
	return f.k.run(context.Background(), f.p, f.id, f.a, drain)
}

func (f *unpinnedFixture) evidence() {
	ns, cg := f.nsID, f.cgID
	f.a = unpinnedAttribution{Kind: AttributionOperatorEvidence, SHA256: strings.Repeat("2", 64), BootID: f.boot, Evidence: &UnpinnedCreateEvidence{Namespace: &ns, Cgroup: &cg, HostLinkIndex: 7, HostTableHandle: 5}}
}

func (f *unpinnedFixture) entry() poolEntry {
	f.t.Helper()
	entries, e := readPool(f.p.networkWorkspace)
	if e != nil {
		f.t.Fatal(e)
	}
	return entries[f.id]
}

func TestN3UnpinnedKernelDrainsTheWindow(t *testing.T) {
	for _, kind := range []string{AttributionKernelIntent, AttributionOperatorEvidence} {
		t.Run(kind, func(t *testing.T) {
			f := newUnpinnedFixture(t)
			if kind == AttributionOperatorEvidence {
				f.evidence()
			}
			if e := f.run(false); e != nil || len(f.h.mutations) != 0 {
				t.Fatal("validation", e, f.h.mutations)
			}
			if _, e := os.Lstat(f.cgPath); e != nil {
				t.Fatal("validation removed the cgroup", e)
			}
			if e := f.run(true); e != nil {
				t.Fatal("drain", e)
			}
			want := []string{"ip link del acpo" + f.id[:10], "nft delete table inet acpn_" + f.id[:12], "ip netns delete ac-persistent-" + f.id}
			if fmt.Sprint(f.h.mutations) != fmt.Sprint(want) {
				t.Fatalf("mutations %v, want %v", f.h.mutations, want)
			}
			for _, path := range []string{f.cgPath, f.h.nsPath} {
				if _, e := os.Lstat(path); !os.IsNotExist(e) {
					t.Fatal("left", path, e)
				}
			}
			if entry := f.entry(); !entry.Released || entry.Claim != f.claim {
				t.Fatal("claim not released", entry)
			}
			// A replay finds everything gone and the claim released.
			f.h.mutations = nil
			if e := f.run(true); e != nil || len(f.h.mutations) != 0 {
				t.Fatal("replay", e, f.h.mutations)
			}
		})
	}
}

func TestN3UnpinnedKernelRefusals(t *testing.T) {
	other := strings.Repeat("9", 64)
	for _, c := range []struct {
		name  string
		setup func(*testing.T, *unpinnedFixture)
	}{
		{"other-boot", func(_ *testing.T, f *unpinnedFixture) {
			// An isolated window with no claim, so only the boot refuses.
			f.a.BootID = "00000000-0000-4000-8000-000000000000"
			f.p.PersistentNetworkMode, f.p.networkWorkspace = "isolated_no_nic", ""
			f.h.outer, f.h.table, f.h.nsLinks, f.h.nsTable = nil, 0, []string{"lo"}, false
		}},
		{"live-helper", func(t *testing.T, f *unpinnedFixture) {
			// Everything else names the live helper, so only the liveness
			// proof can refuse.
			self, e := ownershipProcess(os.Getpid())
			if e != nil {
				t.Fatal(e)
			}
			f.a.Helper = self
			f.p.networkWorkspace = privatePoolWorkspace(t)
			c := f.claim
			c.Owner = helperPoolOwner(f.boot, self)
			if e := writePool(f.p.networkWorkspace, ".intent.json", c); e != nil {
				t.Fatal(e)
			}
		}},
		{"unknown-kind", func(_ *testing.T, f *unpinnedFixture) { f.a.Kind = "other" }},
		{"kernel-with-evidence", func(_ *testing.T, f *unpinnedFixture) { f.a.Evidence = &UnpinnedCreateEvidence{} }},
		{"legacy-cgroup", func(t *testing.T, f *unpinnedFixture) {
			if e := os.Mkdir(filepath.Join(f.k.legacyCgroupRoot, f.id), 0755); e != nil {
				t.Fatal(e)
			}
		}},
		{"cgroup-task", func(t *testing.T, f *unpinnedFixture) {
			if e := os.WriteFile(filepath.Join(f.cgPath, "cgroup.procs"), []byte("1\n"), 0644); e != nil {
				t.Fatal(e)
			}
		}},
		{"cgroup-child", func(t *testing.T, f *unpinnedFixture) {
			if e := os.Mkdir(filepath.Join(f.cgPath, "child"), 0755); e != nil {
				t.Fatal(e)
			}
		}},
		{"cgroup-writable", func(t *testing.T, f *unpinnedFixture) {
			if e := os.Chmod(f.cgPath, 0777); e != nil {
				t.Fatal(e)
			}
		}},
		{"claim-of-another-helper", func(t *testing.T, f *unpinnedFixture) {
			f.p.networkWorkspace = privatePoolWorkspace(t)
			c := f.claim
			c.Owner = other
			if e := writePool(f.p.networkWorkspace, ".intent.json", c); e != nil {
				t.Fatal(e)
			}
		}},
		{"qualification-claim-same-id", func(t *testing.T, f *unpinnedFixture) {
			// The pool also holds qualification claims (ac-qualification-<id>):
			// one with this id is another tool's allocation, never this
			// create's, even when its writer is the attributed helper.
			f.p.networkWorkspace = privatePoolWorkspace(t)
			c := f.claim
			c.Namespace = "ac-qualification-" + f.id
			if e := writePool(f.p.networkWorkspace, ".intent.json", c); e != nil {
				t.Fatal(e)
			}
		}},
		{"objects-without-claim", func(t *testing.T, f *unpinnedFixture) { f.p.networkWorkspace = privatePoolWorkspace(t) }},
		{"table-without-claim", func(t *testing.T, f *unpinnedFixture) {
			f.p.networkWorkspace = privatePoolWorkspace(t)
			f.h.outer, f.h.nsLinks, f.h.nsTable = nil, []string{"lo"}, false
		}},
		{"released-claim-with-objects", func(t *testing.T, f *unpinnedFixture) {
			if e := writePool(f.p.networkWorkspace, ".released.json", f.claim); e != nil {
				t.Fatal(e)
			}
		}},
		{"foreign-alias", func(_ *testing.T, f *unpinnedFixture) { f.h.outer.Alias = "other" }},
		{"aliased-peer", func(_ *testing.T, f *unpinnedFixture) {
			f.h.inner = &poolLink{Name: "acpi" + f.id[:10], Index: 8, Alias: "x"}
		}},
		{"foreign-namespace-link", func(_ *testing.T, f *unpinnedFixture) { f.h.nsLinks = append(f.h.nsLinks, "eth9") }},
		{"duplicate-namespace-link", func(_ *testing.T, f *unpinnedFixture) { f.h.nsLinks = append(f.h.nsLinks, "lo") }},
		{"isolated-with-claim", func(_ *testing.T, f *unpinnedFixture) {
			// A namespace an isolated create could leave, so only the claim
			// itself refuses.
			f.p.PersistentNetworkMode = "isolated_no_nic"
			f.h.nsLinks, f.h.nsTable = []string{"lo"}, false
		}},
		{"isolated-namespace-table", func(t *testing.T, f *unpinnedFixture) {
			f.p.PersistentNetworkMode = "isolated_no_nic"
			f.p.networkWorkspace = privatePoolWorkspace(t)
			f.h.outer, f.h.table, f.h.nsLinks = nil, 0, []string{"lo"}
		}},
		{"restricted-without-pool", func(_ *testing.T, f *unpinnedFixture) { f.p.networkWorkspace = "" }},
		{"tombstoned", func(t *testing.T, f *unpinnedFixture) {
			dir := filepath.Join(f.p.Workspace, tenantNetworkReleasedFamily)
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			raw, _ := json.Marshal(f.claim)
			if e := os.WriteFile(filepath.Join(dir, f.id+".json"), raw, 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"active-index", func(t *testing.T, f *unpinnedFixture) {
			// No table, so only the host link index can refuse.
			f.h.table, f.h.nsTable = 0, false
			c := f.claim
			c.HostIfIndex, c.HostPolicySHA256, c.NamespacePolicySHA256 = 8, strings.Repeat("3", 64), strings.Repeat("4", 64)
			if e := writePool(f.p.networkWorkspace, ".active.json", c); e != nil {
				t.Fatal(e)
			}
		}},
		{"active-host-policy", func(t *testing.T, f *unpinnedFixture) {
			c := f.claim
			c.HostIfIndex, c.HostPolicySHA256, c.NamespacePolicySHA256 = 7, strings.Repeat("3", 64), strings.Repeat("4", 64)
			if e := writePool(f.p.networkWorkspace, ".active.json", c); e != nil {
				t.Fatal(e)
			}
		}},
		{"evidence-namespace", func(_ *testing.T, f *unpinnedFixture) { f.evidence(); f.a.Evidence.Namespace.Inode++ }},
		{"evidence-unapproved-namespace", func(_ *testing.T, f *unpinnedFixture) { f.evidence(); f.a.Evidence.Namespace = nil }},
		{"evidence-cgroup", func(_ *testing.T, f *unpinnedFixture) { f.evidence(); f.a.Evidence.Cgroup.Inode++ }},
		{"evidence-unapproved-cgroup", func(_ *testing.T, f *unpinnedFixture) { f.evidence(); f.a.Evidence.Cgroup = nil }},
		{"evidence-link", func(_ *testing.T, f *unpinnedFixture) { f.evidence(); f.a.Evidence.HostLinkIndex = 8 }},
		{"evidence-table", func(_ *testing.T, f *unpinnedFixture) { f.evidence(); f.a.Evidence.HostTableHandle = 6 }},
		{"evidence-peer-only", func(_ *testing.T, f *unpinnedFixture) {
			f.evidence()
			f.h.outer = nil
			f.a.Evidence.HostLinkIndex = 0
			f.h.inner = &poolLink{Name: "acpi" + f.id[:10], Index: 8}
		}},
		{"evidence-with-helper", func(_ *testing.T, f *unpinnedFixture) {
			helper := f.a.Helper
			f.evidence()
			f.a.Helper = helper
		}},
		{"evidence-live-claim-writer", func(t *testing.T, f *unpinnedFixture) {
			f.evidence()
			self, e := ownershipProcess(os.Getpid())
			if e != nil {
				t.Fatal(e)
			}
			f.p.networkWorkspace = privatePoolWorkspace(t)
			c := f.claim
			c.Owner = helperPoolOwner(f.boot, self)
			if e := writePool(f.p.networkWorkspace, ".intent.json", c); e != nil {
				t.Fatal(e)
			}
		}},
		{"evidence-orphan-in-helper-unit", func(t *testing.T, f *unpinnedFixture) {
			f.evidence()
			if e := os.WriteFile(filepath.Join(f.helper, "cgroup.procs"), []byte(fmt.Sprintf("%d\n1\n", os.Getpid())), 0644); e != nil {
				t.Fatal(e)
			}
		}},
		// Init (not this helper's child) written in a form Atoi accepts but
		// the kernel never writes: it must not be skipped as a gone process.
		{"evidence-orphan-pid-leading-zero", func(t *testing.T, f *unpinnedFixture) {
			f.evidence()
			if e := os.WriteFile(filepath.Join(f.helper, "cgroup.procs"), []byte(fmt.Sprintf("%d\n01\n", os.Getpid())), 0644); e != nil {
				t.Fatal(e)
			}
		}},
		{"evidence-orphan-pid-plus-sign", func(t *testing.T, f *unpinnedFixture) {
			f.evidence()
			if e := os.WriteFile(filepath.Join(f.helper, "cgroup.procs"), []byte(fmt.Sprintf("%d\n+1\n", os.Getpid())), 0644); e != nil {
				t.Fatal(e)
			}
		}},
		// The kernel lists a process outside the reader's PID namespace as
		// 0. It names no /proc entry, so it must refuse, not count as gone.
		{"evidence-orphan-pid-zero", func(t *testing.T, f *unpinnedFixture) {
			f.evidence()
			if e := os.WriteFile(filepath.Join(f.helper, "cgroup.procs"), []byte(fmt.Sprintf("%d\n0\n", os.Getpid())), 0644); e != nil {
				t.Fatal(e)
			}
		}},
		{"evidence-helper-not-in-unit", func(t *testing.T, f *unpinnedFixture) {
			f.evidence()
			if e := os.WriteFile(filepath.Join(f.helper, "cgroup.procs"), nil, 0644); e != nil {
				t.Fatal(e)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newUnpinnedFixture(t)
			c.setup(t, f)
			for _, drain := range []bool{false, true} {
				if e := f.run(drain); e == nil {
					t.Fatalf("drain=%v accepted", drain)
				}
			}
			if len(f.h.mutations) != 0 {
				t.Fatal("a refused recovery mutated the host", f.h.mutations)
			}
			if _, e := os.Lstat(f.cgPath); e != nil {
				t.Fatal("a refused recovery removed the cgroup", e)
			}
		})
	}
}

// TestN3HelperCgroupProcsRequiresSupervisorLeaf: the production seam reads
// only the delegated supervisor leaf, a constant path, and refuses a helper
// that is not a member of exactly that leaf instead of following
// /proc/self/cgroup elsewhere.
func TestN3HelperCgroupProcsRequiresSupervisorLeaf(t *testing.T) {
	member, e := cgroupRead("/proc/self/cgroup")
	if e != nil {
		t.Skip("no /proc/self/cgroup:", e)
	}
	if helperSupervisorMember(member) {
		t.Skip("the test runs inside the helper's supervisor leaf")
	}
	if _, e := (unpinnedKernel{}).withDefaults().helperCgroupProcs(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("outside the supervisor leaf: %v, want ErrRecoveryRequired", e)
	}
}

// TestN3HelperSupervisorMember: the membership rule on the exact text an
// installed helper reads (the test process cannot join the real leaf).
func TestN3HelperSupervisorMember(t *testing.T) {
	leaf := "0::/system.slice/agents-cloud-helper.service/supervisor"
	if !helperSupervisorMember(leaf+"\n") || !helperSupervisorMember(leaf) {
		t.Fatal("the installed helper's own membership refused")
	}
	for _, raw := range []string{
		"",
		"0::/\n",
		"0::/system.slice/agents-cloud-helper.service\n",
		leaf + "/x\n",
		leaf + "x\n",
		"0::/system.slice/other.service/supervisor\n",
		"1:name=systemd:/x\n" + leaf + "\n",
		leaf + "\n1:name=systemd:/x\n",
	} {
		if helperSupervisorMember(raw) {
			t.Fatalf("accepted %q", raw)
		}
	}
}

// TestN3UnpinnedKernelPIDReuseAndHelperChildren: liveness is decided by PID
// and start time together, so a reused PID neither keeps a dead helper alive
// nor stands in for it; the helper's own children in its unit are not
// orphans, and a really reparented process is.
func TestN3UnpinnedKernelPIDReuseAndHelperChildren(t *testing.T) {
	self, e := ownershipProcess(os.Getpid())
	if e != nil {
		t.Fatal(e)
	}
	// The dead writer's PID now names this live process, with another start.
	reused := ProcessIdentity{PID: self.PID, StartTicks: self.StartTicks + 1}
	claimOf := func(t *testing.T, f *unpinnedFixture, owner ProcessIdentity) {
		f.p.networkWorkspace = privatePoolWorkspace(t)
		c := f.claim
		c.Owner = helperPoolOwner(f.boot, owner)
		if e := writePool(f.p.networkWorkspace, ".intent.json", c); e != nil {
			t.Fatal(e)
		}
	}
	t.Run("kernel-intent-helper-pid-reused", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		f.a.Helper = reused
		claimOf(t, f, reused)
		if e := f.run(false); e != nil {
			t.Fatal("a reused PID kept the dead creating helper alive", e)
		}
	})
	t.Run("evidence-claim-writer-pid-reused", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		f.evidence()
		claimOf(t, f, reused)
		if e := f.run(false); e != nil {
			t.Fatal("a reused PID kept the dead claim writer alive", e)
		}
	})
	t.Run("evidence-own-child-in-unit", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		f.evidence()
		child := createInterruptSleeper(t)
		if e := os.WriteFile(filepath.Join(f.helper, "cgroup.procs"), []byte(fmt.Sprintf("%d\n%d\n", os.Getpid(), child.Process.Pid)), 0644); e != nil {
			t.Fatal(e)
		}
		if e := f.run(false); e != nil {
			t.Fatal("the helper's own child refused", e)
		}
	})
	t.Run("evidence-exited-pid-in-unit", func(t *testing.T) {
		// A listed process that exited before its stat was read is gone,
		// not an orphan. pid_max itself never names a process.
		raw, e := os.ReadFile("/proc/sys/kernel/pid_max")
		if e != nil {
			t.Skip("no pid_max:", e)
		}
		gone := strings.TrimSpace(string(raw))
		f := newUnpinnedFixture(t)
		f.evidence()
		if e := os.WriteFile(filepath.Join(f.helper, "cgroup.procs"), []byte(fmt.Sprintf("%d\n%s\n", os.Getpid(), gone)), 0644); e != nil {
			t.Fatal(e)
		}
		if e := f.run(false); e != nil {
			t.Fatal("an exited process refused", e)
		}
	})
	t.Run("evidence-reparented-orphan-in-unit", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		f.evidence()
		// The shell exits at once, so its background sleep is reparented
		// away from this process, like an orphan of a dead helper.
		out, e := exec.Command("/bin/sh", "-c", "sleep 60 </dev/null >/dev/null 2>&1 & echo $!").Output()
		if e != nil {
			t.Fatal(e)
		}
		orphan, e := strconv.Atoi(strings.TrimSpace(string(out)))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = syscall.Kill(orphan, syscall.SIGKILL) })
		if e := os.WriteFile(filepath.Join(f.helper, "cgroup.procs"), []byte(fmt.Sprintf("%d\n%d\n", os.Getpid(), orphan)), 0644); e != nil {
			t.Fatal(e)
		}
		for _, drain := range []bool{false, true} {
			if e := f.run(drain); e == nil {
				t.Fatalf("drain=%v accepted a reparented orphan", drain)
			}
		}
		if len(f.h.mutations) != 0 {
			t.Fatal("a refused recovery mutated the host", f.h.mutations)
		}
	})
}

// TestN3UnpinnedKernelRechecksBeforeEachRemoval: an identity that changes
// between the proof and a removal stops the drain at that removal.
func TestN3UnpinnedKernelRechecksBeforeEachRemoval(t *testing.T) {
	t.Run("veth", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		f.h.swapAt = 2 // observe reads the links twice
		if e := f.run(true); e == nil || len(f.h.mutations) != 0 {
			t.Fatal("veth removed after its index changed", e, f.h.mutations)
		}
	})
	t.Run("namespace", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		f.h.namespaceRefusesAt = 2 // observe verifies once
		if e := f.run(true); e == nil {
			t.Fatal("namespace removed after its verification failed")
		}
		for _, m := range f.h.mutations {
			if strings.HasPrefix(m, "ip netns delete") {
				t.Fatal("namespace deleted", f.h.mutations)
			}
		}
		if entry := f.entry(); entry.Released {
			t.Fatal("claim released before the window was empty")
		}
	})
	t.Run("namespace-substituted", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		calls := 0
		verify := f.k.namespace
		f.k.namespace = func(ctx context.Context, file *os.File, identity ObjectIdentity, name string) error {
			calls++
			if calls == 2 {
				// Replace the bound name with another inode before removal.
				if e := os.Remove(f.h.nsPath); e != nil {
					return e
				}
				if e := os.WriteFile(f.h.nsPath, []byte("other"), 0600); e != nil {
					return e
				}
				return nil
			}
			return verify(ctx, file, identity, name)
		}
		if e := f.run(true); e == nil {
			t.Fatal("substituted namespace accepted")
		}
		for _, m := range f.h.mutations {
			if strings.HasPrefix(m, "ip netns delete") {
				t.Fatal("substituted namespace deleted", f.h.mutations)
			}
		}
	})
	t.Run("cgroup-task-after-proof", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		removed := false
		f.k.cgroupRemove = func(string) error { removed = true; return nil }
		verify := f.k.namespace
		f.k.namespace = func(ctx context.Context, file *os.File, identity ObjectIdentity, name string) error {
			// After the proof, a task joins the cgroup.
			_ = os.WriteFile(filepath.Join(f.cgPath, "cgroup.procs"), []byte("1\n"), 0644)
			return verify(ctx, file, identity, name)
		}
		if e := f.run(true); e == nil || removed {
			t.Fatal("populated cgroup removed", e, removed)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if e := f.k.run(ctx, f.p, f.id, f.a, true); !errors.Is(e, context.Canceled) || len(f.h.mutations) != 0 {
			t.Fatal("cancelled drain ran", e, f.h.mutations)
		}
	})
	t.Run("invalid-id", func(t *testing.T) {
		f := newUnpinnedFixture(t)
		if e := f.k.run(context.Background(), f.p, "../"+f.id[3:], f.a, true); !errors.Is(e, ErrInvalid) {
			t.Fatal("invalid id", e)
		}
	})
}

// TestN3UnpinnedKernelIntentOnlyWindows: the partial windows a kill leaves
// along Setup drain to the same end.
func TestN3UnpinnedKernelIntentOnlyWindows(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(*testing.T, *unpinnedFixture)
		want  []string
	}{
		{"namespace-only", func(t *testing.T, f *unpinnedFixture) {
			f.p.networkWorkspace = privatePoolWorkspace(t)
			f.h.outer, f.h.table, f.h.nsLinks, f.h.nsTable = nil, 0, []string{"lo"}, false
		}, []string{"ip netns delete"}},
		{"claim-only", func(_ *testing.T, f *unpinnedFixture) {
			f.h.outer, f.h.table, f.h.nsLinks, f.h.nsTable = nil, 0, []string{"lo"}, false
		}, []string{"ip netns delete"}},
		{"peer-on-host", func(_ *testing.T, f *unpinnedFixture) {
			f.h.outer = nil
			f.h.inner = &poolLink{Name: "acpi" + f.id[:10], Index: 8}
			f.h.nsLinks, f.h.nsTable = []string{"lo"}, true
		}, []string{"ip link del acpi", "nft delete table", "ip netns delete"}},
		{"unaliased-veth", func(_ *testing.T, f *unpinnedFixture) {
			f.h.outer.Alias = ""
		}, []string{"ip link del acpo", "nft delete table", "ip netns delete"}},
		{"isolated", func(t *testing.T, f *unpinnedFixture) {
			f.p.PersistentNetworkMode = "isolated_no_nic"
			f.p.networkWorkspace = ""
			f.h.outer, f.h.table, f.h.nsLinks, f.h.nsTable = nil, 0, []string{"lo"}, false
		}, []string{"ip netns delete"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newUnpinnedFixture(t)
			c.setup(t, f)
			if e := f.run(true); e != nil {
				t.Fatal(e)
			}
			if len(f.h.mutations) != len(c.want) {
				t.Fatalf("mutations %v, want %v", f.h.mutations, c.want)
			}
			for i, w := range c.want {
				if !strings.HasPrefix(f.h.mutations[i], w) {
					t.Fatalf("mutations %v, want %v", f.h.mutations, c.want)
				}
			}
			if _, e := os.Lstat(f.cgPath); !os.IsNotExist(e) {
				t.Fatal("cgroup left", e)
			}
		})
	}
}

// TestN3DraftEvidenceMatchesTheWindow: the operator draft of LNX-18 (b)
// records exactly the identities observe later requires, changes nothing,
// and is not a valid record until the reviewer attests and signs it.
func TestN3DraftEvidenceMatchesTheWindow(t *testing.T) {
	f := newUnpinnedFixture(t)
	command := strings.Repeat("3", 64)
	host, e := n3Hostname()
	if e != nil {
		t.Fatal(e)
	}
	v, e := f.k.draft(context.Background(), f.id, command)
	if e != nil || len(f.h.mutations) != 0 {
		t.Fatal("draft", e, f.h.mutations)
	}
	if v.Namespace == nil || *v.Namespace != f.nsID || v.Cgroup == nil || *v.Cgroup != f.cgID || v.HostLinkIndex != 7 || v.HostTableHandle != 5 || v.BootID != f.boot || v.Hostname != host || v.OperationID != f.id || v.CommandSHA256 != command {
		t.Fatalf("draft does not match the window: %+v", v)
	}
	request := RecoveryRequest{OperationID: f.id, CommandSHA256: command, RecoveryID: strings.Repeat("e", 32)}
	if v.validFor(request, host, f.boot) {
		t.Fatal("an unreviewed draft is a valid record")
	}
	v.NoForeignObjects, v.Reviewer, v.Ticket = true, "reviewer", "TICKET-1"
	if !v.validFor(request, host, f.boot) {
		t.Fatal("a completed draft is not a valid record")
	}
	f.a = unpinnedAttribution{Kind: AttributionOperatorEvidence, SHA256: strings.Repeat("2", 64), BootID: f.boot, Evidence: &v}
	if e = f.run(true); e != nil {
		t.Fatal("drain under the completed draft", e)
	}
	// Absent objects are omitted.
	if v, e = f.k.draft(context.Background(), f.id, command); e != nil || v.Namespace != nil || v.Cgroup != nil || v.HostLinkIndex != 0 || v.HostTableHandle != 0 {
		t.Fatalf("draft of an empty window: %+v %v", v, e)
	}
	if _, e = f.k.draft(context.Background(), "bad", command); !errors.Is(e, ErrInvalid) {
		t.Fatal("invalid operation accepted", e)
	}
}
