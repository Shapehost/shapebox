//go:build linux

package hostruntime

// LNX-01 create family for the M5-05 process-death, power-loss and I/O-fault
// matrices (durable_transfer_*_linux_test.go). The create path cannot run in
// an unprivileged container: it needs XFS, delegated cgroups, network
// namespaces, the jailer and Firecracker. createInterruptRun therefore drives
// every durable step of a create in production order with the production
// journal writers (writeExclusive, writePersistentPrepared,
// writePersistentLaunched, syncDir) and fakes only the kernel side: the
// network namespace, the pool claim, the host veth and nft table, the TAP
// device and the cgroup are files below a fake kernel root, and a sleeping
// process stands in for the VMM. Each kernel step is reported through the
// durable seam (Kind "kernel"), so the matrices kill or fail there too.
// TestCreateInterruptDriverMirrorsProductionOrder pins the order against the
// production source.
//
// After a kill or a failure at any step, createInterrupt.restart runs restart
// recovery the way an operator and the control plane would: a create with no
// committed intent is retried and must complete; any other interrupted create
// goes through the explicit operator recovery (recoverStoppedWith, with fake
// kernel proofs), which must refuse while a recorded VMM is alive, and then
// an ordinary deletion. The outcome must be either a fully created machine or
// every resource gone: the fake kernel objects, the retained disks, the jail,
// the helper capacity reservation, with only terminal helper records left.
// Refusals are allowed only in the two windows documented in
// docs/lnx-01-interrupted-create.md, which need a human decision.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type createInterruptInput struct {
	Base    string     `json:"base"`
	Kernel  string     `json:"kernel"`
	Profile Profile    `json:"profile"`
	Entry   fleetEntry `json:"entry"`
	// VMM is the stand-in VMM process; Helper, when set, the stand-in for
	// the preparing helper (in-process runs). A death child records itself.
	VMM    int `json:"vmm"`
	Helper int `json:"helper,omitempty"`
}

var createInterruptLimits = FleetLimits{UIDBase: 61001, GIDBase: 61001, VCPUs: 1, MemoryMiB: 8192, DiskMiB: 65536}

// createInterruptSteps is the production order of the fake kernel steps.
var createInterruptSteps = []string{"netns-add", "network-claim", "host-table", "veth", "tap", "cgroup-create", "spawn"}

func (in createInterruptInput) open() (*PersistentFleet, *PersistentManager) {
	f := &PersistentFleet{ctx: context.Background(), p: in.Profile, dir: filepath.Join(in.Base, "fleet"), limits: createInterruptLimits, managers: map[string]*PersistentManager{}}
	m := &PersistentManager{ctx: context.Background(), p: f.ownerProfile(in.Entry)}
	f.managers[in.Entry.Owner] = m
	return f, m
}
func (in createInterruptInput) restricted() bool {
	return in.Entry.NetworkMode == "restricted_ipv4_egress"
}

type createKernel string

func (k createKernel) netns(id string) string {
	return filepath.Join(string(k), "netns", "ac-persistent-"+id)
}
func (k createKernel) cgroup(id string) string { return filepath.Join(string(k), "cgroup", id) }
func (k createKernel) claim(id string) string {
	return filepath.Join(string(k), "pool", id+".active.json")
}
func (k createKernel) released(id string) string {
	return filepath.Join(string(k), "pool", id+".released.json")
}
func (k createKernel) tap(id string) string {
	return filepath.Join(string(k), "netns-links", id, "tap0")
}
func (k createKernel) veth(id string) string  { return filepath.Join(string(k), "host", "acpo"+id[:10]) }
func (k createKernel) table(id string) string { return filepath.Join(string(k), "host", "nft-"+id) }

// objects lists every live kernel object of id that exists.
func (k createKernel) objects(id string) []string {
	var out []string
	for _, path := range []string{k.netns(id), k.cgroup(id), k.claim(id), k.tap(id), k.veth(id), k.table(id)} {
		if _, e := os.Lstat(path); e == nil {
			out = append(out, strings.TrimPrefix(path, string(k)+"/"))
		}
	}
	return out
}

// procs lists the live PIDs the fake cgroup holds: like the kernel's
// cgroup.procs, a dead task is no longer a member.
func (k createKernel) procs(id string) []int {
	raw, _ := os.ReadFile(filepath.Join(k.cgroup(id), "cgroup.procs"))
	var out []int
	for _, field := range strings.Fields(string(raw)) {
		pid, e := strconv.Atoi(field)
		if e != nil {
			continue
		}
		if _, e = os.Stat("/proc/" + field); e == nil {
			out = append(out, pid)
		}
	}
	return out
}

func createObject(path string) (ObjectIdentity, error) {
	var st unix.Stat_t
	if e := unix.Lstat(path, &st); e != nil {
		return ObjectIdentity{}, e
	}
	return ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}, nil
}

// kernelStep reports a kernel side effect through the durable seam, so the
// matrices kill or fail before it like before any journal operation.
func kernelStep(label string, run func() error) error {
	return durableNamespace("kernel", "kernel:"+label, run)
}

// createCopy is copyPinned/reflinkPinned: the copy's data is fsynced (the
// fsync is reported through the seam so the power-loss model sees it).
func createCopy(path string, data []byte, mode os.FileMode, uid, gid int) error {
	if e := createWrite(path, data, mode, uid, gid); e != nil {
		return e
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return durableSyncFile(f, "copy:"+filepath.Base(path))
}

func createWrite(path string, data []byte, mode os.FileMode, uid, gid int) error {
	if e := os.WriteFile(path, data, mode); e != nil {
		return e
	}
	if e := os.Chown(path, uid, gid); e != nil {
		return e
	}
	return os.Chmod(path, mode)
}

// createInterruptRun is one create attempt in production order. A failure
// returns at once without in-process cleanup: the matrices model a failure
// followed by a helper restart. Success returns the held owner lock (the live
// owner keeps it, persistent.go Start).
func createInterruptRun(in createInterruptInput) (PersistentStatus, *os.File, error) {
	var zero PersistentStatus
	f, m := in.open()
	p := m.p
	k := createKernel(in.Kernel)
	id, hash := in.Entry.OperationID, in.Entry.CommandSHA256
	// fleet.go StartProfile: the immutable route is published once.
	if _, e := os.Lstat(filepath.Join(f.dir, id+".json")); os.IsNotExist(e) {
		if e = writeExclusive(f.dir, id+".json", in.Entry); e != nil {
			return zero, nil, e
		}
	} else if e != nil {
		return zero, nil, e
	}
	// fleet.go manager: the owner workspace.
	if e := os.Mkdir(p.Workspace, 0700); e != nil && !os.IsExist(e) {
		return zero, nil, e
	}
	if e := syncDir(f.dir); e != nil {
		return zero, nil, e
	}
	// persistent.go Start: owner lock, history, retained disks.
	lock, e := persistentProfileLock(p)
	if e != nil {
		return zero, nil, e
	}
	status, e := createInterruptStart(in, m, lock, k, id, hash)
	if e != nil {
		lock.Close()
		return zero, nil, e
	}
	return status, lock, nil
}

func createInterruptStart(in createInterruptInput, m *PersistentManager, lock *os.File, k createKernel, id, hash string) (PersistentStatus, error) {
	var zero PersistentStatus
	p := m.p
	// SEC-90 slice 5b: the lifecycle journal below the locked workspace.
	root, e := pinPersistentWorkspace(lock, p.Workspace)
	if e != nil {
		return zero, e
	}
	defer root.Close()
	journal, e := openPersistentJournalIfExists(root, persistentJournalName)
	if e != nil {
		return zero, e
	}
	defer func() { journal.Close() }()
	history, e := m.historyAt(journal, "")
	if e != nil {
		return zero, e
	}
	if old, ok := history[id]; ok {
		return old, nil
	}
	if e = m.checkRetained(history); e != nil {
		return zero, e
	}
	dir, e := ensurePersistentJournal(root, persistentJournalName, journal)
	if e != nil {
		return zero, e
	}
	journal = dir
	if e = syncJournalDir(root); e != nil {
		return zero, e
	}
	status := PersistentStatus{CommandSHA256: hash, NetworkMode: persistentNetworkMode(p), RuntimeProfile: cloneRuntimeProfile(p.RuntimeProfile), RuntimeProfileSHA256: p.RuntimeProfileSHA256, Version: 1, Scope: "persistent_linux_runtime", OperationID: id, ProfileSHA256: profileHash(p), State: "starting", StartedAt: time.Now().UTC()}
	if e = writeExclusiveAt(dir, id+".intent.json", status); e != nil {
		return status, e
	}
	// persistent_linux.go startPersistentSessionGuardedBoot.
	work := filepath.Join(p.Workspace, "persistent-disks", id)
	if e = os.Mkdir(filepath.Dir(work), 0700); e != nil && !os.IsExist(e) {
		return status, e
	}
	if e = os.Mkdir(work, 0700); e != nil {
		return status, e
	}
	for _, name := range []string{"firecracker", "jailer"} {
		if e = createCopy(filepath.Join(work, name), []byte(name+" pinned binary"), 0555, 0, 0); e != nil {
			return status, e
		}
	}
	jail := filepath.Join(work, "jails", "firecracker", id, "root")
	if e = os.MkdirAll(jail, 0700); e != nil {
		return status, e
	}
	if e = createCopy(filepath.Join(jail, "vmlinux"), []byte("kernel"), 0600, int(p.UID), int(p.GID)); e != nil {
		return status, e
	}
	for _, name := range []string{"root.ext4", "data.ext4"} {
		// reflinkPinned ends with a directory barrier.
		if e = createCopy(filepath.Join(jail, name), []byte(name+" reflinked image"), 0600, int(p.UID), int(p.GID)); e != nil {
			return status, e
		}
		if e = syncDir(jail); e != nil {
			return status, e
		}
	}
	for d := jail; ; d = filepath.Dir(d) {
		if e = syncDir(d); e != nil {
			return status, e
		}
		if d == p.Workspace {
			break
		}
	}
	// persistent_linux.go recordCreateKernelIntent (N3, LNX-18 (a)).
	if n3Rules.PinBeforeKernel {
		kernel, e := createInterruptKernelIntent(in, p, id, hash, work)
		if e != nil {
			return status, e
		}
		if e = writeCreateKernelIntent(p.Workspace, kernel); e != nil {
			return status, e
		}
	}
	if e = kernelStep("netns-add", func() error { return createWrite(k.netns(id), []byte("netns"), 0600, 0, 0) }); e != nil {
		return status, e
	}
	var claim []byte
	if in.restricted() {
		// The pool claim names its writer (poolOwner), the creating helper.
		owner, e := createInterruptHelperOwner(in)
		if e != nil {
			return status, e
		}
		claim = []byte(`{"version":1,"id":"` + id + `","namespace":"ac-persistent-` + id + `","owner":"` + owner + `"}`)
		for _, s := range []struct {
			label, path string
			data        []byte
		}{{"network-claim", k.claim(id), claim}, {"host-table", k.table(id), []byte("table")}, {"veth", k.veth(id), []byte("veth")}, {"tap", k.tap(id), []byte("tap")}} {
			s := s
			if e = kernelStep(s.label, func() error {
				if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
					return err
				}
				return createWrite(s.path, s.data, 0600, 0, 0)
			}); e != nil {
				return status, e
			}
		}
	}
	if e = kernelStep("cgroup-create", func() error {
		if err := os.Mkdir(k.cgroup(id), 0755); err != nil {
			return err
		}
		return createWrite(filepath.Join(k.cgroup(id), "cgroup.procs"), nil, 0644, 0, 0)
	}); e != nil {
		return status, e
	}
	prepared, e := createInterruptPrepared(in, p, k, id, hash, work, jail, claim)
	if e != nil {
		return status, e
	}
	if e = writePersistentPrepared(p.Workspace, prepared); e != nil {
		return status, e
	}
	// The jailer is spawned into the cgroup and places the executable in
	// the chroot.
	if e = kernelStep("spawn", func() error {
		if err := createWrite(filepath.Join(jail, "firecracker"), []byte("firecracker in chroot"), 0500, 0, 0); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(k.cgroup(id), "cgroup.procs"), []byte(strconv.Itoa(in.VMM)+"\n"), 0644)
	}); e != nil {
		return status, e
	}
	process, e := ownershipProcess(in.VMM)
	if e != nil {
		return status, e
	}
	executable, e := createObject(filepath.Join(jail, "firecracker"))
	if e != nil {
		return status, e
	}
	h, e := prepared.SHA256()
	if e != nil {
		return status, e
	}
	launched := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: h, OperationID: id, Process: process, Executable: executable, LaunchedAt: time.Now().UTC()}
	if e = writePersistentLaunched(p.Workspace, prepared, launched); e != nil {
		return status, e
	}
	// Machine configuration, boot and probes write nothing durable.
	running := status
	running.State = "running"
	running.GuestBootID = "01234567-89ab-cdef-0123-456789abcdef"
	running.Evidence = Evidence{GuestReady: true, BlockProbeVerified: true, VMState: "Running", GuestBootID: running.GuestBootID, RuntimeUID: p.UID, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: runtimeCgroupLimits(p.RuntimeShape())}
	if in.restricted() {
		running.Evidence.Network = &NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "mac_spoof_ipv4_drops": 1, "ipv6_drops": 1, "inter_vm_drops": 1}}
	}
	if !running.ValidObservation() {
		return status, errors.New("fixture running status invalid")
	}
	if e = writeExclusiveAt(dir, id+".started.json", running); e != nil {
		return running, e
	}
	return running, nil
}

// createInterruptHelper is the creating helper: the stand-in, or this
// process for a death child.
func createInterruptHelper(in createInterruptInput) (ProcessIdentity, string, error) {
	helper := in.Helper
	if helper == 0 {
		helper = os.Getpid()
	}
	identity, e := ownershipProcess(helper)
	if e != nil {
		return identity, "", e
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return identity, "", e
	}
	return identity, strings.TrimSpace(string(boot)), nil
}

func createInterruptHelperOwner(in createInterruptInput) (string, error) {
	helper, boot, e := createInterruptHelper(in)
	if e != nil {
		return "", e
	}
	return helperPoolOwner(boot, helper), nil
}

func createInterruptKernelIntent(in createInterruptInput, p Profile, id, hash, work string) (CreateKernelIntent, error) {
	helper, boot, e := createInterruptHelper(in)
	if e != nil {
		return CreateKernelIntent{}, e
	}
	identity, e := createObject(work)
	if e != nil {
		return CreateKernelIntent{}, e
	}
	return CreateKernelIntent{Version: 1, Scope: "persistent_linux_kernel_intent", OperationID: id, CommandSHA256: hash, ProfileSHA256: profileHash(p), NetworkMode: persistentNetworkMode(p), BootID: boot, Helper: helper, Work: identity, IntendedAtUTC: time.Now().UTC()}, nil
}

func createInterruptPrepared(in createInterruptInput, p Profile, k createKernel, id, hash, work, jail string, claim []byte) (PersistentOwnership, error) {
	r := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: id, CommandSHA256: hash, ProfileSHA256: profileHash(p), RuntimeProfileSHA256: p.RuntimeShape().SHA256(), NetworkMode: persistentNetworkMode(p), RuntimeUID: p.UID, RuntimeGID: p.GID, PreparedAtUTC: time.Now().UTC()}
	if claim != nil {
		sum := sha256.Sum256(claim)
		r.NetworkClaimSHA256 = hex.EncodeToString(sum[:])
	}
	helper := in.Helper
	if helper == 0 {
		helper = os.Getpid()
	}
	var e error
	if r.Helper, e = ownershipProcess(helper); e != nil {
		return r, e
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return r, e
	}
	r.BootID = strings.TrimSpace(string(boot))
	for _, item := range []struct {
		path   string
		target *ObjectIdentity
	}{{work, &r.Work}, {jail, &r.Jail}, {filepath.Join(jail, "root.ext4"), &r.RootDisk}, {filepath.Join(jail, "data.ext4"), &r.DataDisk}, {k.cgroup(id), &r.Cgroup}, {k.netns(id), &r.Namespace}} {
		if *item.target, e = createObject(item.path); e != nil {
			return r, e
		}
	}
	for _, item := range []struct {
		name   string
		target *int64
	}{{"root.ext4", &r.RootSize}, {"data.ext4", &r.DataSize}} {
		st, e := os.Stat(filepath.Join(jail, item.name))
		if e != nil {
			return r, e
		}
		*item.target = st.Size()
	}
	return r, nil
}

// ---- fake kernel proofs (the production proofs are persistent_recovery_linux.go) ----

func (k createKernel) proofs() (persistentRecoveryProof, persistentRecoveryProof, *interruptedStartProofs) {
	interrupted := &interruptedStartProofs{
		absent: func(ctx context.Context, p Profile, id string) error {
			if len(k.objects(id)) != 0 {
				return ErrRecoveryRequired
			}
			if _, e := os.Lstat(k.released(id)); !os.IsNotExist(e) {
				return ErrRecoveryRequired
			}
			return nil
		},
		validate: k.validate,
		unpinned: k.unpinned,
		cleanup: func(ctx context.Context, p Profile, prepared PersistentOwnership, launched *LaunchedOwnership) error {
			if e := k.validate(ctx, p, prepared, launched); e != nil {
				return e
			}
			id := prepared.OperationID
			for _, path := range []string{k.tap(id), k.veth(id), k.table(id), k.netns(id), filepath.Join(k.cgroup(id), "cgroup.procs")} {
				if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
					return e
				}
			}
			for _, path := range []string{filepath.Dir(k.tap(id)), k.cgroup(id)} {
				if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
					return e
				}
			}
			if _, e := os.Lstat(k.claim(id)); e == nil {
				if e = os.Rename(k.claim(id), k.released(id)); e != nil {
					return e
				}
			}
			if left := k.objects(id); len(left) != 0 {
				return fmt.Errorf("%w: kernel objects remain %v", ErrRecoveryRequired, left)
			}
			return nil
		},
	}
	validate := func(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
		return interrupted.validate(ctx, p, prepared, &launched)
	}
	cleanup := func(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
		return interrupted.cleanup(ctx, p, prepared, &launched)
	}
	return validate, cleanup, interrupted
}

// unpinned mirrors unpinnedKernel.run (persistent_recovery_unpinned_linux.go)
// on the fake kernel: the same boot; under (a) a dead creating helper and a
// claim written by it, under (b) a claim whose writer is no live process and
// the evidence's recorded identities; no task in the cgroup; no host network
// object without a claim. drain removes each object through the durable seam
// (so the matrices kill between removals), then releases the claim.
func (k createKernel) unpinned(ctx context.Context, p Profile, id string, a unpinnedAttribution, drain bool) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	boot, e := n3BootID()
	if e != nil || boot != a.BootID {
		return ErrRecoveryRequired
	}
	switch a.Kind {
	case AttributionKernelIntent:
		if e = recoveryDead(a.Helper); e != nil {
			return e
		}
	case AttributionOperatorEvidence:
		if a.Evidence == nil {
			return ErrRecoveryRequired
		}
	default:
		return ErrRecoveryRequired
	}
	claim, e := os.ReadFile(k.claim(id))
	if e == nil {
		var c struct{ Owner string }
		if json.Unmarshal(claim, &c) != nil {
			return ErrRecoveryRequired
		}
		switch a.Kind {
		case AttributionKernelIntent:
			if c.Owner != helperPoolOwner(a.BootID, a.Helper) {
				return ErrRecoveryRequired
			}
		case AttributionOperatorEvidence:
			if live, e := (unpinnedKernel{}).withDefaults().poolOwnerLive(ctx, boot, c.Owner); e != nil || live {
				return ErrRecoveryRequired
			}
		}
	} else if !os.IsNotExist(e) {
		return e
	} else {
		for _, path := range []string{k.tap(id), k.veth(id), k.table(id)} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				return ErrRecoveryRequired
			}
		}
	}
	if len(k.procs(id)) != 0 {
		return ErrRecoveryRequired
	}
	if v := a.Evidence; v != nil {
		for _, item := range []struct {
			path   string
			expect *ObjectIdentity
		}{{k.netns(id), v.Namespace}, {k.cgroup(id), v.Cgroup}} {
			got, e := createObject(item.path)
			if os.IsNotExist(e) {
				// Approved and since removed (a replay after a partial drain).
				continue
			}
			if e != nil || item.expect == nil || *item.expect != got {
				return ErrRecoveryRequired
			}
		}
	}
	if !drain {
		return nil
	}
	for _, step := range []struct {
		label string
		paths []string
	}{{"unpinned-veth", []string{k.veth(id)}}, {"unpinned-host-table", []string{k.table(id)}}, {"unpinned-netns", []string{k.tap(id), filepath.Dir(k.tap(id)), k.netns(id)}}, {"unpinned-cgroup", []string{filepath.Join(k.cgroup(id), "cgroup.procs"), k.cgroup(id)}}} {
		present := false
		for _, path := range step.paths {
			if _, e := os.Lstat(path); e == nil {
				present = true
			}
		}
		if !present {
			continue
		}
		paths := step.paths
		if e := kernelStep(step.label, func() error {
			for _, path := range paths {
				if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
					return e
				}
			}
			return nil
		}); e != nil {
			return e
		}
	}
	if left := k.objects(id); len(left) != 0 && !(len(left) == 1 && left[0] == strings.TrimPrefix(k.claim(id), string(k)+"/")) {
		return fmt.Errorf("%w: kernel objects remain %v", ErrRecoveryRequired, left)
	}
	if _, e := os.Lstat(k.claim(id)); e == nil {
		return kernelStep("unpinned-release", func() error { return os.Rename(k.claim(id), k.released(id)) })
	}
	return nil
}

// validate mirrors inspectRecoveryResourcesLocation: a dead preparing helper
// and launched process, the same boot, pinned objects or their absence, and
// no live task in the cgroup.
func (k createKernel) validate(ctx context.Context, p Profile, prepared PersistentOwnership, launched *LaunchedOwnership) error {
	if e := recoveryDead(prepared.Helper); e != nil {
		return e
	}
	if launched != nil {
		if e := recoveryDead(launched.Process); e != nil {
			return e
		}
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || strings.TrimSpace(string(boot)) != prepared.BootID {
		return ErrRecoveryRequired
	}
	id := prepared.OperationID
	for _, item := range []struct {
		path     string
		identity ObjectIdentity
	}{{k.cgroup(id), prepared.Cgroup}, {k.netns(id), prepared.Namespace}} {
		if got, e := createObject(item.path); e == nil && got != item.identity {
			return ErrRecoveryRequired
		} else if e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	if len(k.procs(id)) != 0 {
		return ErrRecoveryRequired
	}
	if prepared.NetworkMode == "restricted_ipv4_egress" {
		raw, e := os.ReadFile(k.claim(id))
		if os.IsNotExist(e) {
			if _, e = os.Lstat(k.released(id)); e != nil {
				return ErrRecoveryRequired
			}
			raw, e = os.ReadFile(k.released(id))
		}
		if e != nil {
			return e
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != prepared.NetworkClaimSHA256 {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// ---- fixture ----

type createInterrupt struct {
	t       testing.TB
	in      createInterruptInput
	vmm     *exec.Cmd
	helper  *exec.Cmd
	lock    *os.File
	live    bool
	refused map[string]int
	extra   *[]string
	direct  bool
	// N3: evidence writes an operator evidence record (LNX-18 (b)) of the
	// observed window before recovery; attributed counts receipts by their
	// attribution, discarded the LNX-19 discards.
	evidence   bool
	attributed map[string]int
	discarded  int
}

// writeEvidence is the reviewer's record (LNX-18 (b)) of the window as it
// stands: this host and boot, and the live identities of the namespace and
// the cgroup.
func (x *createInterrupt) writeEvidence() error {
	id := x.in.Entry.OperationID
	k := createKernel(x.in.Kernel)
	boot, e := n3BootID()
	if e != nil {
		return e
	}
	host, e := n3Hostname()
	if e != nil {
		return e
	}
	v := UnpinnedCreateEvidence{Version: 1, Scope: "lnx18_unpinned_create_evidence", OperationID: id, CommandSHA256: x.in.Entry.CommandSHA256, Hostname: host, BootID: boot, NoForeignObjects: true, Reviewer: "reviewer@example.invalid", Ticket: "LNX-18-T1"}
	if got, e := createObject(k.netns(id)); e == nil {
		v.Namespace = &got
	}
	if got, e := createObject(k.cgroup(id)); e == nil {
		v.Cgroup = &got
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	// One reviewed record per window: a replay after a partial removal uses
	// the record the recovery intent bound.
	path := filepath.Join(unpinnedEvidenceDir, id+".json")
	if _, e = os.Lstat(path); e == nil {
		return nil
	}
	return os.WriteFile(path, raw, 0600)
}

func createInterruptSleeper(t testing.TB) *exec.Cmd {
	c := exec.Command("sleep", "3600")
	if e := c.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { createInterruptStop(c) })
	return c
}
func createInterruptStop(c *exec.Cmd) {
	if c != nil && c.ProcessState == nil {
		_ = c.Process.Kill()
		_ = c.Wait()
	}
}

func newCreateInterrupt(t *testing.T, restricted, helperStandIn bool) *createInterrupt {
	t.Helper()
	requireRoot(t, "root-owned ownership and recovery journals")
	base, kernel, artifacts := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{base, kernel} {
		if e := os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, d := range []string{filepath.Join(base, "fleet"), filepath.Join(kernel, "netns"), filepath.Join(kernel, "cgroup"), filepath.Join(kernel, "pool"), filepath.Join(kernel, "netns-links"), filepath.Join(kernel, "host")} {
		if e := os.Mkdir(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	artifact := func(name string) Artifact {
		path := filepath.Join(artifacts, name)
		data := []byte(name + " artifact")
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
		sum := sha256.Sum256(data)
		return Artifact{Path: path, SHA256: hex.EncodeToString(sum[:])}
	}
	p := Profile{Version: 1, Workspace: base, UID: 61001, GID: 61001, RestrictedNetwork: restricted, Firecracker: artifact("firecracker"), Jailer: artifact("jailer"), Kernel: artifact("vmlinux"), RootFS: artifact("rootfs"), DataDisk: artifact("data")}
	id := strings.Repeat("c", 32)
	mode := "isolated_no_nic"
	if restricted {
		mode = "restricted_ipv4_egress"
	}
	v := fleetEntry{Version: 1, Owner: id, OperationID: id, CommandSHA256: strings.Repeat("d", 64), NetworkMode: mode, ProfileSHA256: profileHash(p), RuntimeUID: 61001, RuntimeGID: 61001}
	x := &createInterrupt{t: t, in: createInterruptInput{Base: base, Kernel: kernel, Profile: p, Entry: v}, refused: map[string]int{}, attributed: map[string]int{}}
	x.vmm = createInterruptSleeper(t)
	x.in.VMM = x.vmm.Process.Pid
	if helperStandIn {
		x.helper = createInterruptSleeper(t)
		x.in.Helper = x.helper.Process.Pid
	}
	t.Cleanup(func() {
		if x.lock != nil {
			x.lock.Close()
		}
	})
	evidence := t.TempDir()
	if e := os.Chmod(evidence, 0700); e != nil {
		t.Fatal(e)
	}
	saved := unpinnedEvidenceDir
	unpinnedEvidenceDir = evidence
	t.Cleanup(func() { unpinnedEvidenceDir = saved })
	return x
}

func (x *createInterrupt) violation(format string, args ...any) {
	*x.extra = append(*x.extra, fmt.Sprintf(format, args...))
	// The process-death matrix does not read hjFixture.extra.
	if x.direct {
		x.t.Errorf(format, args...)
	}
}

func (x *createInterrupt) digestLive() (string, bool) {
	_, m := x.in.open()
	raw, e := readJournalMode(filepath.Join(m.p.Workspace, "persistent", x.in.Entry.OperationID+".started.json"), false)
	var s PersistentStatus
	if e != nil || decode(raw, &s) != nil {
		return "", false
	}
	return snapshotHash(s), true
}

func (x *createInterrupt) lookup() (string, bool, error) {
	if x.live {
		d, ok := x.digestLive()
		return d, ok, nil
	}
	_, m := x.in.open()
	s, e := m.Inspect(context.Background(), x.in.Entry.OperationID)
	if errors.Is(e, ErrNotFound) {
		return "", false, nil
	}
	if e != nil {
		return "", false, e
	}
	if s.State != "stopped" {
		return "", false, nil
	}
	return snapshotHash(s), true, nil
}

func (x *createInterrupt) attempt(first bool) (string, error) {
	if first {
		s, lock, e := createInterruptRun(x.in)
		if e != nil {
			return "", e
		}
		x.lock, x.live = lock, true
		return snapshotHash(s), nil
	}
	return x.restart()
}

// window names the documented refusal window of the state left, or "".
// Under N3 (interrupted_create_n3.go) the poisoned start intent (LNX-19) and
// the unpinned kernel objects (LNX-18) converge; a refusal there is a
// violation unless the rule is off.
func (x *createInterrupt) window(m *PersistentManager) string {
	id := x.in.Entry.OperationID
	for _, path := range []string{filepath.Join(x.in.Base, "fleet", id+".json"), filepath.Join(m.p.Workspace, "persistent", id+".started.json")} {
		if st, e := os.Lstat(path); e == nil && st.Size() == 0 {
			return "poisoned-lifecycle-record"
		}
	}
	if st, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent", id+".intent.json")); e == nil && st.Size() == 0 {
		if n3Rules.DiscardEmptyStartIntent {
			return ""
		}
		return "poisoned-start-intent"
	}
	committed := false
	if st, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent-ownership", id+".prepared.json")); e == nil && st.Size() > 0 {
		committed = true
	}
	if !committed && len(createKernel(x.in.Kernel).objects(id)) != 0 {
		if st, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent-ownership", id+createKernelIntentSuffix)); e == nil && st.Size() > 0 && n3Rules.PinBeforeKernel {
			return ""
		}
		if x.evidence {
			return ""
		}
		return "unpinned-kernel-objects"
	}
	return ""
}

// restart is a helper restart followed by restart recovery.
func (x *createInterrupt) restart() (string, error) {
	ctx := context.Background()
	if x.lock != nil {
		x.lock.Close()
		x.lock = nil
	}
	x.live = false
	createInterruptStop(x.helper)
	id, hash := x.in.Entry.OperationID, x.in.Entry.CommandSHA256
	k := createKernel(x.in.Kernel)
	f, m := x.in.open()
	// A fleet lookup reads the routes (with their directory barrier), then
	// opens the owner manager of a published route, creating its workspace
	// (fleet.go entries, manager).
	entries, e := f.entries()
	if e != nil {
		if w := x.window(m); w != "" {
			x.refused[w]++
			return "", ErrRecoveryRequired
		}
		x.violation("route entries after interrupted create: %v", e)
		return "", e
	}
	_, routed := entries[id]
	var s PersistentStatus
	err := ErrNotFound
	if routed {
		if e = os.Mkdir(m.p.Workspace, 0700); e != nil && !os.IsExist(e) {
			return "", e
		}
		if e = syncDir(f.dir); e != nil {
			return "", e
		}
		s, err = m.Inspect(ctx, id)
	}
	switch {
	case errors.Is(err, ErrNotFound):
		// No committed start intent: the owner must stay admissible with its
		// route reserved, and the control plane's retry completes the create.
		want := int64(0)
		if routed {
			want = 1
		}
		if active, retained, e := f.usage(entries); e != nil || active != want || retained != want {
			x.violation("create without intent: active=%d retained=%d err=%v, want %d reserved", active, retained, e, want)
		}
		if x.helper != nil {
			// The retry runs in the restarted helper.
			x.helper = createInterruptSleeper(x.t)
			x.in.Helper = x.helper.Process.Pid
		}
		status, lock, e := createInterruptRun(x.in)
		if e != nil {
			x.violation("retry of a create without intent failed: %v", e)
			return "", e
		}
		x.lock, x.live = lock, true
		return snapshotHash(status), nil
	case err == nil:
	default:
		if _, _, e := f.usage(entries); e == nil {
			x.violation("an unrecovered interrupted create left helper admission open")
		}
		validate, cleanup, interrupted := k.proofs()
		r := RecoveryRequest{OperationID: id, CommandSHA256: hash, RecoveryID: strings.Repeat("e", 32)}
		recorded := false
		for _, pid := range k.procs(id) {
			recorded = recorded || pid == x.in.VMM
		}
		if x.evidence && n3Rules.OperatorEvidence {
			if e := x.writeEvidence(); e != nil {
				x.violation("evidence record: %v", e)
				return "", e
			}
		}
		receipt, e := m.recoverStoppedWith(ctx, r, validate, cleanup, interrupted)
		if errors.Is(e, ErrStartIntentDiscarded) {
			// LNX-19: back to "route without intent"; the retry completes.
			x.discarded++
			if active, retained, e := f.usage(entries); e != nil || active != 1 || retained != 1 {
				x.violation("discarded start intent: active=%d retained=%d err=%v, want 1 reserved", active, retained, e)
			}
			if x.helper != nil {
				// The retry runs in the restarted helper.
				x.helper = createInterruptSleeper(x.t)
				x.in.Helper = x.helper.Process.Pid
			}
			status, lock, e := createInterruptRun(x.in)
			if e != nil {
				x.violation("retry after a discarded start intent failed: %v", e)
				return "", e
			}
			x.lock, x.live = lock, true
			return snapshotHash(status), nil
		}
		if recorded {
			if e == nil {
				x.violation("recovery retired a create whose VMM is alive")
			}
			// Recovery never signals; the operator stops the VMM.
			createInterruptStop(x.vmm)
			receipt, e = m.recoverStoppedWith(ctx, r, validate, cleanup, interrupted)
		}
		if e != nil {
			w := x.window(m)
			if w == "" {
				x.violation("restart recovery refused outside the documented windows: %v", e)
			}
			x.refused[w]++
			return "", e
		}
		if !receipt.Valid() {
			x.violation("invalid recovery receipt")
		}
		if receipt.Attribution != "" {
			x.attributed[receipt.Attribution]++
		}
		s = receipt.Status
	}
	// Terminal: the never-started (or recovered) stopped status the control
	// plane accepts (observations.go: compute released, disks held).
	if s.State != "stopped" || !s.ValidObservation() || s.OperationID != id || s.CommandSHA256 != hash {
		x.violation("terminal status not a valid stopped observation")
	}
	if active, retained, e := f.usage(entries); e != nil || active != 0 || retained != 1 {
		x.violation("recovered create: active=%d retained=%d err=%v (want compute released, disk held)", active, retained, e)
	}
	if _, e = m.Delete(ctx, id, hash, strings.Repeat("f", 32)); e != nil {
		x.violation("ordinary deletion after recovery failed: %v", e)
		return "", e
	}
	x.requireGone(f, m)
	return snapshotHash(s), nil
}

// requireGone: every resource of the interrupted create is gone and only
// terminal helper records remain.
func (x *createInterrupt) requireGone(f *PersistentFleet, m *PersistentManager) {
	id := x.in.Entry.OperationID
	k := createKernel(x.in.Kernel)
	if left := k.objects(id); len(left) != 0 {
		x.violation("kernel objects left: %v", left)
	}
	if len(k.procs(id)) != 0 {
		x.violation("live task left in the cgroup")
	}
	if _, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent-disks", id)); !os.IsNotExist(e) {
		x.violation("disks or jail left: %v", e)
	}
	entries, e := f.entries()
	if e != nil {
		x.violation("entries: %v", e)
		return
	}
	if active, retained, e := f.usage(entries); e != nil || active != 0 || retained != 0 {
		x.violation("deleted create still charged: active=%d retained=%d err=%v", active, retained, e)
	}
	history, e := m.history()
	if e != nil || !history[id].ValidObservation() || history[id].State != "stopped" {
		x.violation("history not terminal: %v", e)
	}
	if n, e := m.retainedCount(history); e != nil || n != 0 {
		x.violation("retained count %d err=%v", n, e)
	}
	if open, e := tenantOpenRecoveriesByPath(m.p.Workspace); e != nil || len(open) != 0 {
		x.violation("open recovery intents %v err=%v", open, e)
	}
}

// state checks the creation-order invariants on one on-disk state.
func (x *createInterrupt) state(list func(string) []string) string {
	id := x.in.Entry.OperationID
	fleet := filepath.Join(x.in.Base, "fleet")
	ws := filepath.Join(fleet, id)
	has := func(dir, name string) bool {
		for _, n := range list(dir) {
			if n == name {
				return true
			}
		}
		return false
	}
	persistent := filepath.Join(ws, "persistent")
	own := filepath.Join(ws, "persistent-ownership")
	intent := has(persistent, id+".intent.json")
	switch {
	case has(fleet, id) && !has(fleet, id+".json"):
		return "owner workspace without its route"
	case has(filepath.Join(ws, "persistent-disks"), id) && !intent:
		return "retained disks without a start intent"
	case has(own, id+".prepared.json") && !intent:
		return "prepared ownership without a start intent"
	case has(own, id+".launched.json") && !has(own, id+".prepared.json"):
		return "launch record without prepared ownership"
	case has(own, id+createKernelIntentSuffix) && !has(filepath.Join(ws, "persistent-disks"), id) && !has(persistent, id+".stopped.json"):
		// Ordinary deletion removes the work directory after the terminal;
		// the kernel intent stays as history.
		return "kernel intent without its work directory"
	case has(own, id+".prepared.json") && n3Rules.PinBeforeKernel && !has(own, id+createKernelIntentSuffix):
		return "prepared ownership without its kernel intent"
	case has(persistent, id+".started.json") && !has(own, id+".launched.json"):
		return "started record without a launch record"
	}
	return ""
}

func (x *createInterrupt) fixture() *hjFixture {
	id := x.in.Entry.OperationID
	fx := &hjFixture{
		roots: []string{filepath.Join(x.in.Base, "fleet")},
		// The jail root is not modelled: the jailer's chroot copy of the
		// executable is never fsynced by the helper (it is no durable record
		// of the create), and the retained disks' bytes play no part in
		// recovery or deletion. Its parents and the disks directory are.
		exclude: []string{filepath.Join(x.in.Base, "fleet", id, "persistent-disks", id, "jails", "firecracker", id, "root")},
		attempt: x.attempt,
		lookup:  x.lookup,
		refused: hjRefusedRecovery,
	}
	fx.state = x.state
	x.extra = &fx.extra
	return fx
}

func hjCreate(restricted bool) func(t *testing.T) *hjFixture {
	return func(t *testing.T) *hjFixture {
		x := newCreateInterrupt(t, restricted, true)
		fx := x.fixture()
		t.Cleanup(func() {
			if len(x.refused) > 0 {
				t.Logf("refusals by documented window: %v", x.refused)
			}
		})
		return fx
	}
}

func hjCreateDeath(restricted bool) func(t *testing.T) hjDeathCase {
	return func(t *testing.T) hjDeathCase {
		x := newCreateInterrupt(t, restricted, false)
		x.direct = true
		fx := x.fixture()
		t.Cleanup(func() {
			if len(x.refused) > 0 {
				t.Logf("refusals by documented window: %v", x.refused)
			}
		})
		return hjDeathCase{x.in, "SHAPEBOX_CREATE_INTERRUPT_CRASH", "TestCreateInterruptCrashChild", t.TempDir(), fx}
	}
}

// TestCreateInterruptCrashChild is the process-death child: it runs one
// create until armJournalDeath kills it.
func TestCreateInterruptCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_CREATE_INTERRUPT_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in createInterruptInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	armJournalDeath(t)
	_, lock, err := createInterruptRun(in)
	if lock != nil {
		lock.Close()
	}
	t.Fatalf("crash boundary not reached: %v", err)
}

// TestCreateInterruptEveryStepConverges is the fast, focused form of the
// matrices: a kill (errHJAbort) before every operation of an uninterrupted
// create, then restart recovery, in both network modes. It also requires the
// uninterrupted create to report every kernel step and journal record.
func TestCreateInterruptEveryStepConverges(t *testing.T) {
	for _, restricted := range []bool{false, true} {
		t.Run(fmt.Sprintf("restricted=%v", restricted), func(t *testing.T) {
			x := newCreateInterrupt(t, restricted, true)
			var extra []string
			x.extra = &extra
			var ops []durableOp
			durableHook = func(op durableOp) error {
				if !op.Done {
					ops = append(ops, op)
				}
				return nil
			}
			_, err := x.attempt(true)
			durableHook = nil
			if err != nil || len(extra) != 0 {
				t.Fatal(err, extra)
			}
			labels := map[string]bool{}
			for _, op := range ops {
				labels[op.Label] = true
			}
			want := []string{"exclusive:" + x.in.Entry.OperationID + ".json", "exclusive:" + x.in.Entry.OperationID + ".intent.json", "ownership:" + x.in.Entry.OperationID + ".prepared.json", "ownership:" + x.in.Entry.OperationID + ".launched.json", "exclusive:" + x.in.Entry.OperationID + ".started.json"}
			for _, s := range createInterruptSteps {
				if restricted || (s != "network-claim" && s != "host-table" && s != "veth" && s != "tap") {
					want = append(want, "kernel:"+s)
				}
			}
			for _, w := range want {
				if !labels[w] {
					t.Fatalf("create did not report %s", w)
				}
			}
			windows := map[string]int{}
			attributed := map[string]int{}
			converged, discarded := 0, 0
			for i := range ops {
				y := newCreateInterrupt(t, restricted, true)
				var extra []string
				y.extra = &extra
				n := 0
				durableHook = func(op durableOp) error {
					if op.Done {
						return nil
					}
					n++
					if n-1 == i {
						return errHJAbort
					}
					return nil
				}
				_, err := y.attempt(true)
				durableHook = nil
				if err == nil {
					t.Fatalf("abort before %s not reached", ops[i].Label)
				}
				if _, err = y.restart(); err == nil {
					converged++
				}
				for w, c := range y.refused {
					windows[w] += c
				}
				for a, c := range y.attributed {
					attributed[a] += c
				}
				discarded += y.discarded
				if len(extra) != 0 {
					t.Errorf("kill before #%d %s %s: %v", i, ops[i].Kind, ops[i].Label, extra)
				}
			}
			t.Logf("%d kill points: %d converged, refused by window %v, N3 attributions %v", len(ops), converged, windows, attributed)
			// N3: the LNX-18 window and the zero-length start intent
			// converge; only a zero-length route or started record, which N3
			// keeps refused, may still refuse.
			if converged+windows["poisoned-lifecycle-record"] != len(ops) || len(windows) > 1 || (len(windows) == 1 && windows["poisoned-lifecycle-record"] == 0) {
				t.Fatalf("N3: %d of %d kill points converged, refusals %v", converged, len(ops), windows)
			}
			if attributed[AttributionKernelIntent] == 0 {
				t.Fatal("the unpinned kernel-object window was never reached")
			}
			_ = discarded
		})
	}
}

// TestCreateInterruptEmptyJournalDirectoryIsNoHistory pins the LNX-01 fix:
// Start creates persistent/ before its first intent, so a kill between the
// two must not fence the owner (and with it all helper admission).
func TestCreateInterruptEmptyJournalDirectoryIsNoHistory(t *testing.T) {
	x := newCreateInterrupt(t, false, true)
	_, m := x.in.open()
	if e := os.MkdirAll(filepath.Join(m.p.Workspace, "persistent"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(m.p.Workspace, 0700); e != nil {
		t.Fatal(e)
	}
	history, e := m.history()
	if e != nil || len(history) != 0 {
		t.Fatal("empty journal directory fenced the owner", e)
	}
	if _, e = m.Inspect(context.Background(), x.in.Entry.OperationID); !errors.Is(e, ErrNotFound) {
		t.Fatal("empty journal directory is not an absent start", e)
	}
	m.session = &persistentSession{}
	if _, e = m.history(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("an owned session without its intent accepted", e)
	}
}

// TestCreateInterruptRecoveryReceiptGapRevalidates: a lost stopped
// publication after the receipt is repaired only after the resources are
// proved gone again, and the receipt replays unchanged.
func TestCreateInterruptRecoveryReceiptGapRevalidates(t *testing.T) {
	x := newCreateInterrupt(t, true, true)
	var extra []string
	x.extra = &extra
	n, stop := 0, 0
	// Stop before the launch record: prepared ownership, VMM not spawned.
	durableHook = func(op durableOp) error {
		if !op.Done {
			n++
			if op.Label == "kernel:spawn" && stop == 0 {
				stop = n
				return errHJAbort
			}
		}
		return nil
	}
	_, err := x.attempt(true)
	durableHook = nil
	if err == nil {
		t.Fatal("abort not reached")
	}
	createInterruptStop(x.helper)
	_, m := x.in.open()
	k := createKernel(x.in.Kernel)
	validate, cleanup, interrupted := k.proofs()
	calls := 0
	drain := interrupted.cleanup
	interrupted.cleanup = func(ctx context.Context, p Profile, pr PersistentOwnership, l *LaunchedOwnership) error {
		calls++
		return drain(ctx, p, pr, l)
	}
	r := RecoveryRequest{OperationID: x.in.Entry.OperationID, CommandSHA256: x.in.Entry.CommandSHA256, RecoveryID: strings.Repeat("e", 32)}
	prepared, err := readPersistentPrepared(m.p.Workspace, r.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	// TST-145: keep the pinned namespace's inode allocated (as a held
	// descriptor keeps an nsfs inode) after the drain unlinks its name, so
	// the substitute below can never reuse it. Without this the filesystem
	// may hand the freed inode to the substitute, which then carries the
	// pinned identity and is rightly accepted as the create's own.
	if e := os.Link(k.netns(r.OperationID), filepath.Join(string(k), "held-netns")); e != nil {
		t.Fatal(e)
	}
	receipt, err := m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted)
	if err != nil || !receipt.Valid() || receipt.Cause != RecoveryCauseInterruptedCreate || receipt.PreparedSHA256 == "" || calls != 1 {
		t.Fatal("recovery", err, receipt.Valid(), calls)
	}
	stopped := filepath.Join(m.p.Workspace, "persistent", r.OperationID+".stopped.json")
	if e := os.Remove(stopped); e != nil {
		t.Fatal(e)
	}
	// A reappeared object (substitution) blocks the repair.
	if e := createWrite(k.netns(r.OperationID), []byte("other"), 0600, 0, 0); e != nil {
		t.Fatal(e)
	}
	if got, e := createObject(k.netns(r.OperationID)); e != nil || got == prepared.Namespace {
		t.Fatal("substitute carries the pinned namespace identity", got, e)
	}
	if _, err = m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted); err == nil {
		t.Fatal("publication repaired over a substituted namespace")
	}
	if e := os.Remove(k.netns(r.OperationID)); e != nil {
		t.Fatal(e)
	}
	replay, err := m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted)
	if err != nil || snapshotHash(replay) != snapshotHash(receipt) || calls != 3 {
		t.Fatal("receipt replay", err, calls)
	}
	if _, e := os.Lstat(stopped); e != nil {
		t.Fatal("stopped publication not repaired", e)
	}
	// Without interrupted-create proofs the old contract still refuses.
	m2 := &PersistentManager{ctx: context.Background(), p: m.p}
	if _, err = m2.recoverStopped(context.Background(), RecoveryRequest{OperationID: strings.Repeat("a", 32), CommandSHA256: r.CommandSHA256, RecoveryID: r.RecoveryID}, validate, cleanup); err == nil {
		t.Fatal("unknown operation recovered")
	}
	// A conflicting recovery identity is refused.
	r.RecoveryID = strings.Repeat("9", 32)
	if _, err = m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted); err == nil {
		t.Fatal("conflicting recovery accepted")
	}
}

// TestCreateInterruptTerminalWithoutReceiptHoldsProofs: with a recovery
// intent and no receipt, a stopped terminal is D3 evidence the tenant network
// prune may have acted on, so recovery refuses before any proof or drain.
func TestCreateInterruptTerminalWithoutReceiptHoldsProofs(t *testing.T) {
	x := newCreateInterrupt(t, true, true)
	var extra []string
	x.extra = &extra
	durableHook = func(op durableOp) error {
		if !op.Done && op.Label == "kernel:spawn" {
			return errHJAbort
		}
		return nil
	}
	_, err := x.attempt(true)
	durableHook = nil
	if err == nil {
		t.Fatal("abort not reached")
	}
	createInterruptStop(x.helper)
	_, m := x.in.open()
	validate, cleanup, interrupted := createKernel(x.in.Kernel).proofs()
	calls, fail := 0, true
	drain := interrupted.cleanup
	interrupted.cleanup = func(ctx context.Context, p Profile, pr PersistentOwnership, l *LaunchedOwnership) error {
		calls++
		if fail {
			return errors.New("drain interrupted")
		}
		return drain(ctx, p, pr, l)
	}
	r := RecoveryRequest{OperationID: x.in.Entry.OperationID, CommandSHA256: x.in.Entry.CommandSHA256, RecoveryID: strings.Repeat("e", 32)}
	if _, err = m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted); err == nil || calls != 1 {
		t.Fatal("failed drain", err, calls)
	}
	if open, e := tenantOpenRecoveriesByPath(m.p.Workspace); e != nil || !open[r.OperationID] {
		t.Fatal("recovery intent not open", open, e)
	}
	// A valid never-started terminal (an invalid one is refused earlier, by
	// the recovery history).
	dir := filepath.Join(m.p.Workspace, "persistent")
	stopped := filepath.Join(dir, r.OperationID+".stopped.json")
	var intent PersistentStatus
	if raw, e := os.ReadFile(filepath.Join(dir, r.OperationID+".intent.json")); e != nil || json.Unmarshal(raw, &intent) != nil {
		t.Fatal("intent", e)
	}
	if e := writeExclusive(dir, r.OperationID+".stopped.json", interruptedStopped(intent, time.Now().UTC())); e != nil {
		t.Fatal(e)
	}
	fail = false
	if _, err = m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted); !errors.Is(err, ErrRecoveryRequired) || calls != 1 {
		t.Fatal("proofs ran over a terminal without a receipt", err, calls)
	}
	if e := os.Remove(stopped); e != nil {
		t.Fatal(e)
	}
	if receipt, err := m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted); err != nil || !receipt.Valid() || calls != 2 {
		t.Fatal("recovery after the terminal was removed", err, calls)
	}
}

// TestCreateInterruptReceiptCauseBindsStartProof: each cause accepts only
// its own status form.
func TestCreateInterruptReceiptCauseBindsStartProof(t *testing.T) {
	started := stoppedObservation(observationFixture())
	at := *started.StoppedAt
	never := started
	never.GuestBootID = ""
	never.Evidence = Evidence{CleanupVerified: true}
	base := RecoveryReceipt{Version: 1, Scope: "persistent_linux_recovery", RecoveryRequest: RecoveryRequest{OperationID: started.OperationID, CommandSHA256: started.CommandSHA256, RecoveryID: strings.Repeat("e", 32)}, ProfileSHA256: started.ProfileSHA256, PreparedSHA256: strings.Repeat("1", 64), RecoveredAtUTC: at, CleanupVerified: true, DisksPreserved: true}
	for _, c := range []struct {
		cause    string
		status   PersistentStatus
		prepared string
		valid    bool
	}{
		{"helper_owner_lost", started, base.PreparedSHA256, true},
		{"helper_owner_lost", never, base.PreparedSHA256, false},
		{"helper_owner_lost", started, "", false},
		{RecoveryCauseInterruptedCreate, never, base.PreparedSHA256, true},
		{RecoveryCauseInterruptedCreate, never, "", true},
		{RecoveryCauseInterruptedCreate, started, base.PreparedSHA256, false},
		{RecoveryCauseInterruptedCreate, never, "bad", false},
		{"other", never, "", false},
	} {
		r := base
		r.Cause, r.Status, r.PreparedSHA256 = c.cause, c.status, c.prepared
		if r.Valid() != c.valid {
			t.Errorf("%s prepared=%q started=%v: valid=%v", c.cause, c.prepared, c.status.StartedSuccessfully(), r.Valid())
		}
	}
}

// TestCreateInterruptDriverMirrorsProductionOrder pins createInterruptRun's
// step order to the production create path.
func TestCreateInterruptDriverMirrorsProductionOrder(t *testing.T) {
	for file, needles := range map[string][]string{
		"fleet.go":            {`f.writeRouteAt(fleet, id, v)`, `m, e := f.managerAt(fleet, v)`, `return m.Start(ctx, id, hash)`},
		"persistent.go":       {`lock, e := persistentProfileLock(m.p)`, `root, e := pinPersistentWorkspace(m.lock, m.p.Workspace)`, `journal, e := openPersistentJournalIfExists(root, persistentJournalName)`, `history, e := m.historyAt(journal, "")`, `m.checkRetained(history)`, `dir, e := ensurePersistentJournal(root, persistentJournalName, journal)`, `if e = syncJournalDir(root); e != nil {`, `writeExclusiveAt(dir, id+".intent.json", status)`, `startPersistentSession(withCreateWindowLock(startCtx, m.lock), m.p, id, commandSHA256)`, `writeExclusiveAt(dir, id+".started.json", m.active)`},
		"persistent_linux.go": {`os.Mkdir(parent, 0700)`, `os.Mkdir(s.work, 0700)`, `s.prepareLaunchWorkspace(ctx, prepared)`, `copyPinned(ctx, item.a, item.path, 0555, 0, 0)`, `os.MkdirAll(s.jail, 0700)`, `reflinkPinnedTimed(ctx, item.a, dest, p.UID, p.GID, unix.IoctlFileClone, launch, verify, artifactLimit(p, item.a))`, `syncLaunchDirectories(ctx, s.jail, p.Workspace)`, `s.recordCreateKernelIntent(commandSHA)`, `window = withCreateWindowLock(ctx, windowLock)`, `fixedCommand(window, "netns", "add", s.namespace)`, `s.network.Setup(window, p.UID)`, `createRuntimeCgroup(ctx, persistentCgroup, id, p.RuntimeShape())`, `s.prepareOwnership(ctx, commandSHA, cgFile)`, `startGuardedPersistentCommand(ctx, s.command, beforeSpawn, s.releaseUnspawned)`, `s.recordLaunchedOwnership()`},
		"network_pool_linux.go": {`writePool(n.workspace, ".intent.json", n.claim)`, `"/usr/sbin/nft", "-f", "-"); e != nil {
		n.net.tableUncertain = true`, `ip("link", "add", n.net.outer, "type", "veth"`, `nsip("tuntap", "add", "tap0"`},
	} {
		raw, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		src, at := string(raw), 0
		for _, needle := range needles {
			i := strings.Index(src[at:], needle)
			if i < 0 {
				t.Fatalf("%s: %q missing or out of order: the create family must follow the production change", file, needle)
			}
			at += i + len(needle)
		}
	}
	if fmt.Sprint(createInterruptSteps) != "[netns-add network-claim host-table veth tap cgroup-create spawn]" {
		t.Fatal("kernel step order changed")
	}
	// N3 (a): every child the window starts inherits the owner lock, and
	// nothing after the window does.
	for file, needle := range map[string]string{
		"runner_support_linux.go": "if lock := createWindowLock(ctx); lock != nil {\n\t\tcmd.ExtraFiles = []*os.File{lock}\n\t}",
		"network_linux.go":        "if lock := createWindowLock(ctx); lock != nil {\n\t\tcmd.ExtraFiles = []*os.File{lock}\n\t}",
		"persistent_linux.go":     "ctx = context.WithValue(ctx, createWindowLockKey{}, (*os.File)(nil))",
	} {
		raw, e := os.ReadFile(file)
		if e != nil || !strings.Contains(string(raw), needle) {
			t.Fatalf("%s: the create window's owner-lock inheritance changed", file)
		}
	}
}

// TestCreateInterruptProductionAbsenceProof drives the production
// interruptedStartAbsent (the matrices use fake kernel proofs): an invalid id
// is refused before any host path is joined, a restricted profile without its
// pool is refused, and any pool record of the operation (an allocation
// intent precedes every host network object, network_pool_linux.go Setup)
// refuses the absence proof, while another operation's record does not.
func TestCreateInterruptProductionAbsenceProof(t *testing.T) {
	requirePoolTransactionLock(t)
	ctx := context.Background()
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		t.Fatal(e)
	}
	id := hex.EncodeToString(b)
	for _, path := range []string{filepath.Join(persistentCgroup, id), filepath.Join("/run/netns", "ac-persistent-"+id)} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			t.Skip("host has an object named after the random operation id", path)
		}
	}
	isolated := Profile{}
	restricted := Profile{PersistentNetworkMode: "restricted_ipv4_egress"}
	if e := interruptedStartAbsent(ctx, isolated, "../"+id[3:]); !errors.Is(e, ErrInvalid) {
		t.Fatal("invalid id accepted", e)
	}
	if e := interruptedStartAbsent(ctx, isolated, id); e != nil {
		t.Fatal("isolated start with nothing left refused", e)
	}
	if e := interruptedStartAbsent(ctx, restricted, id); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("restricted start without its pool accepted", e)
	}
	restricted.networkWorkspace = privatePoolWorkspace(t)
	if e := interruptedStartAbsent(ctx, restricted, id); e != nil {
		t.Fatal("restricted start with an empty pool refused", e)
	}
	owner := strings.Repeat("b", 64)
	other := strings.Repeat("a", 32)
	if e := writePool(restricted.networkWorkspace, ".intent.json", poolClaim{Version: 1, ID: other, Namespace: "ac-persistent-" + other, Slot: 1, Owner: owner, Uplink: "eth0", CreatedAt: time.Now().UTC()}); e != nil {
		t.Fatal(e)
	}
	if e := interruptedStartAbsent(ctx, restricted, id); e != nil {
		t.Fatal("another operation's claim refused the absence proof", e)
	}
	if e := writePool(restricted.networkWorkspace, ".intent.json", poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 2, Owner: owner, Uplink: "eth0", CreatedAt: time.Now().UTC()}); e != nil {
		t.Fatal(e)
	}
	if e := interruptedStartAbsent(ctx, restricted, id); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("the operation's own allocation intent accepted as absence", e)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if e := interruptedStartAbsent(cancelled, isolated, id); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled proof ran", e)
	}
}

// TestCreateInterruptLiveLaunchedProcessRefuses: recovery of a create that
// died after its launch record consults the recorded VMM identity itself,
// not only the cgroup membership. A recorded process that is alive is never
// retired even when the cgroup lists no task (review mutant: the launch
// record dropped before the proofs survived the matrices).
func TestCreateInterruptLiveLaunchedProcessRefuses(t *testing.T) {
	x := newCreateInterrupt(t, false, true)
	var extra []string
	x.extra = &extra
	durableHook = func(op durableOp) error {
		if !op.Done && op.Label == "exclusive:"+x.in.Entry.OperationID+".started.json" {
			return errHJAbort
		}
		return nil
	}
	_, err := x.attempt(true)
	durableHook = nil
	if err == nil {
		t.Fatal("abort not reached")
	}
	createInterruptStop(x.helper)
	if x.lock != nil {
		x.lock.Close()
		x.lock = nil
	}
	_, m := x.in.open()
	k := createKernel(x.in.Kernel)
	if e := os.WriteFile(filepath.Join(k.cgroup(x.in.Entry.OperationID), "cgroup.procs"), nil, 0644); e != nil {
		t.Fatal(e)
	}
	validate, cleanup, interrupted := k.proofs()
	r := RecoveryRequest{OperationID: x.in.Entry.OperationID, CommandSHA256: x.in.Entry.CommandSHA256, RecoveryID: strings.Repeat("e", 32)}
	if _, err = m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("recovery retired a create whose recorded VMM is alive", err)
	}
	if open, e := tenantOpenRecoveriesByPath(m.p.Workspace); e != nil || len(open) != 0 {
		t.Fatal("refused recovery wrote its intent", open, e)
	}
	createInterruptStop(x.vmm)
	if receipt, err := m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted); err != nil || !receipt.Valid() || receipt.Cause != RecoveryCauseInterruptedCreate {
		t.Fatal("recovery after the VMM exited", err)
	}
}

// TestCreateInterruptFailedCleanStartIsNotRecovered: a start that failed in
// process published its own never-started terminal (failedCleanStart). That
// terminal is D3 evidence, so operator recovery refuses it before any proof
// and writes no recovery intent (review mutant: the pre-intent terminal check
// dropped survived the matrices).
func TestCreateInterruptFailedCleanStartIsNotRecovered(t *testing.T) {
	x := newCreateInterrupt(t, false, true)
	var extra []string
	x.extra = &extra
	durableHook = func(op durableOp) error {
		if !op.Done && op.Label == "kernel:netns-add" {
			return errHJAbort
		}
		return nil
	}
	_, err := x.attempt(true)
	durableHook = nil
	if err == nil {
		t.Fatal("abort not reached")
	}
	createInterruptStop(x.helper)
	_, m := x.in.open()
	dir := filepath.Join(m.p.Workspace, "persistent")
	var intent PersistentStatus
	if raw, e := os.ReadFile(filepath.Join(dir, x.in.Entry.OperationID+".intent.json")); e != nil || json.Unmarshal(raw, &intent) != nil {
		t.Fatal("intent", e)
	}
	if _, e := m.failedCleanStartFake(intent); e != nil {
		t.Fatal(e)
	}
	validate, cleanup, interrupted := createKernel(x.in.Kernel).proofs()
	calls := 0
	absent := interrupted.absent
	interrupted.absent = func(ctx context.Context, p Profile, id string) error { calls++; return absent(ctx, p, id) }
	r := RecoveryRequest{OperationID: x.in.Entry.OperationID, CommandSHA256: x.in.Entry.CommandSHA256, RecoveryID: strings.Repeat("e", 32)}
	if _, err = m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted); !errors.Is(err, ErrRecoveryRequired) || calls != 0 {
		t.Fatal("a failed clean start was relabelled as interrupted-create recovery", err, calls)
	}
	if _, e := os.Lstat(filepath.Join(m.p.Workspace, "persistent-recovery", r.OperationID+".intent.json")); !os.IsNotExist(e) {
		t.Fatal("recovery intent written over a published terminal", e)
	}
}

// failedCleanStartFake publishes the terminal failedCleanStart publishes,
// without its host-resource absence check (fake kernel).
func (m *PersistentManager) failedCleanStartFake(intent PersistentStatus) (PersistentStatus, error) {
	stopped := interruptedStopped(intent, time.Now().UTC())
	return stopped, writeExclusive(filepath.Join(m.p.Workspace, "persistent"), intent.OperationID+".stopped.json", stopped)
}

// TestCreateInterruptReceiptStatusIsBound: a replayed receipt whose status is
// not exactly the cleaned never-started form of the intent is refused, and no
// terminal is published from it (review mutant: the status binding dropped
// survived the matrices).
func TestCreateInterruptReceiptStatusIsBound(t *testing.T) {
	x := newCreateInterrupt(t, false, true)
	var extra []string
	x.extra = &extra
	durableHook = func(op durableOp) error {
		if !op.Done && op.Label == "kernel:spawn" {
			return errHJAbort
		}
		return nil
	}
	_, err := x.attempt(true)
	durableHook = nil
	if err == nil {
		t.Fatal("abort not reached")
	}
	createInterruptStop(x.helper)
	_, m := x.in.open()
	validate, cleanup, interrupted := createKernel(x.in.Kernel).proofs()
	r := RecoveryRequest{OperationID: x.in.Entry.OperationID, CommandSHA256: x.in.Entry.CommandSHA256, RecoveryID: strings.Repeat("e", 32)}
	receipt, err := m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted)
	if err != nil || !receipt.Valid() {
		t.Fatal("recovery", err)
	}
	stopped := filepath.Join(m.p.Workspace, "persistent", r.OperationID+".stopped.json")
	name := r.OperationID + ".receipt.json"
	for _, path := range []string{stopped, filepath.Join(m.p.Workspace, "persistent-recovery", name)} {
		if e := os.Remove(path); e != nil {
			t.Fatal(e)
		}
	}
	tampered := receipt
	tampered.Status.StartedAt = tampered.Status.StartedAt.Add(-time.Second)
	if !tampered.Valid() {
		t.Fatal("fixture: tampered receipt must stay self-consistent")
	}
	work, journal, e := recoveryDir(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	e = ownershipWrite(journal, name, tampered)
	work.Close()
	journal.Close()
	if e != nil {
		t.Fatal(e)
	}
	if _, err = m.recoverStoppedWith(context.Background(), r, validate, cleanup, interrupted); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("a receipt with a foreign status replayed", err)
	}
	if _, e := os.Lstat(stopped); !os.IsNotExist(e) {
		t.Fatal("terminal published from a foreign receipt status", e)
	}
}

// TestCreateInterruptRestartLaunchIsNotACreate: a restart launch that died
// before its started record keeps the restart lineage contract; the
// interrupted-create path never retires it, so its proofs never run (review
// mutant: the lineage check dropped survived the matrices).
func TestCreateInterruptRestartLaunchIsNotACreate(t *testing.T) {
	x := newCreateInterrupt(t, false, true)
	var extra []string
	x.extra = &extra
	durableHook = func(op durableOp) error {
		if !op.Done && op.Label == "kernel:netns-add" {
			return errHJAbort
		}
		return nil
	}
	_, err := x.attempt(true)
	durableHook = nil
	if err == nil {
		t.Fatal("abort not reached")
	}
	createInterruptStop(x.helper)
	_, m := x.in.open()
	id, hash := x.in.Entry.OperationID, x.in.Entry.CommandSHA256
	previous := strings.Repeat("a", 32)
	seal := retainedDiskSeal{SHA256: strings.Repeat("1", 64), Bytes: 1}
	r := restartRecord{Version: 1, Scope: "persistent_linux_restart", Spec: RestartSpec{OperationID: id, CommandSHA256: hash, PreviousOperationID: previous, PreviousCommandSHA256: strings.Repeat("2", 64), DiskOwnerOperationID: previous, Generation: 2}, ProfileSHA256: profileHash(m.p), Root: seal, Data: seal, PreparedAt: time.Now().UTC()}
	for _, suffix := range []string{".intent.json", ".prepared.json", ".successor.json", ".retired.json", ".launch.json"} {
		name := id + suffix
		if suffix == ".successor.json" || suffix == ".retired.json" {
			name = previous + suffix
		}
		if e := writeRestartPhase(m.p.Workspace, name, r); e != nil {
			t.Fatal(suffix, e)
		}
	}
	if lineage, e := readRestartLineage(m.p.Workspace); e != nil || !lineage.Records[id].Launch {
		t.Fatal("fixture: restart launch lineage", e)
	}
	validate, cleanup, interrupted := createKernel(x.in.Kernel).proofs()
	calls := 0
	absent := interrupted.absent
	interrupted.absent = func(ctx context.Context, p Profile, op string) error { calls++; return absent(ctx, p, op) }
	// With N3 (a) the create left a kernel intent, so its proof is the
	// attributed one; it counts the same.
	unpinned := interrupted.unpinned
	interrupted.unpinned = func(ctx context.Context, p Profile, op string, a unpinnedAttribution, drain bool) error {
		calls++
		return unpinned(ctx, p, op, a, drain)
	}
	req := RecoveryRequest{OperationID: id, CommandSHA256: hash, RecoveryID: strings.Repeat("e", 32)}
	if _, err = m.recoverStoppedWith(context.Background(), req, validate, cleanup, interrupted); !errors.Is(err, ErrRecoveryRequired) || calls != 0 {
		t.Fatal("an interrupted restart launch was retired as a create", err, calls)
	}
	// The same state without the lineage is an interrupted create.
	if e := os.RemoveAll(filepath.Join(m.p.Workspace, "persistent-lineage")); e != nil {
		t.Fatal(e)
	}
	if receipt, err := m.recoverStoppedWith(context.Background(), req, validate, cleanup, interrupted); err != nil || !receipt.Valid() || calls != 2 {
		t.Fatal("control: the create without lineage is not recovered", err, calls)
	}
}
