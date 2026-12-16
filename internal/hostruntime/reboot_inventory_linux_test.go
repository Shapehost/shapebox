//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"golang.org/x/sys/unix"
	"io"
)

func inventoryJSON(t *testing.T, root, name string, value any) {
	t.Helper()
	raw, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(root, name)
	if e = os.MkdirAll(filepath.Dir(file), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
}
func inventoryObject(t *testing.T, name string) ObjectIdentity {
	t.Helper()
	var st unix.Stat_t
	if e := unix.Lstat(name, &st); e != nil {
		t.Fatal(e)
	}
	return ObjectIdentity{uint64(st.Dev), st.Ino}
}
func inventoryComponent(t *testing.T, name string) RecoveryRootComponent {
	t.Helper()
	var st unix.Stat_t
	if e := unix.Lstat(name, &st); e != nil {
		t.Fatal(e)
	}
	return RecoveryRootComponent{Path: name, Identity: ObjectIdentity{uint64(st.Dev), st.Ino}, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 07777}
}

// inventoryFixtureBootID, when set, replaces the fixed old boot so that the
// production same-boot executors (ordinary failed-copy disposal) can run on
// the root before it is inventoried as an old-boot root.
var inventoryFixtureBootID string

// inventoryFixtureMachineCommandSHA256, when set, is the control-plane machine
// command hash of the fixture's claimed resume (required by ordinary recovery).
var inventoryFixtureMachineCommandSHA256 string

// inventoryFixtureCompatibility, when set, rewrites the checkpoint fixture's
// RAM compatibility before anything is hashed, so a fixture can bind it to
// full generation evidence (checkpoint compatibility permits an arbitrary
// host ID; transition evidence requires the observed machine-ID digest).
var inventoryFixtureCompatibility func(*checkpoint.Compatibility)

// inventoryFixtureSourcePID is the PID of the checkpoint fixture's recorded
// source exit. Executors that prove the old process absent read /proc for it,
// so fixtures driving them choose one that cannot exist: above PID_MAX_LIMIT
// (fixture_pid_guard_test.go).
var inventoryFixtureSourcePID = 2000000101

// inventoryFixtureRestricted, when set, makes inventoryFixture's owners
// restricted-network (CKP-06 N2): each owner route, preparation and status
// carries restricted_ipv4_egress, and each owner's own start holds the
// ordinary pool set its Setup leaves, released at its stop or suspend. The
// checkpoint fixture then captures a network snapshot and resumes onto a
// staged pool claim with the checkpoint-network journal its writers leave
// (inventoryCheckpointNetworkResume). Fixtures set it with t.Cleanup.
var inventoryFixtureRestricted bool

// inventoryFixtureNetworkMode is the owners' network mode.
func inventoryFixtureNetworkMode() string {
	if inventoryFixtureRestricted {
		return "restricted_ipv4_egress"
	}
	return "isolated_no_nic"
}

// Follow the protected checkpoint fixtures' scratch parent. In particular,
// a selected test can confine its writers to a private Linux workspace.
func rebootFixtureParent() string {
	if parent := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT"); parent != "" {
		return parent
	}
	return "/root"
}

func inventoryFixture(t *testing.T, restricted ...bool) (RecoveryInventoryRequest, func(string, string, uint32) PersistentOwnership) {
	t.Helper()
	q, add := inventoryFixtureForCommand(t, restricted...)
	return q, func(owner, id string, uid uint32) PersistentOwnership {
		return add(owner, id, uid, strings.Repeat("b", 64), time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC))
	}
}

func inventoryFixtureForCommand(t *testing.T, restricted ...bool) (RecoveryInventoryRequest, func(string, string, uint32, string, time.Time) PersistentOwnership) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires Linux root protected filesystem")
	}
	parent, e := os.MkdirTemp(rebootFixtureParent(), ".reboot-inventory-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(parent) })
	root := filepath.Join(parent, "runtime")
	if e = os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	bytes := []byte("pinned disposable VMM executable")
	sum := sha256.Sum256(bytes)
	digest := hex.EncodeToString(sum[:])
	artifact := Artifact{Path: "/images/fixture", SHA256: digest}
	shape := runtimeprofile.Legacy()
	profile := Profile{Initrd: &artifact, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), Version: 1, Workspace: root, UID: 61001, GID: 61001, Firecracker: artifact, Jailer: artifact, Kernel: artifact, RootFS: artifact, DataDisk: artifact}
	if len(restricted) > 0 {
		profile.RestrictedNetwork = restricted[0]
	}
	old, _ := fixedGeneration(context.Background(), profile)
	if inventoryFixtureBootID != "" {
		old.BootID = inventoryFixtureBootID
	}
	obj := inventoryObject(t, root)
	old.WorkspaceDevice = obj.Device
	old.WorkspaceInode = obj.Inode
	var fs unix.Statfs_t
	if e = unix.Statfs(root, &fs); e != nil {
		t.Fatal(e)
	}
	old.FilesystemType = int64(fs.Type)
	q := RecoveryInventoryRequest{NodeID: "lab", Root: RecoveryRootDescriptor{Version: 1, AllowedParent: inventoryComponent(t, parent), Components: []RecoveryRootComponent{inventoryComponent(t, root)}, FilesystemType: int64(fs.Type)}, FleetProfile: profile, FleetLimits: FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 8192}, OldGeneration: old}
	inventoryJSON(t, root, "runtime-base-profile.json", workspaceProfileBinding{1, profileHash(profile)})
	add := func(owner, id string, uid uint32, hash string, at time.Time) PersistentOwnership {
		derived := profile
		derived.Workspace = filepath.Join(root, "fleet", owner)
		derived.UID = uid
		derived.GID = uid
		derived.PersistentNetworkMode = inventoryFixtureNetworkMode()
		route := fleetEntry{RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), Version: 1, Owner: owner, OperationID: id, CommandSHA256: hash, ProfileSHA256: profileHash(profile), NetworkMode: inventoryFixtureNetworkMode(), RuntimeUID: uid, RuntimeGID: uid}
		inventoryJSON(t, root, "fleet/"+id+".json", route)
		relative := "fleet/" + owner + "/persistent-disks/" + id
		work := filepath.Join(root, relative)
		jail := filepath.Join(work, "jails/firecracker", id, "root")
		if e := os.MkdirAll(jail, 0700); e != nil {
			t.Fatal(e)
		}
		for _, name := range []string{"root.ext4", "data.ext4"} {
			if e := os.WriteFile(filepath.Join(jail, name), []byte("retained-disk"), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Chown(filepath.Join(jail, name), int(uid), int(uid)); e != nil {
				t.Fatal(e)
			}
		}
		// The inventory pins the runtime artifacts at 0555. Creation modes
		// alone lose the group and other bits under a private runner's umask.
		for _, name := range []string{filepath.Join(work, "firecracker"), filepath.Join(work, "jailer"), filepath.Join(jail, "firecracker")} {
			if e := os.WriteFile(name, bytes, 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Chmod(name, 0555); e != nil {
				t.Fatal(e)
			}
		}
		if e := os.WriteFile(filepath.Join(jail, "initrd"), bytes, 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(filepath.Join(jail, "initrd"), int(uid), int(uid)); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(jail, "vmlinux"), bytes, 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(filepath.Join(jail, "vmlinux"), int(uid), int(uid)); e != nil {
			t.Fatal(e)
		}
		prepared := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: id, CommandSHA256: hash, ProfileSHA256: profileHash(derived), RuntimeProfileSHA256: derived.RuntimeShape().SHA256(), RuntimeUID: uid, RuntimeGID: uid, NetworkMode: inventoryFixtureNetworkMode(), BootID: old.BootID, Helper: ProcessIdentity{2000000100, 1000}, Work: inventoryObject(t, work), Jail: inventoryObject(t, jail), RootDisk: inventoryObject(t, filepath.Join(jail, "root.ext4")), DataDisk: inventoryObject(t, filepath.Join(jail, "data.ext4")), RootSize: 13, DataSize: 13, Cgroup: ObjectIdentity{1, 900}, Namespace: ObjectIdentity{1, 901}, PreparedAtUTC: at}
		if inventoryFixtureRestricted && id == owner {
			// The owner's own start: the ordinary set Setup leaves,
			// released when the runtime stopped or was suspended. Other
			// starts are resumes; their caller stages their claim.
			claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: recoveryOwner(prepared), Uplink: "eth0", CreatedAt: at.Add(-time.Second), HostPolicySHA256: strings.Repeat("c", 64), NamespacePolicySHA256: strings.Repeat("d", 64), HostIfIndex: 12}
			for _, phase := range []string{"intent", "active", "released"} {
				v := claim
				if phase == "intent" {
					v = poolBase(claim)
				}
				if e := writePool(root, "."+phase+".json", v); e != nil {
					t.Fatal(e)
				}
			}
			raw, _ := json.Marshal(claim)
			prepared.NetworkClaimSHA256 = generationDigest(raw)
		} else if inventoryFixtureRestricted {
			// Replaced with the staged claim's digest by the caller.
			prepared.NetworkClaimSHA256 = strings.Repeat("0", 64)
		}
		preparedHash, e := prepared.SHA256()
		if e != nil {
			t.Fatal(e)
		}
		launched := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: preparedHash, OperationID: id, Process: ProcessIdentity{2000000101, 1001}, Executable: inventoryObject(t, filepath.Join(jail, "firecracker")), LaunchedAt: at.Add(time.Second)}
		base := "fleet/" + owner + "/"
		inventoryJSON(t, root, base+"persistent-ownership/"+id+".prepared.json", prepared)
		inventoryJSON(t, root, base+"persistent-ownership/"+id+".launched.json", launched)
		status := observationFixture()
		status.RuntimeProfile = &shape
		status.RuntimeProfileSHA256 = shape.SHA256()
		status.OperationID = id
		status.CommandSHA256 = hash
		status.ProfileSHA256 = profileHash(derived)
		status.Evidence.RuntimeUID = uid
		status.StartedAt = at
		status.NetworkMode = inventoryFixtureNetworkMode()
		if inventoryFixtureRestricted {
			status.Evidence.Network = networkPassedFixture()
		}
		inventoryJSON(t, root, base+"persistent/"+id+".started.json", status)
		status.State = "starting"
		status.Evidence = Evidence{}
		status.GuestBootID = ""
		inventoryJSON(t, root, base+"persistent/"+id+".intent.json", status)
		return prepared
	}
	return q, add
}
func TestRebootInventoryReadsRealProtectedOldBootFiles(t *testing.T) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	peer := strings.Repeat("c", 32)
	add(owner, owner, 65536)
	add(peer, peer, 65537)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}, {peer, strings.Repeat("1", 32), strings.Repeat("2", 32)}}
	graph, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	if !graph.Valid() || len(graph.Owners) != 2 || len(graph.Nodes) != 25 {
		t.Fatalf("incomplete graph: %d", len(graph.Nodes))
	}
	second, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || second.SHA256() != graph.SHA256() {
		t.Fatal("read-only replay differs", e)
	}
	for _, family := range []string{"checkpoint-cold-recovery", "publication-import-allocation", "snapshot-exports", "checkpoint-collections", "checkpoint-network"} {
		t.Run(family, func(t *testing.T) {
			dir := filepath.Join(q.FleetProfile.Workspace, "fleet", owner, family)
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			defer os.Remove(dir)
			if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
				t.Fatal("unsupported empty family silently omitted")
			}
		})
	}
}
func TestRebootInventoryRejectsChangedIdentityAndMissingClosure(t *testing.T) {
	for _, failure := range []string{"missing-launch", "foreign-file", "symlink", "hardlink", "changed-root", "wrong-claim", "root-binding", "pinned-jailer", "pinned-kernel", "pinned-initrd", "cancel"} {
		t.Run(failure, func(t *testing.T) {
			q, add := inventoryFixture(t)
			id := strings.Repeat("a", 32)
			add(id, id, 65536)
			q.Owners = []RecoveryOwnerClaim{{id, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
			base := filepath.Join(q.FleetProfile.Workspace, "fleet", id)
			ctx := context.Background()
			switch failure {
			case "missing-launch":
				os.Remove(filepath.Join(base, "persistent-ownership", id+".launched.json"))
			case "foreign-file":
				os.WriteFile(filepath.Join(base, "foreign"), []byte("foreign"), 0600)
			case "symlink":
				os.Symlink("/etc/passwd", filepath.Join(base, "foreign"))
			case "hardlink":
				os.Link(filepath.Join(base, "persistent", id+".started.json"), filepath.Join(base, "alias"))
			case "changed-root":
				q.Root.Components[0].Identity.Inode++
			case "wrong-claim":
				q.Owners[0].OwnerOperationID = strings.Repeat("b", 32)
			case "root-binding":
				inventoryJSON(t, q.FleetProfile.Workspace, "runtime-base-profile.json", workspaceProfileBinding{1, strings.Repeat("f", 64)})
			case "pinned-jailer":
				os.WriteFile(filepath.Join(base, "persistent-disks", id, "jailer"), []byte("changed"), 0555)
			case "pinned-kernel":
				os.WriteFile(filepath.Join(base, "persistent-disks", id, "jails/firecracker", id, "root/vmlinux"), []byte("changed"), 0600)
			case "pinned-initrd":
				os.Remove(filepath.Join(base, "persistent-disks", id, "jails/firecracker", id, "root/initrd"))
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, e := InspectRecoveryInventory(ctx, q); e == nil {
				t.Fatal("unsafe inventory accepted")
			}
		})
	}
}

func inventoryWarmFixture(t *testing.T) (RecoveryInventoryRequest, SuspendResult, ResumeResult, func(string, int64, os.FileMode) checkpoint.Artifact) {
	return inventoryWarmFixtureConfigured(t, nil)
}
func inventoryWarmFixtureConfigured(t *testing.T, configure func(*RecoveryInventoryRequest)) (RecoveryInventoryRequest, SuspendResult, ResumeResult, func(string, int64, os.FileMode) checkpoint.Artifact) {
	q, suspended, resumed, payload, _ := inventoryCheckpointFixture(t, configure, true)
	return q, suspended, resumed, payload
}

// inventoryCheckpointFixture publishes a real checkpoint of the owner and
// claims its warm resume. When launched is false the claimed attempt never
// starts: only its alias route, intent and claimed ownership exist, which is
// the exact precondition of the never-launched retirement executor.
func inventoryCheckpointFixture(t *testing.T, configure func(*RecoveryInventoryRequest), launched bool) (RecoveryInventoryRequest, SuspendResult, ResumeResult, func(string, int64, os.FileMode) checkpoint.Artifact, func(string, string, uint32) PersistentOwnership) {
	return inventoryCheckpointFixtureClaim(t, configure, launched, true)
}

// inventoryCheckpointFixtureClaim is inventoryCheckpointFixture whose
// never-launched attempt (launched false) is claimed only when claim is set.
// Unclaimed, only the warm alias route Resume writes before verification
// exists: the exact precondition of the refusal probe and the abort.
func inventoryCheckpointFixtureClaim(t *testing.T, configure func(*RecoveryInventoryRequest), launched, claim bool) (RecoveryInventoryRequest, SuspendResult, ResumeResult, func(string, int64, os.FileMode) checkpoint.Artifact, func(string, string, uint32) PersistentOwnership) {
	return inventoryCheckpointFixtureWithDiskSize(t, configure, launched, claim, 4096)
}

func inventoryCheckpointFixtureWithDiskSize(t *testing.T, configure func(*RecoveryInventoryRequest), launched, claim bool, diskSize int64) (RecoveryInventoryRequest, SuspendResult, ResumeResult, func(string, int64, os.FileMode) checkpoint.Artifact, func(string, string, uint32) PersistentOwnership) {
	q, add := inventoryFixture(t)
	if configure != nil {
		configure(&q)
	}
	owner := strings.Repeat("a", 32)
	resumeID := strings.Repeat("f", 32)
	sourcePrepared := add(owner, owner, 65536)
	var targetPrepared PersistentOwnership
	if launched {
		targetPrepared = add(owner, resumeID, 65536)
	}
	if diskSize != 4096 {
		sourcePrepared = resizeInventoryDisks(t, q, owner, owner, diskSize)
		if launched {
			targetPrepared = resizeInventoryDisks(t, q, owner, resumeID, diskSize)
		}
	}
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	root := q.FleetProfile.Workspace
	base := "fleet/" + owner + "/"
	source, manifest, resume := checkpointCommandFixture()
	resume.MachineCommandSHA256 = inventoryFixtureMachineCommandSHA256
	source.Source.ProjectID = q.Owners[0].ProjectID
	source.Source.MachineID = q.Owners[0].MachineID
	source.Source.NodeID = q.NodeID
	source.Source.NodeGenerationSHA256 = q.OldGeneration.hash()
	source.Source.ProfileSHA256 = sourcePrepared.ProfileSHA256
	source.Source.StartCommandSHA256 = sourcePrepared.CommandSHA256
	source.Source.FirecrackerSHA256 = q.FleetProfile.Firecracker.SHA256
	source.Source.JailerSHA256 = q.FleetProfile.Jailer.SHA256
	source.Source.KernelSHA256 = q.FleetProfile.Kernel.SHA256
	source.Source.RootFSSHA256 = q.FleetProfile.RootFS.SHA256
	source.Source.DataDiskSHA256 = q.FleetProfile.DataDisk.SHA256
	source.Source.InitrdSHA256 = q.FleetProfile.Initrd.SHA256
	source.Compatibility.HostBootID = q.OldGeneration.BootID
	if inventoryFixtureRestricted {
		// CheckpointNetwork: the source guest's observed slot 1 NIC.
		a := persistentPoolAddresses(1)
		source.Source.NetworkMode = "restricted_ipv4_egress"
		source.Network = &checkpoint.NetworkSnapshot{AgentEpoch: strings.Repeat("a", 32), IfIndex: 2, Config: guestprotocol.NetworkConfig{Slot: 1, GuestCIDR: a.GuestCIDR, Gateway: a.Gateway, MAC: a.MAC, GatewayMAC: "06:11:22:33:44:55"}}
	}
	if inventoryFixtureCompatibility != nil {
		inventoryFixtureCompatibility(&source.Compatibility)
	}
	source.IssuedAt = sourcePrepared.PreparedAtUTC.Add(time.Second)
	manifest.Source = source.ManifestSource()
	manifest.Network = source.Network
	manifest.Compatibility = source.Compatibility
	manifest.CreatedAt = source.IssuedAt.Add(time.Second)
	payload := publishInventoryCheckpoint(t, root, base, &manifest, diskSize)
	suspended := recordInventorySuspend(t, q, sourcePrepared, source, manifest, manifest.CreatedAt.Add(time.Second))
	resume.Manifest = manifest
	resume.ManifestSHA256 = manifest.SHA256()
	resume.ProfileSHA256 = sourcePrepared.ProfileSHA256
	resume.CurrentCompatibility = manifest.Compatibility
	resume.Identity.NodeGenerationSHA256 = q.OldGeneration.hash()
	resume.IssuedAt = suspended.CompletedAt.Add(time.Second)
	if !suspended.ValidFor(source) || !resume.Valid() {
		t.Fatal("invalid checkpoint fixture")
	}
	if !launched {
		var sourceRoute fleetEntry
		raw, e := os.ReadFile(filepath.Join(root, "fleet", owner+".json"))
		if e != nil || decode(raw, &sourceRoute) != nil {
			t.Fatal("source route fixture")
		}
		inventoryJSON(t, root, "fleet/"+resumeID+".json", warmResumeRoute(sourceRoute, resume))
		store, e := openTestOwnedCheckpointStore(filepath.Join(root, base, "checkpoint-artifacts"))
		if e != nil {
			t.Fatal(e)
		}
		if claim {
			if _, fresh, e := store.ClaimResume(context.Background(), manifest.CheckpointID, manifest.SHA256(), resume.ResumeIdentity(), manifest.Compatibility); e != nil || !fresh {
				store.Close()
				t.Fatal("claim resume", e)
			}
		}
		store.Close()
		if claim {
			inventoryJSON(t, root, base+"persistent-checkpoints/"+resumeID+".resume-intent.json", resume)
		}
		return q, suspended, ResumeResult{Command: resume}, payload, add
	}
	resumed := launchInventoryResume(t, q, resume, targetPrepared, payload, resume.IssuedAt.Add(time.Second), resume.IssuedAt.Add(2*time.Second))
	return q, suspended, resumed, payload, add
}

func publishInventoryCheckpoint(t *testing.T, root, base string, manifest *checkpoint.Manifest, diskSize int64) func(string, int64, os.FileMode) checkpoint.Artifact {
	t.Helper()
	payload := func(relative string, size int64, mode os.FileMode) checkpoint.Artifact {
		file := filepath.Join(root, relative)
		if e := os.MkdirAll(filepath.Dir(file), 0700); e != nil {
			t.Fatal(e)
		}
		f, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if e = f.Truncate(size); e != nil {
			t.Fatal(e)
		}
		hasher := sha256.New()
		if _, e = io.Copy(hasher, f); e != nil {
			t.Fatal(e)
		}
		f.Close()
		if e = os.Chmod(file, mode); e != nil {
			t.Fatal(e)
		}
		return checkpoint.Artifact{Bytes: size, SHA256: hex.EncodeToString(hasher.Sum(nil))}
	}
	store := base + "checkpoint-artifacts/" + manifest.CheckpointID + "/"
	manifest.Artifacts.Root = payload(store+checkpoint.RootFileName, diskSize, 0600)
	manifest.Artifacts.Data = payload(store+checkpoint.DataFileName, diskSize, 0600)
	manifest.Artifacts.Memory = payload(store+checkpoint.MemoryFileName, manifest.Resources.MemoryMiB<<20, 0600)
	manifest.Artifacts.State = payload(store+checkpoint.StateFileName, 4096, 0600)
	artifactRoot := filepath.Join(root, base, "checkpoint-artifacts")
	inputs := filepath.Join(filepath.Dir(root), "publication-inputs")
	if e := os.Rename(artifactRoot, inputs); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(artifactRoot, 0700); e != nil {
		t.Fatal(e)
	}
	files := make([]*os.File, 4)
	for i, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName} {
		f, e := os.Open(filepath.Join(inputs, manifest.CheckpointID, name))
		if e != nil {
			t.Fatal(e)
		}
		files[i] = f
		defer f.Close()
	}
	publication, e := openTestOwnedCheckpointStore(artifactRoot)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = publication.Publish(context.Background(), *manifest, checkpoint.Sources{Root: files[0], Data: files[1], Memory: files[2], State: files[3]}); e != nil {
		t.Fatal(e)
	}
	publication.Close()
	return payload
}

func recordInventorySuspend(t *testing.T, q RecoveryInventoryRequest, sourcePrepared PersistentOwnership, source SuspendCommand, manifest checkpoint.Manifest, exitedAt time.Time) SuspendResult {
	t.Helper()
	root, owner := q.FleetProfile.Workspace, source.Source.DiskOwnerOperationID
	base := "fleet/" + owner + "/"
	exit := checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(owner, source.Source.StartCommandSHA256, q.OldGeneration.BootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: exitedAt}
	exit.Runtime.PID = inventoryFixtureSourcePID
	exit.Runtime.StartTicks = 1001
	exit.Runtime.CgroupDevice = sourcePrepared.Cgroup.Device
	exit.Runtime.CgroupInode = sourcePrepared.Cgroup.Inode
	suspended := SuspendResult{Version: 1, Command: source, Manifest: manifest, SourceExit: exit, CompletedAt: exit.ExitedAt}
	if !suspended.ValidFor(source) {
		t.Fatal("invalid suspension")
	}
	ownershipStore, e := openTestOwnedCheckpointStore(filepath.Join(root, base, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = ownershipStore.RecordSourceExit(context.Background(), manifest.CheckpointID, manifest.SHA256(), exit); e != nil {
		ownershipStore.Close()
		t.Fatal("record warm source exit", e)
	}
	ownershipStore.Close()
	inventoryJSON(t, root, base+"persistent-checkpoints/"+source.Source.SuspendOperationID+".suspend-intent.json", source)
	inventoryJSON(t, root, base+"persistent-checkpoints/"+source.Source.SuspendOperationID+".suspended.json", suspended)
	return suspended
}

func launchInventoryResume(t *testing.T, q RecoveryInventoryRequest, resume ResumeCommand, targetPrepared PersistentOwnership, payload func(string, int64, os.FileMode) checkpoint.Artifact, launchedAt, completedAt time.Time) ResumeResult {
	t.Helper()
	manifest, resumeID := resume.Manifest, resume.Identity.OperationID
	root, owner := q.FleetProfile.Workspace, manifest.Source.DiskOwnerOperationID
	base := "fleet/" + owner + "/"
	artifactRoot := filepath.Join(root, base, "checkpoint-artifacts")
	targetPrepared.CommandSHA256 = resume.SHA256()
	targetPrepared.PreparedAtUTC = resume.IssuedAt
	var networkProof *CheckpointNetworkEvidence
	if inventoryFixtureRestricted {
		networkProof = inventoryCheckpointNetworkResume(t, root, owner, resume, &targetPrepared)
	}
	inventoryJSON(t, root, base+"persistent-ownership/"+resumeID+".prepared.json", targetPrepared)
	preparedHash, _ := targetPrepared.SHA256()
	targetJail := filepath.Join(root, base, "persistent-disks", resumeID, "jails/firecracker", resumeID, "root")
	launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: resumeID, PreparedSHA256: preparedHash, Process: ProcessIdentity{2000000102, 1002}, Executable: inventoryObject(t, filepath.Join(targetJail, "firecracker")), LaunchedAt: launchedAt}
	inventoryJSON(t, root, base+"persistent-ownership/"+resumeID+".launched.json", launch)
	var sourceRoute fleetEntry
	sourceRouteRaw, e := os.ReadFile(filepath.Join(root, "fleet", owner+".json"))
	if e != nil || decode(sourceRouteRaw, &sourceRoute) != nil {
		t.Fatal("source route fixture")
	}
	route := warmResumeRoute(sourceRoute, resume)
	inventoryJSON(t, root, "fleet/"+resumeID+".json", route)
	os.Remove(filepath.Join(root, base, "persistent", resumeID+".intent.json"))
	os.Remove(filepath.Join(root, base, "persistent", resumeID+".started.json"))
	status := observationFixture()
	status.RuntimeProfile = &manifest.Resources
	status.RuntimeProfileSHA256 = manifest.Resources.SHA256()
	status.OperationID = resumeID
	status.CommandSHA256 = resume.SHA256()
	status.ProfileSHA256 = resume.ProfileSHA256
	status.StartedAt = launch.LaunchedAt
	status.Evidence.RuntimeUID = targetPrepared.RuntimeUID
	if networkProof != nil {
		status.NetworkMode = "restricted_ipv4_egress"
		status.Evidence.Network = networkPassedFixture()
		status.Evidence.NetworkRebind = true
		status.Evidence.CheckpointNetwork = networkProof
	}
	runtime := checkpointRuntimeFixture(resumeID, resume.SHA256(), q.OldGeneration.BootID)
	runtime.PID = launch.Process.PID
	runtime.StartTicks = launch.Process.StartTicks
	runtime.CgroupDevice = targetPrepared.Cgroup.Device
	runtime.CgroupInode = targetPrepared.Cgroup.Inode
	resumed := ResumeResult{Version: 1, Command: resume, Status: status, Runtime: runtime, CompletedAt: completedAt}
	if !resumed.ValidFor(resume) {
		t.Fatal("invalid resumed fixture")
	}
	resumeIdentity := resume.ResumeIdentity()
	ownershipStore, e := openTestOwnedCheckpointStore(artifactRoot)
	if e != nil {
		t.Fatal("open warm ownership", e)
	}
	if _, fresh, e := ownershipStore.ClaimResume(context.Background(), manifest.CheckpointID, manifest.SHA256(), resumeIdentity, manifest.Compatibility); e != nil || !fresh {
		ownershipStore.Close()
		t.Fatal("claim warm resume", e)
	}
	if _, e = ownershipStore.RecordResumeRunning(context.Background(), manifest.CheckpointID, manifest.SHA256(), resumeIdentity, runtime); e != nil {
		ownershipStore.Close()
		t.Fatal("record warm running", e)
	}
	ownershipStore.Close()
	inventoryJSON(t, root, base+"persistent-checkpoints/"+resumeID+".resume-intent.json", resume)
	inventoryJSON(t, root, base+"persistent-checkpoints/"+resumeID+".resumed.json", resumed)
	payload(base+"persistent-disks/"+resumeID+"/jails/firecracker/"+resumeID+"/root/checkpoint-memory.bin", manifest.Artifacts.Memory.Bytes, 0444)
	payload(base+"persistent-disks/"+resumeID+"/jails/firecracker/"+resumeID+"/root/checkpoint-state.bin", manifest.Artifacts.State.Bytes, 0444)
	return resumed
}

func TestRebootInventoryWarmCheckpointRealPayloadClosure(t *testing.T) {
	q, suspended, resumed, _ := inventoryWarmFixture(t)
	root := q.FleetProfile.Workspace
	base := "fleet/" + q.Owners[0].OwnerOperationID + "/"
	manifest := suspended.Manifest
	store := base + "checkpoint-artifacts/" + manifest.CheckpointID + "/"
	graph, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	if !graph.Valid() {
		t.Fatal("invalid actual warm inventory")
	}
	routePath := filepath.Join(root, "fleet", resumed.Command.Identity.OperationID+".json")
	routeRaw, e := os.ReadFile(routePath)
	if e != nil {
		t.Fatal(e)
	}
	var route fleetEntry
	if decode(routeRaw, &route) != nil || route.RestoreManifestSHA256 != "" {
		t.Fatal("not a production warm route")
	}
	route.RestoreManifestSHA256 = manifest.SHA256()
	inventoryJSON(t, root, "fleet/"+route.OperationID+".json", route)
	if _, e = InspectRecoveryInventory(context.Background(), q); e == nil {
		t.Fatal("restore-import manifest accepted on warm alias")
	}
	if e = os.WriteFile(routePath, routeRaw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectRecoveryInventory(context.Background(), q); e != nil {
		t.Fatal("restored production route refused", e)
	}
	provenancePath := filepath.Join(root, base, "checkpoint-artifacts", manifest.CheckpointID+".provenance.json")
	provenance, e := os.ReadFile(provenancePath)
	if e != nil {
		t.Fatal(e)
	}
	var altered struct {
		Version   int                             `json:"version"`
		Manifest  checkpoint.Manifest             `json:"manifest"`
		Directory checkpoint.PublicationObject    `json:"directory"`
		Files     [5]checkpoint.PublicationObject `json:"files"`
	}
	if e = json.Unmarshal(provenance, &altered); e != nil {
		t.Fatal(e)
	}
	altered.Directory.Inode++
	changed, e := json.Marshal(altered)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(provenancePath, append(changed, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectRecoveryInventory(context.Background(), q); e == nil {
		t.Fatal("changed publication provenance accepted")
	}
	if e = os.WriteFile(provenancePath, provenance, 0600); e != nil {
		t.Fatal(e)
	}
	os.Remove(filepath.Join(root, store, checkpoint.StateFileName))
	if _, e = InspectRecoveryInventory(context.Background(), q); e == nil {
		t.Fatal("missing execution payload silently accepted")
	}
}

func TestRebootInventoryCompletedRestartRetiredSource(t *testing.T) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	next := strings.Repeat("c", 32)
	original := add(owner, owner, 65536)
	add(owner, next, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	root := q.FleetProfile.Workspace
	base := "fleet/" + owner + "/"
	var started PersistentStatus
	raw, e := os.ReadFile(filepath.Join(root, base, "persistent", owner+".started.json"))
	if e != nil || json.Unmarshal(raw, &started) != nil {
		t.Fatal(e)
	}
	inventoryJSON(t, root, base+"persistent/"+owner+".stop-intent.json", started)
	inventoryJSON(t, root, base+"persistent/"+owner+".stopped.json", stoppedObservation(started))
	hash := sha256.Sum256([]byte("retained-disk"))
	record := restartRecord{Version: 1, Scope: "persistent_linux_restart", Spec: RestartSpec{OperationID: next, CommandSHA256: original.CommandSHA256, PreviousOperationID: owner, PreviousCommandSHA256: original.CommandSHA256, DiskOwnerOperationID: owner, Generation: 2}, ProfileSHA256: original.ProfileSHA256, RuntimeProfile: q.FleetProfile.RuntimeProfile, RuntimeProfileSHA256: q.FleetProfile.RuntimeProfileSHA256, Root: retainedDiskSeal{SHA256: hex.EncodeToString(hash[:]), Bytes: 13, Device: original.RootDisk.Device, Inode: original.RootDisk.Inode}, Data: retainedDiskSeal{SHA256: hex.EncodeToString(hash[:]), Bytes: 13, Device: original.DataDisk.Device, Inode: original.DataDisk.Inode}, PreparedAt: started.StartedAt.Add(2 * time.Minute)}
	for _, suffix := range []string{".intent.json", ".prepared.json", ".launch.json", ".successor.json", ".retired.json"} {
		id := next
		if suffix == ".successor.json" || suffix == ".retired.json" {
			id = owner
		}
		inventoryJSON(t, root, base+"persistent-lineage/"+id+suffix, record)
	}
	if e = os.RemoveAll(filepath.Join(root, base, "persistent-disks", owner)); e != nil {
		t.Fatal(e)
	}
	graph, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || !graph.Valid() {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(root, base, "persistent-lineage", owner+".retired.json")); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectRecoveryInventory(context.Background(), q); e == nil {
		t.Fatal("incomplete source retirement accepted")
	}
}

// TestRebootInventoryKernelIntent (N3, LNX-18 (a)): a fresh create's
// kernel intent is accepted only as history bound to its prepared record:
// the same helper, boot and work directory, before preparation. Anything
// else, and an interrupted create's intent with no prepared record, refuses.
func TestRebootInventoryKernelIntent(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(*CreateKernelIntent)
		ok     bool
	}{
		{"bound", func(*CreateKernelIntent) {}, true},
		{"other-helper", func(k *CreateKernelIntent) { k.Helper.StartTicks++ }, false},
		{"other-boot", func(k *CreateKernelIntent) { k.BootID = "00000000-0000-4000-8000-000000000000" }, false},
		{"other-work", func(k *CreateKernelIntent) { k.Work.Inode++ }, false},
		{"other-command", func(k *CreateKernelIntent) { k.CommandSHA256 = strings.Repeat("9", 64) }, false},
		{"other-profile", func(k *CreateKernelIntent) { k.ProfileSHA256 = strings.Repeat("9", 64) }, false},
		{"after-preparation", func(k *CreateKernelIntent) { k.IntendedAtUTC = k.IntendedAtUTC.Add(time.Hour) }, false},
		{"other-operation", func(k *CreateKernelIntent) { k.OperationID = strings.Repeat("7", 32) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			q, add := inventoryFixture(t)
			id := strings.Repeat("a", 32)
			prepared := add(id, id, 65536)
			q.Owners = []RecoveryOwnerClaim{{id, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
			before, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil {
				t.Fatal(e)
			}
			k := CreateKernelIntent{Version: 1, Scope: "persistent_linux_kernel_intent", OperationID: id, CommandSHA256: prepared.CommandSHA256, ProfileSHA256: prepared.ProfileSHA256, NetworkMode: prepared.NetworkMode, BootID: prepared.BootID, Helper: prepared.Helper, Work: prepared.Work, IntendedAtUTC: prepared.PreparedAtUTC.Add(-time.Second)}
			c.mutate(&k)
			inventoryJSON(t, q.FleetProfile.Workspace, "fleet/"+id+"/persistent-ownership/"+id+createKernelIntentSuffix, k)
			graph, e := InspectRecoveryInventory(context.Background(), q)
			if c.ok {
				if e != nil || len(graph.Nodes) != len(before.Nodes)+1 {
					t.Fatal("bound kernel intent refused", e)
				}
				return
			}
			if e == nil {
				t.Fatal("unbound kernel intent accepted")
			}
		})
	}
}
