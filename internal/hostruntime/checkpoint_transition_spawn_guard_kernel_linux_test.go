//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"golang.org/x/sys/unix"
)

var spawnGuardDelegation struct {
	once sync.Once
	err  error
}

// spawnGuardKernelPreconditions skips, naming the missing privilege, unless
// the host is the disposable privileged container that
// scripts/ci/privileged-transition-guard.sh prepares: root, a writable cgroup
// v2 hierarchy with the helper's delegated unit cgroup, a systemctl that
// reports that delegation, /usr/sbin/ip, and a fixture parent that supports
// FICLONE (the transition payload copy reflinks the disks).
func spawnGuardKernelPreconditions(t *testing.T) {
	t.Helper()
	if os.Getenv("AGENTS_CLOUD_TRANSITION_GUARD_KERNEL_TEST") != "1" {
		t.Skip("explicit privileged transition guard test opt-in required (scripts/ci/privileged-transition-guard.sh)")
	}
	if os.Geteuid() != 0 {
		t.Skip("root required: the boot creates a network namespace and a runtime cgroup")
	}
	var fs unix.Statfs_t
	if unix.Statfs(DelegatedCgroupRoot, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("the delegated cgroup v2 unit " + DelegatedCgroupRoot + " is missing (needs --privileged and the setup script)")
	}
	if unix.Access(DelegatedCgroupRoot, unix.W_OK) != nil {
		t.Skip("the delegated cgroup is not writable (needs --privileged)")
	}
	for _, tool := range []string{"/usr/sbin/ip", "/usr/sbin/nft", "/usr/bin/systemctl"} {
		if _, err := os.Stat(tool); err != nil {
			t.Skip(tool + " missing (the setup script installs iproute2, nftables and the delegation stub)")
		}
	}
	parent := os.Getenv("AGENTS_CHECKPOINT_TEST_PARENT")
	if parent == "" {
		t.Skip("AGENTS_CHECKPOINT_TEST_PARENT must name a reflink-capable fixture parent")
	}
	a, err := os.CreateTemp(parent, ".reflink-probe-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(a.Name())
	defer a.Close()
	a.WriteString("probe")
	b, err := os.CreateTemp(parent, ".reflink-probe-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(b.Name())
	defer b.Close()
	if err = unix.IoctlFileClone(int(b.Fd()), int(a.Fd())); err != nil {
		t.Skip("the fixture parent does not support FICLONE: ", err)
	}
	spawnGuardDelegation.once.Do(func() {
		spawnGuardDelegation.err = PrepareDelegatedCgroups(context.Background(), Profile{CgroupRoot: DelegatedCgroupRoot})
	})
	if spawnGuardDelegation.err != nil {
		t.Fatal("prepare the delegated cgroups", spawnGuardDelegation.err)
	}
}

// spawnGuardArtifacts writes the profile artifacts the real boot copies and
// returns the profile edit that pins them.
func spawnGuardArtifacts(t *testing.T) func(*Profile, *SuspendCommand) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, content []byte, size int64) Artifact {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0444); err != nil {
			t.Fatal(err)
		}
		if size > int64(len(content)) {
			if err := os.Truncate(path, size); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		return Artifact{Path: path, SHA256: hex.EncodeToString(sum[:])}
	}
	// The firecracker and jailer bytes are the fixture's pinned binary; the
	// guard refuses before anything executes them.
	binary := []byte("cold launch immutable binary fixture")
	firecracker, jailer := write("firecracker", binary, 0), write("jailer", binary, 0)
	kernel := write("vmlinux", []byte("transition spawn guard kernel fixture"), 0)
	_, manifest, _ := checkpointCommandFixture()
	root := write("root.ext4", []byte("root"), manifest.Artifacts.Root.Bytes)
	data := write("data.ext4", []byte("data"), manifest.Artifacts.Data.Bytes)
	return func(p *Profile, c *SuspendCommand) {
		p.CgroupRoot = DelegatedCgroupRoot
		// The real launch reserves through FleetLimits, whose Valid needs a
		// runtime UID/GID base of at least 65536 (the product range).
		p.UID, p.GID = 70011, 70011
		p.Firecracker, p.Jailer, p.Kernel, p.RootFS, p.DataDisk = firecracker, jailer, kernel, root, data
		c.Source.FirecrackerSHA256, c.Source.JailerSHA256, c.Source.KernelSHA256 = firecracker.SHA256, jailer.SHA256, kernel.SHA256
		c.Source.RootFSSHA256, c.Source.DataDiskSHA256 = root.SHA256, data.SHA256
	}
}

// TestTransitionSpawnGuardRefusalSettlesOnRealBoot is CKP-108 D3: the real
// fleet launch (ExecuteTransitionResume, startTransitionCheckpointPinned, the
// payload copy and the real guarded boot with its real cgroup, network
// namespace, unspawned and prepared records) and the real before-spawn guard
// verify(true) (provenance re-validation, payload pins, source fence with its
// /proc scan). The guard's lane host observation fails by fault injection, as
// at M5 W5‴ I.5 if the cause was there. The boot must then leave a state that
// never_launched and its disposal settle. "drain" and "prepared" interrupt
// the boot's own settlement, which leaves real kernel objects or records for
// never_launched to finish. "start" injects no guard fault: the guard passes,
// the spawn commit removes the record and command.Start fails on the fixture
// jailer (not executable code), so no child exists and the boot must re-record
// the launch as unspawned and settle it the same way. "prepare" fails the
// prepared record's creation: the boot stops in process and removes its
// unspawned record and network request (clearUnspawnedAfterStop).
//
// A boot that settled itself returns no backend: the manager is not left
// "resuming" for the target and the borrowed profile lock is released.
//
// The host observer is the fixture's capture-consistent observer with the
// fault injected: the production observer needs a systemd helper unit, an
// installed node and a qualified host generation, which a container lacks.
// The compatibility observer is replaced the same way (the fixture Firecracker
// cannot run --version). Everything else on the path is the product code.
func TestTransitionSpawnGuardRefusalSettlesOnRealBoot(t *testing.T) {
	spawnGuardKernelPreconditions(t)
	for _, interrupt := range []string{"", "drain", "prepared", "start", "prepare"} {
		t.Run("interrupt="+interrupt, func(t *testing.T) {
			executor := []byte("transition spawn guard terminal executor")
			executorSum := sha256.Sum256(executor)
			executorSHA := hex.EncodeToString(executorSum[:])
			f, c, public, observe, signer := transitionProtectedPreparationSignedFixtureWith(t, checkpointFixtureOptions{profile: spawnGuardArtifacts(t)}, func(e *CheckpointTransitionEvidence) {
				for _, g := range []*HostGeneration{&e.Target.Root, &e.Target.Qualification} {
					g.HelperSHA256 = executorSHA
					g.Artifacts.Helper = executorSHA
					if g.ResourceEnvelope != nil {
						g.ResourceEnvelope.NodeExecutableSHA256 = executorSHA
					}
				}
			})
			// The fixture fleet has no capacity limits; the real launch
			// reserves the target budget first (fleet_capacity). The host
			// capacity and lane residue checks are the fixture's, as in
			// the other fleet launch tests.
			f.limits = FleetLimits{UIDBase: f.limits.UIDBase, GIDBase: f.limits.GIDBase, VCPUs: 16, MemoryMiB: 1 << 20, DiskMiB: 1 << 30}
			if !f.limits.Valid() {
				t.Fatal("invalid fixture fleet limits", f.limits)
			}
			f.qualification.capacity = func(string, int64, int64) error { return nil }
			f.qualification.residue = func(context.Context, Profile) error { return nil }
			owner := c.Manifest.Source.DiskOwnerOperationID
			m := f.managers[owner]
			id := c.Identity.OperationID
			if err := os.WriteFile(filepath.Join(m.p.Workspace, "terminal-test-executor"), executor, 0555); err != nil {
				t.Fatal(err)
			}
			lane := f.qualification.profile.Workspace
			preparedPath := filepath.Join(m.p.Workspace, "persistent-ownership", id+".prepared.json")
			guardFaults := 0
			// The fault: only the before-spawn guard runs after the prepared
			// record exists, so this fails exactly its lane observation.
			faulty := func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
				if _, err := os.Lstat(preparedPath); err == nil && p.Workspace == lane && interrupt != "start" && interrupt != "prepare" {
					guardFaults++
					return HostGeneration{}, checkpoint.Compatibility{}, errors.New("injected lane host observation failure")
				}
				return observe(ctx, p)
			}
			transitionLaunchCompatibility = func(context.Context, Profile) (checkpoint.Compatibility, error) { return c.CurrentCompatibility, nil }
			t.Cleanup(func() { transitionLaunchCompatibility = CurrentCheckpointCompatibility })
			ctx := context.WithValue(context.Background(), resourceEnvelopeKey{}, resourceEnvelopeConfig{})
			now := time.Now().UTC()
			q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
			prep, err := f.prepareTransitionResumeObserved(ctx, q, public, faulty)
			if err != nil {
				t.Fatal("prepare", err)
			}
			e := TransitionResumeExecution{Version: 1, Request: q, Preparation: prep}
			signed := time.Now().UTC()
			grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, id, signed, signed.Add(executiongrant.CheckpointMaxLifetime))
			if err != nil {
				t.Fatal(err)
			}
			if interrupt == "prepare" {
				durableHook = func(op durableOp) error {
					if op.Kind == "create" && op.Label == "ownership:"+id+".prepared.json" && !op.Done {
						return unix.EIO
					}
					return nil
				}
				t.Cleanup(func() { durableHook = nil })
			} else if interrupt != "" && interrupt != "start" {
				spawnRefusalHook = func(step string) error {
					if step == interrupt {
						return errors.New("interrupted spawn refusal settlement")
					}
					return nil
				}
				t.Cleanup(func() { spawnRefusalHook = nil })
			}
			_, err = f.ExecuteTransitionResume(context.Background(), TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant})
			spawnRefusalHook, durableHook = nil, nil
			cause := TransitionResumeFailureCause(err)
			if interrupt == "prepare" {
				if err == nil || cause.Stage == "transition_provenance" || guardFaults != 0 {
					t.Fatalf("launch did not fail at its prepared record: %v %+v faults=%d", err, cause, guardFaults)
				}
			} else if interrupt == "start" {
				if err == nil || cause.Stage == "transition_provenance" || guardFaults != 0 {
					t.Fatalf("launch did not fail in command.Start: %v %+v faults=%d", err, cause, guardFaults)
				}
				t.Logf("command.Start failure: %v (%+v)", err, cause)
			} else if err == nil || cause.Stage != "transition_provenance" || !strings.Contains(cause.Message, "lane host observation") || guardFaults != 1 {
				t.Fatalf("launch did not refuse in the guard's lane observation: %v %+v faults=%d", err, cause, guardFaults)
			}
			cgroup, namespace := filepath.Join(persistentCgroup, id), filepath.Join("/run/netns", "ac-persistent-"+id)
			t.Cleanup(func() {
				os.Remove(cgroup)
				_ = fixedCommand(context.Background(), "netns", "delete", "ac-persistent-"+id)
			})
			names := unspawnedOwnershipNames(t, m.p.Workspace, id)
			present := func(path string) bool { _, err := os.Lstat(path); return err == nil }
			switch interrupt {
			case "", "start", "prepare":
				if len(names) != 0 || present(cgroup) || present(namespace) || present(filepath.Join(m.p.Workspace, "checkpoint-network", id+".request.json")) {
					t.Fatal("the boot did not settle its own refusal", names, present(cgroup), present(namespace))
				}
				m.mu.Lock()
				resuming, locked := m.active.OperationID == id, m.lock != nil
				m.mu.Unlock()
				if resuming || locked || f.managers[owner] != m {
					t.Fatal("a self-settled boot left the manager resuming or its lock held", resuming, locked)
				}
			case "drain":
				if strings.Join(names, ",") != unspawnedSuffix+",.prepared.json" || !present(cgroup) || !present(namespace) {
					t.Fatal("interrupted drain state", names, present(cgroup), present(namespace))
				}
			case "prepared":
				if strings.Join(names, ",") != unspawnedSuffix+",.prepared.json" || present(cgroup) || present(namespace) {
					t.Fatal("interrupted record removal state", names, present(cgroup), present(namespace))
				}
			}
			if !present(filepath.Join(m.p.Workspace, "persistent-disks", id)) || !present(filepath.Join(f.dir, id+".json")) {
				t.Fatal("the target copy and route are retained for never_launched")
			}
			// Settlement: never_launched on the claimed ownership, then the
			// disposal of the quarantined copy.
			store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
			if err != nil {
				t.Fatal(err)
			}
			claimed, found, err := store.LookupTransitionOwnership(context.Background(), c.Manifest.CheckpointID, c.ManifestSHA256)
			store.Close()
			if err != nil || !found || claimed.Phase != "transition_claimed" {
				t.Fatal("claimed ownership", err, found)
			}
			terminal := TransitionTerminalCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: c, ExpectedOwnership: claimed, Kind: "never_launched", IssuedAt: time.Now().UTC()}
			if !terminal.Valid() {
				t.Fatal("invalid never_launched command")
			}
			settleUnspawnedThroughNeverLaunched(t, f, terminal)
			if present(cgroup) || present(namespace) {
				t.Fatal("kernel objects survived the settlement")
			}
		})
	}
}
