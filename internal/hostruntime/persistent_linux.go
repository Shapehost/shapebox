//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func persistentLock(path string) (*os.File, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, ErrBusy
	}
	return f, nil
}
func persistentAdmission(p Profile, retained int, inodes uint64) error {
	if e := checkFenceResidue(p); e != nil {
		return e
	}
	if os.Geteuid() != 0 || runtime.NumCPU() < 1 {
		return ErrInvalid
	}
	var fs unix.Statfs_t
	if e := unix.Statfs(p.Workspace, &fs); e != nil {
		return e
	}
	if !writableRuntimeXFS(fs, inodes) || fs.Bavail*uint64(fs.Bsize) < (uint64(p.RuntimeShape().DiskMiB+p.RuntimeShape().SnapshotMiB)+uint64(retained)*uint64(p.RuntimeShape().SnapshotMiB))<<20 {
		return errors.New("persistent runtime requires writable XFS with profile disk headroom")
	}
	b, e := os.ReadFile("/proc/meminfo")
	if e != nil {
		return e
	}
	if !hostMemoryAvailable(b, p.RuntimeShape().MemoryBudgetMiB()) {
		return fmt.Errorf("persistent runtime requires %dMiB available memory", p.RuntimeShape().MemoryBudgetMiB()+256)
	}
	var diskBytes int64
	for _, a := range []Artifact{p.RootFS, p.DataDisk} {
		s, e := os.Stat(a.Path)
		if e != nil {
			return e
		}
		diskBytes += s.Size()
	}
	if diskBytes > p.RuntimeShape().DiskMiB<<20 {
		return errors.New("retained root and data disks exceed runtime profile logical budget")
	}
	return nil
}

type persistentSession struct {
	restoreNetworkStage                            *PersistentNetworkStage
	restoreNetworkRequest                          *guestprotocol.NetworkRebindRequest
	ownership                                      PersistentOwnership
	launched                                       LaunchedOwnership // retained only by the original helper
	network                                        *PersistentNetwork
	p                                              Profile
	id, work, jail, cg, namespace, ns, proc, vsock string
	command                                        *exec.Cmd
	pidfd                                          int
	pidfdPoll                                      pidfdPoller // nil: the real poll (LNX-23 tests inject EINTR)
	jailfd                                         int
	client                                         *firecracker.Client
	done                                           chan error
	netCreated                                     bool
	cgOwned                                        bool
	serial                                         *serialBound
	evidence                                       Evidence
	stopped                                        bool
	waitStarted                                    bool
	processExited                                  bool
	processWaitErr                                 error
	forceSignalRequested                           bool
	// exitRequested is set once the helper has asked the guest to shut
	// down; exitClass is the last reported VMM exit class (INS-04).
	exitRequested bool
	exitClass     string
	// checkpointExit is the exact runtime identity CheckpointExit proved gone.
	checkpointExit *checkpoint.RuntimeIdentity
	// unspawned: this guarded boot's unspawned record (CKP-108) may exist; the
	// spawn commit clears it just before command.Start.
	unspawned bool
	// Keep the exact unspawned record for replay if the spawn started no child.
	unspawnedRecord *persistentUnspawned
	verification    *stopVerificationAttempt
}

func startPersistentSession(ctx context.Context, p Profile, id, commandSHA string) (persistentBackend, error) {
	return startPersistentSessionMode(ctx, p, id, commandSHA, false)
}
func startPreparedPersistentSession(ctx context.Context, p Profile, id, commandSHA string) (persistentBackend, error) {
	return startPersistentSessionMode(ctx, p, id, commandSHA, true)
}
func startPersistentSessionMode(ctx context.Context, p Profile, id, commandSHA string, prepared bool) (persistentBackend, error) {
	return startPersistentSessionBoot(ctx, p, id, commandSHA, prepared, nil)
}
func startPersistentSessionBoot(ctx context.Context, p Profile, id, commandSHA string, prepared bool, restore *checkpoint.Manifest) (result persistentBackend, err error) {
	return startPersistentSessionContainedBoot(ctx, p, id, commandSHA, prepared, restore, false)
}
func startContainedPreparedPersistentSession(ctx context.Context, p Profile, id, commandSHA string) (persistentBackend, error) {
	return startPersistentSessionContainedBoot(ctx, p, id, commandSHA, true, nil, true)
}
func startPersistentSessionContainedBoot(ctx context.Context, p Profile, id, commandSHA string, prepared bool, restore *checkpoint.Manifest, containment bool) (result persistentBackend, err error) {
	return startPersistentSessionGuardedBoot(ctx, p, id, commandSHA, prepared, restore, containment, nil)
}
func (s *persistentSession) prepareLaunchWorkspace(ctx context.Context, prepared bool) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	parent := filepath.Dir(s.work)
	if e := os.Mkdir(parent, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(parent)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return ErrRecoveryRequired
	}
	paths := []string{s.cg, s.ns}
	if !prepared {
		paths = append(paths, s.work)
	} else if e = preparedWorkSafe(s.p, s.id); e != nil {
		return e
	}
	for _, path := range paths {
		if e = absent(path); e != nil {
			return e
		}
	}
	if !prepared {
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = os.Mkdir(s.work, 0700); e != nil {
			return e
		}
	}
	return nil
}

func startPersistentSessionGuardedBoot(ctx context.Context, p Profile, id, commandSHA string, prepared bool, restore *checkpoint.Manifest, containment bool, beforeSpawn func(context.Context) error) (result persistentBackend, err error) {
	launch := DefaultLaunchStageMetrics.begin(restore != nil, nil)
	// Registered first so the timer sees the final error after cleanup (OPS-10).
	defer func() { launch.finish(err) }()
	stage := launch.enter("runtime_cgroup")
	defer func() {
		if restore != nil {
			err = checkpointResumeFailure(stage, err)
		}
	}()
	s := &persistentSession{p: p, id: id, pidfd: -1, jailfd: -1, serial: &serialBound{}, namespace: "ac-persistent-" + id, cg: filepath.Join(persistentCgroup, id)}
	s.ns = "/run/netns/" + s.namespace
	s.work = filepath.Join(p.Workspace, "persistent-disks", id)
	if _, _, e := verifyDelegatedCgroups(ctx, p); e != nil {
		return nil, e
	}
	b, e := os.ReadFile(persistentCgroup + "/cgroup.subtree_control")
	if e != nil {
		return nil, e
	}
	for _, controller := range []string{"cpu", "memory", "pids"} {
		if !containsWord(string(b), controller) {
			return nil, errors.New("persistent cgroup delegation missing")
		}
	}
	stage = launch.enter("runtime_workspace")
	if e = s.prepareLaunchWorkspace(ctx, prepared); e != nil {
		return nil, e
	}
	defer func() {
		if err != nil {
			launch.beforeCleanup()
			if restore != nil {
				err = checkpointResumeFailure(stage, err)
			}
			// Once protected preparation may exist, preserve the original
			// cgroup/network/backing pins for separately authorized terminal
			// recovery. Only the owned child is stopped and reaped here.
			if beforeSpawn != nil {
				_, preparedErr := os.Lstat(filepath.Join(p.Workspace, "persistent-ownership", id+".prepared.json"))
				if containment || !os.IsNotExist(preparedErr) {
					// CKP-108: while the unspawned record exists no child
					// ever existed (the guard or the call refused), so the
					// preparation is drained to the state never_launched
					// accepts. A failed settlement keeps the record and the
					// pins; never_launched completes it.
					if !containment && s.unspawned && s.command != nil && s.command.Process == nil {
						settleErr := s.settleUnspawnedBoot(ctx)
						if settleErr == nil {
							result = nil
							return
						}
						err = errors.Join(err, settleErr)
					}
					err = errors.Join(err, s.stopOwnedProcess())
					result = s
					return
				}
			}
			stopErr := s.Stop()
			if stopErr == nil {
				stopErr = s.clearUnspawnedAfterStop()
			}
			err = errors.Join(err, stopErr)
			if stopErr != nil {
				result = s
			}
		}
	}()
	var files *damageStage
	original := ctx
	if containment && beforeSpawn != nil {
		if !prepared || restore != nil {
			return nil, ErrRecoveryRequired
		}
		files, e = newDamageStage(p, id)
		if e != nil {
			return nil, e
		}
		defer files.close()
		ctx = files.copyContext(ctx)
	}
	stage = launch.enter("runtime_artifacts")
	launch.artifactBudget(ctx)
	fc, jailer := filepath.Join(s.work, "firecracker"), filepath.Join(s.work, "jailer")
	for _, item := range []struct {
		a    Artifact
		path string
		role artifactItem
	}{{p.Firecracker, fc, itemFirecracker}, {p.Jailer, jailer, itemJailer}} {
		launch.artifact(artifactCopy, item.role)
		if e = copyPinned(ctx, item.a, item.path, 0555, 0, 0); e != nil {
			return nil, e
		}
	}
	launch.artifact(artifactSetup, itemWorkspace)
	base := filepath.Join(s.work, "jails")
	s.jail = filepath.Join(base, "firecracker", id, "root")
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	if e = os.MkdirAll(s.jail, 0700); e != nil {
		return nil, e
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	for _, item := range bootArtifacts(p) {
		dest := filepath.Join(s.jail, item.name)
		if item.name == "vmlinux" || item.name == "initrd" {
			role := itemKernel
			if item.name == "initrd" {
				role = itemInitrd
			}
			launch.artifact(artifactCopy, role)
			e = copyPinned(ctx, item.a, dest, 0600, p.UID, p.GID)
		} else if !prepared {
			verify := artifactRootVerify
			if item.name == "data.ext4" {
				verify = artifactDataVerify
			}
			e = reflinkPinnedTimed(ctx, item.a, dest, p.UID, p.GID, unix.IoctlFileClone, launch, verify, artifactLimit(p, item.a))
		}
		if e != nil {
			return nil, e
		}
	}
	ctx = original
	launch.artifact(artifactSync, itemDirectories)
	if e = syncLaunchDirectories(ctx, s.jail, p.Workspace); e != nil {
		return nil, e
	}
	launch.artifact(artifactSetup, itemWorkspace)
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	s.jailfd, e = unix.Open(s.jail, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	// N3, LNX-18 (a): only a fresh create's window (no prepared work, no
	// checkpoint, no containment) is pinned, and only its kernel-object
	// steps (the namespace and the network) run with the owner lock
	// inherited by their children; nothing after them does.
	windowLock := createWindowLock(ctx)
	ctx = context.WithValue(ctx, createWindowLockKey{}, (*os.File)(nil))
	window := ctx
	if n3Rules.PinBeforeKernel && !prepared && restore == nil && !containment && beforeSpawn == nil {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		if e = s.recordCreateKernelIntent(commandSHA); e != nil {
			return nil, e
		}
		window = withCreateWindowLock(ctx, windowLock)
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	stage = launch.enter("runtime_network")
	if e = fixedCommand(window, "netns", "add", s.namespace); e != nil {
		return nil, e
	}
	s.netCreated = true
	if persistentNetworkMode(p) == "restricted_ipv4_egress" {
		// Restores use the checkpoint's own runtime profile, so a restored guest
		// keeps exactly the limits its source was admitted with.
		s.network, e = newProfilePersistentNetwork(p, id, s.namespace)
		if e != nil {
			return nil, e
		}
		if restore != nil {
			if restore.Network == nil {
				return nil, ErrRecoveryRequired
			}
			stage, e := s.network.SetupForRestorePreferringFreshSlot(ctx, p.UID, restore.Network.Config.Slot)
			if e != nil {
				return nil, e
			}
			s.restoreNetworkStage = &stage
			if e = s.prepareCheckpointNetwork(ctx, *restore, commandSHA); e != nil {
				return nil, e
			}
		} else if e = s.network.Setup(window, p.UID); e != nil {
			return nil, fmt.Errorf("persistent network setup: %w", e)
		}
	}
	s.command = exec.Command(jailer, "--id", id, "--exec-file", fc, "--uid", strconv.FormatUint(uint64(p.UID), 10), "--gid", strconv.FormatUint(uint64(p.GID), 10), "--chroot-base-dir", base, "--netns", s.ns, "--", "--api-sock", "/api.socket")
	s.command.Env = []string{}
	s.command.Stdout = s.serial
	s.command.Stderr = s.serial
	s.command.WaitDelay = time.Second
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	stage = launch.enter("runtime_preparation")
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	cgFile, created, createErr := createRuntimeCgroup(ctx, persistentCgroup, id, p.RuntimeShape())
	s.cgOwned = created
	if createErr != nil {
		return nil, createErr
	}
	if e = ctx.Err(); e != nil {
		cgFile.Close()
		return nil, e
	}
	if e = bindRuntimeCgroup(s.command, cgFile); e != nil {
		cgFile.Close()
		return nil, e
	}
	if beforeSpawn != nil {
		// CKP-108: durable proof, until the spawn commit, that no child of
		// this launch exists. It precedes the prepared record.
		if e = s.recordUnspawned(commandSHA); e != nil {
			cgFile.Close()
			return nil, e
		}
	}
	if e = s.prepareOwnership(ctx, commandSHA, cgFile); e != nil {
		cgFile.Close()
		return nil, e
	}
	if containment {
		var attestation PersistentContainment
		if e = s.recordContainment(cgFile, &attestation); e != nil {
			cgFile.Close()
			return nil, e
		}
		if beforeSpawn != nil {
			beforeSpawn = s.guardDamageSpawn(attestation, files, beforeSpawn)
		}
	}

	stage = launch.enter("runtime_spawn")
	if e = ctx.Err(); e != nil {
		cgFile.Close()
		return nil, e
	}
	// CKP-12: keep a durable, bounded, escaped console tail of this runtime.
	// Set before the spawn, so no copy goroutine observes the field change.
	s.serial.tail = openConsoleTail(p.Workspace, id)
	e = startGuardedPersistentCommand(ctx, s.command, beforeSpawn, s.releaseUnspawned)
	cgFile.Close()
	if e != nil {
		// CKP-108: a failed spawn commit or command.Start left no child, so
		// the launch is still unspawned; re-record that before the deferred
		// settlement runs. Contained attempts instead retain the launch
		// hold and never recreate evidence by reopening a workspace path.
		if !containment && beforeSpawn != nil && !s.unspawned && s.unspawnedRecord != nil && s.command.Process == nil {
			e = errors.Join(e, s.restoreUnspawnedAfterFailedStart())
		}
		return nil, e
	}
	s.done = make(chan error, 1)
	s.pidfd, e = unix.PidfdOpen(s.command.Process.Pid, 0)
	if e != nil {
		return nil, e
	}
	s.proc = "/proc/" + strconv.Itoa(s.command.Process.Pid)
	ownedRoot := "/proc/self/fd/" + strconv.Itoa(s.jailfd)
	s.vsock = ownedRoot + "/vsock.sock"
	s.client, e = firecracker.New(ownedRoot+"/api.socket", 2*time.Second)
	if e != nil {
		return nil, e
	}
	stage = launch.enter("runtime_api")
	ready, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	for {
		if _, e = s.client.Inspect(ready); e == nil {
			break
		}
		if e = waitTick(ready); e != nil {
			return nil, e
		}
	}
	stage = launch.enter("runtime_launch_receipt")
	if e = s.recordLaunchedOwnership(); e != nil {
		return nil, e
	}
	stage = launch.enter("snapshot_load")
	if restore != nil {
		verify := s.checkpointPaused
		var overrides []firecracker.NetworkOverride
		if s.restoreNetworkStage != nil {
			overrides = []firecracker.NetworkOverride{{IfaceID: "eth0", HostDevName: "tap0"}}
			verify = func(c context.Context) error {
				if e := s.checkpointPaused(c); e != nil {
					return e
				}
				return s.network.VerifyClosedForRestore(c, *s.restoreNetworkStage)
			}
		}
		if e = loadCheckpointPausedNetwork(ctx, s.client, verify, overrides); e != nil {
			return nil, e
		}
	} else {
		if e = s.client.ConfigureMachine(ctx, firecracker.MachineConfig{VCPUCount: int(p.RuntimeShape().VCPUs), MemSizeMiB: int(p.RuntimeShape().MemoryMiB)}); e != nil {
			return nil, e
		}
		bootSource, e := persistentBootSource(p)
		if e != nil {
			return nil, e
		}
		if e = s.client.ConfigureBoot(ctx, bootSource); e != nil {
			return nil, e
		}
		for _, d := range []firecracker.Drive{{DriveID: "root", PathOnHost: "/root.ext4", IsRootDevice: true}, {DriveID: "data", PathOnHost: "/data.ext4"}} {
			if e = s.client.ConfigureDrive(ctx, d); e != nil {
				return nil, e
			}
		}
		if e = s.client.ConfigureVsock(ctx, firecracker.Vsock{GuestCID: 3, UDSPath: "/vsock.sock"}); e != nil {
			return nil, e
		}
		if s.network != nil {
			cfg := s.network.GuestConfig()
			if e = s.client.ConfigureNetwork(ctx, firecracker.NetworkInterface{IfaceID: "eth0", HostDevName: cfg.TapName, GuestMAC: cfg.MAC}); e != nil {
				return nil, e
			}
		}
		if e = s.client.Start(ctx); e != nil {
			return nil, e
		}

	}
	stage = launch.enter("guest_ready")
	guestCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var checkpointReady guestprotocol.Response
	for {
		r, e := guestRequest(guestCtx, s.vsock, guestprotocol.Request{Version: 1, ID: "persistent-ready", Op: "ready"})
		if e == nil && containsWord(strings.Join(r.Capabilities, " "), "exec-v1") {
			if restore != nil && !checkpointClockReady(r, "persistent-ready", restore.Source.GuestBootID) {
				return nil, fmt.Errorf("checkpoint restored clock capability: %w", ErrRecoveryRequired)
			}
			checkpointReady = r
			break
		}
		if e = waitTick(guestCtx); e != nil {
			return nil, e
		}
	}
	stage = launch.enter("clock_sync")
	if restore != nil {
		clockCtx, clockCancel := context.WithTimeout(ctx, 3*time.Second)
		e = checkpointSyncClock(clockCtx, func(c context.Context, q guestprotocol.Request) (guestprotocol.Response, error) {
			return guestRequest(c, s.vsock, q)
		}, time.Now)
		clockCancel()
		if e != nil {
			return nil, fmt.Errorf("checkpoint guest clock synchronization: %w", e)
		}
	}
	stage = launch.enter("guest_identity")
	boot, e := guestExec(ctx, s.vsock, "boot-id", []string{"/bin/busybox", "cat", "/proc/sys/kernel/random/boot_id"})
	if e != nil {
		return nil, e
	}
	s.evidence.NetworkRebind = checkpointNetworkReady(checkpointReady, "persistent-ready", strings.TrimSpace(string(boot)))
	s.evidence.GuestReady = true
	s.evidence.GuestBootID = strings.TrimSpace(string(boot))
	if restore != nil && s.evidence.GuestBootID != restore.Source.GuestBootID {
		return nil, ErrRecoveryRequired
	}
	stage = launch.enter("network_rebind")
	if restore != nil && restore.Network != nil {
		if e = s.activateCheckpointNetwork(ctx, checkpointReady, *restore); e != nil {
			return nil, e
		}
	}
	stage = launch.enter("block_probe")
	out, e := guestExec(ctx, s.vsock, "persistent-block", []string{"/bin/busybox", "sh", "-c", `set -eu; test -b /dev/vdb; /bin/busybox awk '$1=="/dev/vdb" && $2=="/data" {f=1} END {exit !f}' /proc/mounts; printf '%s\n' "$1" > /data/persistent-probe; /bin/busybox sync; /bin/busybox cat /data/persistent-probe`, "probe", id})
	if e != nil || string(out) != id+"\n" {
		return nil, errors.New("persistent block probe failed")
	}
	s.evidence.BlockProbeVerified = true
	stage = launch.enter("network_probe")
	if s.network != nil {
		s.evidence.Network, e = s.network.Probe(ctx, s.vsock)
		if e != nil || !persistentNetworkPassed(s.evidence.Network) || !s.evidence.Network.appliedLimitsMatch(s.p.RuntimeShape()) {
			stage := "network"
			if s.evidence.Network != nil {
				stage = s.evidence.Network.FailedStage
			}
			failure := errors.Join(fmt.Errorf("persistent network qualification failed at %s", stage), e)
			if restore != nil {
				failure = &CheckpointResumeFailure{Stage: "network_probe", Probe: stage, Err: failure}
			}
			return nil, failure
		}
	}
	stage = launch.enter("runtime_inspect")
	if _, e = s.Inspect(ctx); e != nil {
		return nil, e
	}
	return s, nil
}
func (s *persistentSession) Inspect(ctx context.Context) (Evidence, error) {
	if s.stopped || s.pidfd < 0 {
		return s.evidence, ErrRecoveryRequired
	}
	exited, e := s.pidfdExited()
	if e != nil {
		return s.evidence, ErrRecoveryRequired
	}
	if exited {
		// A readable pidfd is an exited owner: classify it, still fail closed.
		return s.evidence, s.vmmExitError()
	}
	instance, e := s.client.Inspect(ctx)
	if e != nil || instance.State != "Running" || instance.VMMVersion != "1.16.0" {
		return s.evidence, ErrRecoveryRequired
	}
	s.evidence.VMState = instance.State
	if e = verifyRuntime(s.proc, s.jail, s.cg, s.ns, s.p, &s.evidence); e != nil {
		return s.evidence, e
	}
	if s.serial.over() {
		return s.evidence, errors.New("serial output bound exceeded")
	}
	if exited, e = s.pidfdExited(); e != nil {
		return s.evidence, ErrRecoveryRequired
	} else if exited {
		return s.evidence, s.vmmExitError()
	}
	return s.evidence, nil
}

// stopOwnedProcess releases process/client handles only. It never removes the
// prepared cgroup, namespace, network claim, disk, or ownership journals.
func (s *persistentSession) stopOwnedProcess() error {
	if s.done != nil && !s.processExited {
		s.beginOwnedWait()
		if !s.observeOwnedExit(0) {
			s.forceSignalRequested = true
			if s.pidfd >= 0 {
				_ = unix.PidfdSendSignal(s.pidfd, unix.SIGTERM, nil, 0)
			} else {
				_ = s.command.Process.Signal(unix.SIGTERM)
			}
			if !s.observeOwnedExit(2 * time.Second) {
				if s.pidfd >= 0 {
					_ = unix.PidfdSendSignal(s.pidfd, unix.SIGKILL, nil, 0)
				} else {
					_ = s.command.Process.Kill()
				}
				if !s.observeOwnedExit(5 * time.Second) {
					return ErrRecoveryRequired
				}
			}
		}
	}
	if s.processExited {
		// The owner is reaped and its leaf still exists: record why it ended.
		s.vmmExit()
	}
	if s.pidfd >= 0 {
		unix.Close(s.pidfd)
		s.pidfd = -1
	}
	if s.client != nil {
		s.client.Close()
	}
	return nil
}

func (s *persistentSession) Stop() error {
	// Even an unsuccessful later cleanup breaks the original observation.
	if s.verification != nil {
		s.verification.spent = true
		if s.verification.storageVerified {
			return ErrRecoveryRequired
		}
	}
	if s.stopped {
		return nil
	}
	// Account for process exit, network removal and disk sync when
	// bounding the final reads. Never cancel cleanup on a lost caller or
	// shorten the independent 15s network deadline below.
	stopCtx, finish := context.WithTimeout(context.Background(), persistentStopBudget)
	defer finish()
	if err := s.stopOwnedProcess(); err != nil {
		return err
	}
	if b, e := os.ReadFile(s.cg + "/cgroup.procs"); e == nil && len(strings.TrimSpace(string(b))) != 0 {
		return ErrRecoveryRequired
	} else if e != nil && !os.IsNotExist(e) {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if s.network != nil {
		if e := s.network.Close(ctx); e != nil {
			return e
		}
	}
	if s.netCreated {
		if e := fixedCommand(ctx, "netns", "delete", s.namespace); e != nil {
			return e
		}
		s.netCreated = false
	} else if _, e := os.Lstat(s.ns); e == nil {
		return ErrRecoveryRequired
	} else if !os.IsNotExist(e) {
		return e
	}
	if s.network != nil {
		if e := s.network.VerifyGone(ctx); e != nil {
			return e
		}
	}
	if s.cgOwned {
		if e := os.Remove(s.cg); e != nil && !os.IsNotExist(e) {
			return e
		}
		s.cgOwned = false
	} else if _, e := os.Lstat(s.cg); !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	if s.jail != "" {
		for _, name := range []string{"root.ext4", "data.ext4"} {
			if e := syncPersistentDisk(filepath.Join(s.jail, name), s.done == nil, s.p.RuntimeShape().DiskMiB<<20); e != nil {
				return e
			}
		}
	}
	if e := verifyPersistentSources(stopCtx, s.p); e != nil {
		return e
	}
	if e := syncDir(s.work); e != nil {
		return e
	}
	if s.jailfd >= 0 {
		unix.Close(s.jailfd)
		s.jailfd = -1
	}
	s.stopped = true
	return nil
}

// The jailed UID can mutate disk directory entries; never follow links or open
// a FIFO while root flushes retained images after the owned process exits.
func syncPersistentDisk(path string, allowMissing bool, sizes ...int64) error {
	maximum := int64(256 << 20)
	if len(sizes) > 1 {
		return ErrInvalid
	}
	if len(sizes) == 1 {
		maximum = sizes[0]
	}
	if maximum < 1 || maximum > 1<<40 {
		return ErrInvalid
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		if allowMissing && os.IsNotExist(e) {
			return nil
		}
		return e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > maximum {
		return errors.New("unsafe retained disk")
	}
	return f.Sync()
}

// commit runs after the launch guard, before command.Start. A commit
// failure leaves the child unstarted (CKP-108: the spawn commit).
func startGuardedPersistentCommand(ctx context.Context, command *exec.Cmd, beforeSpawn func(context.Context) error, commit ...func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if beforeSpawn != nil {
		if err := beforeSpawn(ctx); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, step := range commit {
		if err := step(); err != nil {
			return err
		}
	}
	// Releasing the unspawned record can block on filesystem sync.
	if err := ctx.Err(); err != nil {
		return err
	}
	return command.Start()
}

// persistentLockAt is persistentLock of the pinned directory dir (SEC-90
// slice 5f): a fresh open file description of it, opened below its
// descriptor, so the lock is released when the returned file is closed.
func persistentLockAt(dir *os.File) (*os.File, error) {
	f, e := openJournalBeneath(dir, ".")
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, ErrBusy
	}
	return f, nil
}

// syncLaunchDirectories flushes the jail up through its workspace. A sync
// can outlive the deadline, including the final one before kernel setup.
func syncLaunchDirectories(ctx context.Context, jail, workspace string) error {
	rel, err := filepath.Rel(workspace, jail)
	if err != nil || !filepath.IsAbs(workspace) || filepath.Clean(workspace) != workspace ||
		filepath.Clean(jail) != jail || !filepath.IsLocal(rel) || rel == "." {
		return ErrInvalid
	}
	for dir := jail; ; dir = filepath.Dir(dir) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := syncDir(dir); err != nil {
			return err
		}
		if dir == workspace {
			return ctx.Err()
		}
	}
}
