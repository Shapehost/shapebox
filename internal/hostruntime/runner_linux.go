//go:build linux

package hostruntime

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type LinuxRunner struct{}

func (LinuxRunner) Run(parent context.Context, p Profile, id string) (evidence Evidence, runErr error) {
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	if os.Geteuid() != 0 || len(id) != 32 {
		return evidence, errors.New("invalid privileged runtime request")
	}
	if b, e := hex.DecodeString(id); e != nil || len(b) != 16 || strings.ToLower(id) != id {
		return evidence, errors.New("invalid operation id")
	}
	if _, _, e := verifyDelegatedCgroups(ctx, p); e != nil {
		return evidence, e
	}
	controllers, err := os.ReadFile(cgroupParent + "/cgroup.subtree_control")
	if err != nil {
		return evidence, errors.New("reserved delegated cgroup parent required")
	}
	for _, name := range []string{"cpu", "memory", "pids"} {
		if !containsWord(string(controllers), name) {
			return evidence, errors.New("cgroup controller not delegated")
		}
	}
	cg := filepath.Join(cgroupParent, id)
	if e := absent(cg); e != nil {
		return evidence, e
	}
	namespace := "ac-smoke-" + id
	if p.qualificationNetwork {
		namespace = "ac-qualification-" + id
	}
	nsPath := "/run/netns/" + namespace
	runs := filepath.Join(p.Workspace, "runs")
	if err = os.Mkdir(runs, 0700); err != nil && !os.IsExist(err) {
		return evidence, err
	}
	info, err := os.Lstat(runs)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedByCurrentUser(info) {
		return evidence, errors.New("invalid runs directory")
	}
	work := filepath.Join(runs, id)
	for _, path := range []string{work, cg, nsPath} {
		if err = absent(path); err != nil {
			return evidence, err
		}
	}
	if err = os.Mkdir(work, 0700); err != nil {
		return evidence, err
	}
	var command *exec.Cmd
	pidfd := -1
	netCreated := false
	var network *smokeNetwork
	var poolNetwork *PersistentNetwork
	processStarted := false
	cgOwned := false
	serial := &serialBound{}
	defer func() {
		clean := true
		if processStarted {
			if pidfd >= 0 {
				_ = unix.PidfdSendSignal(pidfd, unix.SIGTERM, nil, 0)
			} else {
				_ = command.Process.Signal(unix.SIGTERM)
			}
			done := make(chan error, 1)
			go func() { done <- command.Wait() }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				if pidfd >= 0 {
					_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
				} else {
					_ = command.Process.Kill()
				}
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					clean = false
				}
			}
		}
		if pidfd >= 0 {
			unix.Close(pidfd)
		}
		if !netCreated {
			if _, e := os.Lstat(nsPath); e == nil || !os.IsNotExist(e) {
				clean = false
			}
		}
		if data, e := os.ReadFile(cg + "/cgroup.procs"); e == nil && strings.TrimSpace(string(data)) != "" {
			clean = false
		} else if e != nil && !os.IsNotExist(e) {
			clean = false
		}
		if clean {
			var checkErr error
			clean, checkErr = finishSmokeChecks(ctx, p, evidence.Storage, func(cleanupCtx context.Context) bool {
				clean := true
				if poolNetwork != nil {
					if e := poolNetwork.Close(cleanupCtx); e != nil {
						clean = false
					}
				}
				if network != nil {
					if e := network.cleanup(cleanupCtx); e != nil {
						clean = false
					}
				}
				if netCreated && clean {
					if e := fixedCommand(cleanupCtx, "netns", "delete", namespace); e != nil {
						clean = false
					}
				}
				if poolNetwork != nil && clean {
					if e := poolNetwork.VerifyGone(cleanupCtx); e != nil {
						clean = false
					}
				}
				if cgOwned {
					if e := os.Remove(cg); e != nil && !os.IsNotExist(e) {
						clean = false
					}
				} else if _, e := os.Lstat(cg); !os.IsNotExist(e) {
					clean = false
				}
				return clean
			})
			if checkErr != nil {
				runErr = errors.Join(runErr, checkErr)
			}
			if clean {
				if e := os.RemoveAll(work); e != nil {
					clean = false
				}
				if clean {
					if e := syncDir(runs); e != nil {
						clean = false
					}
				}
			}
		}
		if network != nil && network.lock != nil {
			network.lock.Close()
			network.lock = nil
		}
		evidence.CleanupVerified = clean
		if !clean {
			runErr = errors.Join(runErr, errors.New("runtime cleanup incomplete; resources retained"))
		}
	}()
	evidence.Storage, err = probeStorage(ctx, work)
	if err != nil {
		return evidence, err
	}
	fc := filepath.Join(work, "firecracker")
	jailer := filepath.Join(work, "jailer")
	for _, item := range []struct {
		a    Artifact
		path string
	}{{p.Firecracker, fc}, {p.Jailer, jailer}} {
		if err = copyPinned(ctx, item.a, item.path, 0555, 0, 0); err != nil {
			return evidence, err
		}
	}
	jailBase := filepath.Join(work, "jails")
	jail := filepath.Join(jailBase, "firecracker", id, "root")
	if err = os.MkdirAll(jail, 0700); err != nil {
		return evidence, err
	}
	if err = stageSmokeBoot(ctx, p, jail, unix.IoctlFileClone); err != nil {
		return evidence, err
	}
	evidence.Storage.RootImageCloned = true
	evidence.Storage.DataImageCloned = true
	if err = fixedCommand(ctx, "netns", "add", namespace); err != nil {
		return evidence, err
	}
	netCreated = true
	if p.RestrictedNetwork {
		if p.qualificationNetwork {
			poolNetwork, err = newProfilePersistentNetwork(p, id, namespace)
			if err == nil {
				err = poolNetwork.Setup(ctx, p.UID)
			}
		} else {
			network = newSmokeNetwork(id, namespace)
			network.limits = p.RuntimeShape().EffectiveNetworkLimits()
			err = network.setup(ctx, p.UID)
		}
		if err != nil {
			return evidence, err
		}
	}
	command = exec.Command(jailer, "--id", id, "--exec-file", fc, "--uid", strconv.FormatUint(uint64(p.UID), 10), "--gid", strconv.FormatUint(uint64(p.GID), 10), "--chroot-base-dir", jailBase, "--netns", nsPath, "--", "--api-sock", "/api.socket")
	command.Stdout = serial
	command.Stderr = serial
	command.Env = []string{}
	command.WaitDelay = time.Second
	cgFile, created, e := createRuntimeCgroup(ctx, cgroupParent, id, p.RuntimeShape())
	cgOwned = created
	if e != nil {
		return evidence, e
	}
	if e = ctx.Err(); e != nil {
		cgFile.Close()
		return evidence, e
	}
	if e = bindRuntimeCgroup(command, cgFile); e != nil {
		cgFile.Close()
		return evidence, e
	}
	err = startGuardedPersistentCommand(ctx, command, nil)
	cgFile.Close()
	if err != nil {
		return evidence, err
	}
	processStarted = true
	pidfd, err = unix.PidfdOpen(command.Process.Pid, 0)
	if err != nil {
		return evidence, errors.New("pidfd unavailable")
	}
	proc := "/proc/" + strconv.Itoa(command.Process.Pid)
	apiPath := proc + "/root/api.socket"
	vsock := proc + "/root/vsock.sock"
	client, err := firecracker.New(apiPath, 2*time.Second)
	if err != nil {
		return evidence, err
	}
	defer client.Close()
	startCtx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	for {
		if _, err = client.Inspect(startCtx); err == nil {
			break
		}
		if serial.over() {
			return evidence, errors.New("serial limit exceeded")
		}
		if err = waitTick(startCtx); err != nil {
			return evidence, errors.New("VMM API readiness deadline")
		}
	}
	if err = client.ConfigureMachine(ctx, firecracker.MachineConfig{VCPUCount: int(p.RuntimeShape().VCPUs), MemSizeMiB: int(p.RuntimeShape().MemoryMiB)}); err != nil {
		return evidence, err
	}
	bootSource, err := normalBootSource(p)
	if err != nil {
		return evidence, err
	}
	if err = client.ConfigureBoot(ctx, bootSource); err != nil {
		return evidence, err
	}
	for _, drive := range []firecracker.Drive{{DriveID: "root", PathOnHost: "/root.ext4", IsRootDevice: true}, {DriveID: "data", PathOnHost: "/data.ext4"}} {
		if err = client.ConfigureDrive(ctx, drive); err != nil {
			return evidence, err
		}
	}
	if err = client.ConfigureVsock(ctx, firecracker.Vsock{GuestCID: 3, UDSPath: "/vsock.sock"}); err != nil {
		return evidence, err
	}
	if p.RestrictedNetwork {
		mac := "06:00:0a:fa:00:02"
		if poolNetwork != nil {
			mac = poolNetwork.GuestConfig().MAC
		}
		if err = client.ConfigureNetwork(ctx, firecracker.NetworkInterface{IfaceID: "eth0", HostDevName: "tap0", GuestMAC: mac}); err != nil {
			return evidence, err
		}
	}
	if err = client.Start(ctx); err != nil {
		return evidence, err
	}
	readyCtx, readyStop := context.WithTimeout(ctx, 45*time.Second)
	defer readyStop()
	var networkReady guestprotocol.Response
	for {
		response, e := guestRequest(readyCtx, vsock, guestprotocol.Request{Version: 1, ID: "ready", Op: "ready"})
		if e == nil && containsWord(strings.Join(response.Capabilities, " "), "exec-v1") {
			networkReady = response
			break
		}
		if serial.over() {
			return evidence, errors.New("serial limit exceeded")
		}
		if err = waitTick(readyCtx); err != nil {
			return evidence, errors.New("guest readiness deadline")
		}
	}
	evidence.GuestReady = true
	boot, err := guestExec(ctx, vsock, "boot-id", []string{"/bin/busybox", "cat", "/proc/sys/kernel/random/boot_id"})
	if err != nil {
		return evidence, err
	}
	evidence.GuestBootID = strings.TrimSpace(string(boot))
	evidence.NetworkRebind = checkpointNetworkReady(networkReady, "ready", evidence.GuestBootID)
	out, err := guestExec(ctx, vsock, "block-probe", []string{"/bin/busybox", "sh", "-c", `set -eu; test -b /dev/vdb; /bin/busybox awk '$1=="/dev/vdb" && $2=="/data" {found=1} END {exit !found}' /proc/mounts; printf '%s\n' "$1" > /data/helper-probe; /bin/busybox sync; /bin/busybox cat /data/helper-probe`, "probe", id})
	if err != nil || string(out) != id+"\n" {
		return evidence, errors.New("guest block probe failed")
	}
	evidence.BlockProbeVerified = true
	if network != nil || poolNetwork != nil {
		if poolNetwork != nil {
			evidence.Network, err = poolNetwork.Probe(ctx, vsock)
			if err == nil && !qualificationNetworkPassed(evidence.Network) {
				err = ErrRecoveryRequired
			}
		} else {
			evidence.Network, err = network.probe(ctx, vsock)
		}
		if err == nil && !evidence.Network.appliedLimitsMatch(p.RuntimeShape()) {
			return evidence, ErrRecoveryRequired
		}
		if err != nil {
			return evidence, err
		}
	}
	instance, err := client.Inspect(ctx)
	if err != nil || instance.State != "Running" || instance.VMMVersion != "1.16.0" {
		return evidence, errors.New("unexpected VMM identity or state")
	}
	evidence.VMState = instance.State
	if err = verifyRuntime(proc, jail, cg, nsPath, p, &evidence); err != nil {
		return evidence, err
	}
	if serial.over() {
		return evidence, errors.New("serial limit exceeded")
	}
	return evidence, nil
}

// The disposable jail has no live guest or network yet. Finish both
// independent disk clones and their destination checks before copying
// the optional initrd, claiming either clone or allowing deferred cleanup.
// Persistent boot has its own sequential crash recovery contract.
func stageSmokeBoot(ctx context.Context, p Profile, jail string, clone func(int, int) error) error {
	items := bootArtifacts(p)
	kernel, disks := items[0], items[1:3]
	if err := copyPinned(ctx, kernel.a, filepath.Join(jail, kernel.name), 0600, p.UID, p.GID); err != nil {
		return err
	}
	if err := joinDiskChecks(ctx, func(ctx context.Context, role int) error {
		item := disks[role-rootDiskRole]
		return reflinkPinned(ctx, item.a, filepath.Join(jail, item.name), p.UID, p.GID, clone, artifactLimit(p, item.a))
	}); err != nil {
		return err
	}
	for _, item := range items[3:] {
		if err := copyPinned(ctx, item.a, filepath.Join(jail, item.name), 0600, p.UID, p.GID); err != nil {
			return err
		}
	}
	return nil
}

// finishSmokeChecks keeps teardown independent of request cancellation. Hashing
// both source disks is part of qualification and uses the remaining run budget,
// even when teardown consumed its entire allowance. A failed hash must fail the
// smoke without preventing removal of the disposable workspace.
func finishSmokeChecks(ctx context.Context, p Profile, storage *StorageEvidence, teardown func(context.Context) bool) (clean bool, checkErr error) {
	cleanupCtx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	if !teardown(cleanupCtx) {
		return false, nil
	}
	if storage == nil || !storage.RootImageCloned || !storage.DataImageCloned {
		return true, nil
	}
	// Only start the pair after teardown. Wait for both workers even if
	// the run expires, so no reader can outlive the qualification.
	if err := verifyObservationDisks(ctx, p); err != nil {
		checkErr = errors.New("source image changed or could not be verified")
	}
	storage.SourceImagesUnchanged = checkErr == nil
	return true, checkErr
}
