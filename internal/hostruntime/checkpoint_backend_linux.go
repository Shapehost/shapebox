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
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

func CurrentCheckpointCompatibility(ctx context.Context, p Profile) (checkpoint.Compatibility, error) {
	var c checkpoint.Compatibility
	if persistentNetworkMode(p) != "isolated_no_nic" && persistentNetworkMode(p) != "restricted_ipv4_egress" {
		return c, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return c, e
	}
	boot, e := generationRead("/proc/sys/kernel/random/boot_id", 128)
	if e != nil {
		return c, fmt.Errorf("checkpoint compatibility boot: %w", e)
	}
	host, e := generationRead("/etc/machine-id", 128)
	if e != nil {
		return c, fmt.Errorf("checkpoint compatibility host: %w", e)
	}
	cpu, e := generationRead("/proc/cpuinfo", 4<<20)
	if e != nil {
		return c, fmt.Errorf("checkpoint compatibility CPU read: %w", e)
	}
	cpuHash, e := cpuIdentity(cpu)
	if e != nil {
		return c, fmt.Errorf("checkpoint compatibility CPU identity: %w", e)
	}
	var micro []string
	for _, line := range strings.Split(string(cpu), "\n") {
		a, b, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(a) == "microcode" {
			micro = append(micro, strings.TrimSpace(b))
		}
	}
	// Missing microcode reporting is explicit and stable, not a fabricated version.
	microHash := sha256.Sum256([]byte("proc-cpuinfo-microcode-v1\n" + strings.Join(micro, "\n")))
	var u unix.Utsname
	if e = unix.Uname(&u); e != nil {
		return c, e
	}
	fc, e := checkpointBinaryVersion(ctx, p.Firecracker, "Firecracker")
	if e != nil {
		return c, fmt.Errorf("checkpoint compatibility Firecracker version: %w", e)
	}
	jailer, e := checkpointBinaryVersion(ctx, p.Jailer, "Jailer")
	if e != nil {
		return c, fmt.Errorf("checkpoint compatibility Jailer version: %w", e)
	}
	layout, _ := json.Marshal(struct {
		Version                                 int
		Root, Data, Vsock, Network, ClockPolicy string
		CID                                     int
	}{1, "/root.ext4", "/data.ext4", "/vsock.sock", persistentNetworkMode(p), "guest-clock-sync-v1", 3})
	layoutHash := sha256.Sum256(layout)
	// Version output is observed from pinned executable descriptors; binary hashes
	// are separately bound by the command/profile.
	c = checkpoint.Compatibility{Architecture: runtime.GOARCH, HostID: generationDigest([]byte(strings.TrimSpace(string(host)))), HostBootID: strings.TrimSpace(string(boot)), HostKernel: unix.ByteSliceToString(u.Release[:]) + " " + unix.ByteSliceToString(u.Version[:]), CPUFingerprintSHA256: cpuHash, MicrocodeFingerprintSHA256: hex.EncodeToString(microHash[:]), FirecrackerVersion: fc, JailerVersion: jailer, DeviceLayoutSHA256: hex.EncodeToString(layoutHash[:])}
	if !c.Valid() {
		return checkpoint.Compatibility{}, fmt.Errorf("checkpoint compatibility final validation: %w", ErrRecoveryRequired)
	}
	return c, nil
}

func (s *persistentSession) checkpointPaused(ctx context.Context) error {
	if s.stopped || s.pidfd < 0 || s.jailfd < 0 {
		return ErrRecoveryRequired
	}
	if exited, e := s.pidfdExited(); e != nil || exited {
		return ErrRecoveryRequired
	}
	v, e := s.client.Inspect(ctx)
	if e != nil || v.State != "Paused" || v.VMMVersion != "1.16.0" {
		return ErrRecoveryRequired
	}
	if e = verifyRuntimeIsolation(s.proc, s.jail, s.cg, s.ns, s.p, &s.evidence); e != nil {
		return e
	}
	if exited, e := s.pidfdExited(); e != nil || exited {
		return ErrRecoveryRequired
	}
	return nil
}
func checkpointSpace(p Profile, capture bool) error {
	var fs unix.Statfs_t
	if e := unix.Statfs(p.Workspace, &fs); e != nil {
		return e
	}
	return checkpointDiskCapacity(fs, p, capture)
}

func checkpointDiskCapacity(fs unix.Statfs_t, p Profile, capture bool) error {
	// Restore creates the work and jail directories, a disk pair, private
	// memory and state files, then the boot copies in the prepared jail.
	inodes := persistentBootInodes(p, false) + 2
	// A full capture exists both in private capture staging and committed store.
	need := uint64(p.RuntimeShape().MemoryMiB+p.RuntimeShape().DiskMiB+64) << 20
	if capture {
		need *= 2
		// The capture directory and its four files coexist with the
		// publication directory, its four files and the manifest. The
		// two temporary Firecracker outputs are unlinked before publish.
		inodes = (1 + 4) + (1 + 4 + 1)
	}
	if !writableRuntimeXFS(fs, inodes) || fs.Bavail < uint64(need)/uint64(fs.Bsize)+1 {
		return ErrRecoveryRequired
	}
	return nil
}
func (s *persistentSession) CaptureCheckpoint(ctx context.Context, id string, expected checkpoint.Compatibility) (out *checkpointCapture, err error) {
	// The manager calls this after the durable suspend intent: every return
	// names its step for the typed suspend cause (CKP-105 follow-up S1). A
	// step that tagged itself (pauseAndSnapshot) keeps its own name.
	stage := "pre_pause"
	defer func() {
		if err != nil {
			err = checkpointSuspendFailure(stage, err)
		}
	}()
	if !operationPattern.MatchString(id) || !expected.Valid() {
		return nil, ErrInvalid
	}
	actual, e := CurrentCheckpointCompatibility(ctx, s.p)
	if e != nil || actual != expected {
		return nil, errors.Join(ErrRecoveryRequired, e)
	}
	if e = checkpointSpace(s.p, true); e != nil {
		return nil, e
	}
	if _, e = s.Inspect(ctx); e != nil {
		return nil, e
	}
	parent := filepath.Join(s.p.Workspace, "checkpoint-captures")
	if e = os.Mkdir(parent, 0700); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if e = trusted(parent, true); e != nil {
		return nil, e
	}
	dir := filepath.Join(parent, id)
	if e = os.Mkdir(dir, 0700); e != nil {
		return nil, e
	}
	if e = syncDir(parent); e != nil {
		return nil, e
	}
	actual, e = CurrentCheckpointCompatibility(ctx, s.p)
	if e != nil || actual != expected {
		return nil, ErrRecoveryRequired
	}
	ready, e := guestRequest(ctx, s.vsock, guestprotocol.Request{Version: 1, ID: "checkpoint-clock-capability", Op: "ready"})
	if e != nil || !checkpointClockReady(ready, "checkpoint-clock-capability", s.evidence.GuestBootID) {
		return nil, fmt.Errorf("checkpoint clock capability: %w", ErrRecoveryRequired)
	}
	networkState, e := s.CheckpointNetwork(ctx)
	if e != nil {
		return nil, e
	}
	// From this point every failure retains the intent/capture and never resumes.
	memName, stateName := "checkpoint-"+id+"-memory.bin", "checkpoint-"+id+"-state.bin"
	outputsAbsent := func() error {
		for _, n := range []string{memName, stateName} {
			var st unix.Stat_t
			if unix.Fstatat(s.jailfd, n, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
				return ErrRecoveryRequired
			}
		}
		return nil
	}
	if e = pauseAndSnapshot(ctx, s.client, s.checkpointPaused, outputsAbsent, firecracker.SnapshotPaths{MemoryPath: "/" + memName, StatePath: "/" + stateName}); e != nil {
		return nil, e
	}
	stage = "copy"
	out = &checkpointCapture{Network: networkState}
	capture := out
	defer func() {
		if err != nil {
			_ = capture.Close()
		}
	}()
	names := []string{"root.ext4", "data.ext4", memName, stateName}
	destinations := []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName}
	limits := []int64{s.p.RuntimeShape().DiskMiB << 20, s.p.RuntimeShape().DiskMiB << 20, s.p.RuntimeShape().MemoryMiB << 20, 64 << 20}
	artifacts := []*checkpoint.Artifact{&out.Artifacts.Root, &out.Artifacts.Data, &out.Artifacts.Memory, &out.Artifacts.State}
	for i, name := range names {
		var src *os.File
		var seal retainedDiskSeal
		if i < 2 {
			src, seal, e = openRetainedDisk(s.jailfd, name, s.p.UID, limits[i])
		} else {
			src, seal, e = openCheckpointOutput(s.jailfd, name, s.p.UID, s.p.GID, limits[i])
		}
		if e != nil {
			return nil, e
		}
		if i < 2 {
			want := s.ownership.RootDisk
			if i == 1 {
				want = s.ownership.DataDisk
			}
			if seal.Device != want.Device || seal.Inode != want.Inode {
				src.Close()
				return nil, ErrRecoveryRequired
			}
		}
		if e = src.Sync(); e != nil {
			src.Close()
			return nil, e
		}
		dst, e := os.OpenFile(filepath.Join(dir, destinations[i]), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			src.Close()
			return nil, e
		}
		if i < 2 {
			e = unix.IoctlFileClone(int(dst.Fd()), int(src.Fd()))
		} else {
			_, e = io.CopyBuffer(dst, &checkpointContextReader{ctx, io.NewSectionReader(src, 0, seal.Bytes+1)}, make([]byte, 64<<10))
		}
		src.Close()
		if e == nil {
			e = ctx.Err()
		}
		if e == nil {
			e = dst.Sync()
		}
		if e != nil {
			dst.Close()
			return nil, e
		}
		st, e := dst.Stat()
		if e != nil || st.Size() != seal.Bytes {
			dst.Close()
			return nil, ErrRecoveryRequired
		}
		h, e := hashRetained(ctx, dst, retainedDiskSeal{Bytes: seal.Bytes})
		if e != nil {
			dst.Close()
			return nil, e
		}
		if i == 2 && h.Bytes != s.p.RuntimeShape().MemoryMiB<<20 {
			dst.Close()
			return nil, ErrRecoveryRequired
		}
		*artifacts[i] = checkpoint.Artifact{Bytes: h.Bytes, SHA256: h.SHA256}
		if _, e = dst.Seek(0, io.SeekStart); e != nil {
			dst.Close()
			return nil, e
		}
		out.files[i] = dst
		if i >= 2 {
			var current unix.Stat_t
			if e = unix.Fstatat(s.jailfd, name, &current, unix.AT_SYMLINK_NOFOLLOW); e != nil || uint64(current.Dev) != seal.Device || current.Ino != seal.Inode || current.Nlink != 1 {
				return nil, ErrRecoveryRequired
			}
			if e = unix.Unlinkat(s.jailfd, name, 0); e != nil {
				return nil, e
			}
			if e = unix.Fsync(s.jailfd); e != nil {
				return nil, e
			}
		}
	}
	stage = "final_paused"
	if e = s.checkpointPaused(ctx); e != nil {
		return nil, e
	}
	stage = "copy"
	if e = syncDir(dir); e != nil {
		return nil, e
	}
	return out, nil
}

type checkpointContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *checkpointContextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	n, err := r.r.Read(p)
	// CopyBuffer writes returned data before checking the error. Discard
	// late bytes even with EOF, but keep a real source failure visible.
	if canceled := r.ctx.Err(); canceled != nil {
		if err != nil && err != io.EOF {
			return 0, err
		}
		return 0, canceled
	}
	return n, err
}

func (s *persistentSession) CheckpointRuntimeIdentity(ctx context.Context) (checkpoint.RuntimeIdentity, error) {
	var z checkpoint.RuntimeIdentity
	if e := ctx.Err(); e != nil {
		return z, e
	}
	if s.pidfd < 0 || s.stopped {
		return z, ErrRecoveryRequired
	}
	// A record or object that could not be read proves no mismatch: those
	// errors carry errRuntimeIdentityUnread, so the suspend residue owner
	// observation reads them as Unknown, not as a foreign identity (LNX-23).
	// Every caller still sees ErrRecoveryRequired or the raw error, as before.
	launch, e := readPersistentLaunched(s.p.Workspace, s.id)
	if e != nil {
		return z, fmt.Errorf("%w: %w: %w", ErrRecoveryRequired, errRuntimeIdentityUnread, e)
	}
	if launch.Validate(s.ownership) != nil {
		return z, ErrRecoveryRequired
	}
	// The pidfd and waiter belong to the child created by this command.
	// A valid record for another live PID cannot establish that child's
	// identity. Keep residue undecided until both sources agree.
	if s.command == nil || s.command.Process == nil || s.command.Process.Pid != launch.Process.PID {
		return z, errors.Join(ErrRecoveryRequired, errRuntimeIdentityUnread)
	}
	process, e := ownershipProcess(launch.Process.PID)
	if e != nil {
		return z, fmt.Errorf("%w: %w: %w", ErrRecoveryRequired, errRuntimeIdentityUnread, e)
	}
	if process != launch.Process {
		return z, ErrRecoveryRequired
	}
	cgfd, e := openOwnershipPath(s.cg, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return z, fmt.Errorf("%w: %w", errRuntimeIdentityUnread, e)
	}
	defer unix.Close(cgfd)
	cg, _, e := ownershipObjectFD(cgfd)
	if e != nil {
		return z, fmt.Errorf("%w: %w: %w", ErrRecoveryRequired, errRuntimeIdentityUnread, e)
	}
	if cg != s.ownership.Cgroup {
		return z, ErrRecoveryRequired
	}
	if exited, e := s.pidfdExited(); e != nil {
		// Still ErrRecoveryRequired; the owner observation reads the probe
		// failure as Unknown, not as a foreign identity (LNX-23).
		return z, fmt.Errorf("%w: %w", ErrRecoveryRequired, e)
	} else if exited {
		return z, ErrRecoveryRequired
	}
	return checkpoint.RuntimeIdentity{OperationID: s.id, CommandSHA256: s.ownership.CommandSHA256, HostBootID: s.ownership.BootID, PID: process.PID, StartTicks: process.StartTicks, CgroupDevice: cg.Device, CgroupInode: cg.Inode}, nil
}
func (s *persistentSession) CheckpointExit(ctx context.Context) (checkpoint.RuntimeIdentity, error) {
	id, e := s.CheckpointRuntimeIdentity(ctx)
	if e != nil {
		return id, e
	}
	// The identity check may have raced cancellation. Once Stop starts,
	// finish the owned wait and cleanup before recording an exit.
	if e = ctx.Err(); e != nil {
		return checkpoint.RuntimeIdentity{}, e
	}
	if e = s.Stop(); e != nil {
		return checkpoint.RuntimeIdentity{}, e
	}
	if !s.processExited || !s.stopped {
		return checkpoint.RuntimeIdentity{}, ErrRecoveryRequired
	}
	exited := id
	s.checkpointExit = &exited
	return id, nil
}

// checkpointSourceExit reports the identity CheckpointExit proved gone. It is
// never true for a session that was not stopped through CheckpointExit.
func (s *persistentSession) checkpointSourceExit() (checkpoint.RuntimeIdentity, bool) {
	if s.checkpointExit == nil || !s.stopped || !s.processExited {
		return checkpoint.RuntimeIdentity{}, false
	}
	return *s.checkpointExit, true
}

func checkpointBinaryVersion(ctx context.Context, a Artifact, name string) (string, error) {
	fd, e := unix.Open(a.Path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return "", e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 128<<20 {
		return "", ErrRecoveryRequired
	}
	h, e := hashRetained(ctx, f, retainedDiskSeal{Bytes: st.Size()})
	if e != nil || h.SHA256 != a.SHA256 {
		return "", ErrRecoveryRequired
	}
	call, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(call, "/proc/self/fd/3", "--version")
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{}
	cmd.WaitDelay = time.Second
	var stdout, stderr checkpointVersionBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if e = cmd.Run(); e != nil {
		return "", e
	}
	return checkpointVersionOutput(name, stdout.String())
}

type checkpointVersionBuffer struct{ buffer bytes.Buffer }

func (b *checkpointVersionBuffer) String() string { return b.buffer.String() }

func (b *checkpointVersionBuffer) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > 1024 {
		return 0, ErrRecoveryRequired
	}
	return b.buffer.Write(p)
}

func startCheckpointPersistentSession(ctx context.Context, p Profile, id, commandSHA string, m checkpoint.Manifest, artifactRoot string, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (persistentBackend, error) {
	if !m.Valid() || !operationPattern.MatchString(id) || !digestPattern.MatchString(commandSHA) || persistentNetworkMode(p) != m.Source.NetworkMode || m.Resources != p.RuntimeShape() || !checkpointProfileMatches(p, m) {
		return nil, ErrInvalid
	}
	current, e := observe(ctx, p)
	if e != nil || current != m.Compatibility {
		return nil, ErrRecoveryRequired
	}
	if e = checkpointSpace(p, false); e != nil {
		return nil, e
	}
	store, e := checkpoint.OpenReader(artifactRoot)
	if e != nil {
		return nil, e
	}
	defer store.Close()
	verified, e := store.Verify(ctx, m.CheckpointID, m.SHA256())
	if e != nil || !verified.Equal(m) {
		return nil, ErrRecoveryRequired
	}
	// Reopen through protected no-follow ancestry, then independently hash every
	// pinned descriptor against the already verified immutable manifest.
	if e = trusted(artifactRoot, true); e != nil {
		return nil, e
	}
	root, e := unix.Open(artifactRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	defer unix.Close(root)
	dir, e := unix.Openat(root, m.CheckpointID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	defer unix.Close(dir)
	artifacts := []checkpoint.Artifact{m.Artifacts.Root, m.Artifacts.Data, m.Artifacts.Memory, m.Artifacts.State}
	names := []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName}
	var files [4]*os.File
	defer func() {
		for _, f := range files {
			if f != nil {
				f.Close()
			}
		}
	}()
	for i, n := range names {
		f, seal, e := openRetainedDisk(dir, n, 0, artifacts[i].Bytes)
		if e != nil {
			return nil, e
		}
		files[i] = f
		h, e := hashRetained(ctx, f, seal)
		if e != nil || h.Bytes != artifacts[i].Bytes || h.SHA256 != artifacts[i].SHA256 {
			return nil, ErrRecoveryRequired
		}
	}
	return copyCheckpointPayloadAndBoot(ctx, p, id, commandSHA, m, files, nil)
}

// transitionLaunchCompatibility is CurrentCheckpointCompatibility in the
// product. Only package tests replace it, to drive the real guarded boot on a
// host whose Firecracker binaries are fixtures (CKP-108 D3).
var transitionLaunchCompatibility = CurrentCheckpointCompatibility

// The retained descriptors are supplied by the verified preparation session.
// There is no path reopen or caller-controlled artifact root on this entry.
func startTransitionCheckpointPinned(ctx context.Context, p Profile, c TransitionResumeCommand, pins *transitionPayloadPins, beforeSpawn func(context.Context) error) (persistentBackend, error) {
	if !c.Valid() || pins == nil || beforeSpawn == nil || c.ProfileSHA256 != profileHash(p) || c.Manifest.Resources != p.RuntimeShape() || !checkpointProfileMatches(p, c.Manifest) {
		return nil, ErrInvalid
	}
	current, err := transitionLaunchCompatibility(ctx, p)
	if err != nil || current != c.CurrentCompatibility {
		return nil, ErrRecoveryRequired
	}
	if err = checkpointSpace(p, false); err != nil {
		return nil, err
	}
	if err = pins.Revalidate(ctx); err != nil {
		return nil, err
	}
	return copyCheckpointPayloadAndBoot(ctx, p, c.Identity.OperationID, c.SHA256(), c.Manifest, pins.files, beforeSpawn)
}
func copyCheckpointPayloadAndBoot(ctx context.Context, p Profile, id, commandSHA string, m checkpoint.Manifest, files [4]*os.File, beforeSpawn func(context.Context) error) (persistentBackend, error) {
	var e error
	artifacts := []checkpoint.Artifact{m.Artifacts.Root, m.Artifacts.Data, m.Artifacts.Memory, m.Artifacts.State}
	for _, file := range files {
		if file == nil {
			return nil, ErrRecoveryRequired
		}
	}
	parent := filepath.Join(p.Workspace, "persistent-disks")
	if e = os.Mkdir(parent, 0700); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if e = trusted(parent, true); e != nil {
		return nil, e
	}
	work := filepath.Join(parent, id)
	if e = os.Mkdir(work, 0700); e != nil {
		return nil, e
	}
	jail := filepath.Join(work, "jails", "firecracker", id, "root")
	if e = os.MkdirAll(jail, 0700); e != nil {
		return nil, e
	}
	destinations := []string{"root.ext4", "data.ext4", "checkpoint-memory.bin", "checkpoint-state.bin"}
	for i, n := range destinations {
		out, e := os.OpenFile(filepath.Join(jail, n), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, e
		}
		if i < 2 {
			e = unix.IoctlFileClone(int(out.Fd()), int(files[i].Fd()))
		} else {
			_, e = io.CopyBuffer(out, &checkpointContextReader{ctx, io.NewSectionReader(files[i], 0, artifacts[i].Bytes+1)}, make([]byte, 64<<10))
		}
		if e == nil {
			var h retainedDiskSeal
			h, e = hashRetained(ctx, out, retainedDiskSeal{Bytes: artifacts[i].Bytes})
			if e == nil && h.SHA256 != artifacts[i].SHA256 {
				e = ErrRecoveryRequired
			}
		}
		if e == nil && i < 2 {
			e = out.Chown(int(p.UID), int(p.GID))
		}
		if e == nil {
			mode := os.FileMode(0600)
			if i >= 2 {
				mode = 0444
			}
			e = out.Chmod(mode)
		}
		if e == nil {
			e = out.Sync()
		}
		out.Close()
		if e != nil {
			return nil, e
		}
	}
	for d := jail; ; d = filepath.Dir(d) {
		if e = syncDir(d); e != nil {
			return nil, e
		}
		if d == p.Workspace {
			break
		}
	}
	// Prepared restore storage is never reused after an uncertain launch. Memory
	// remains a private independent inode until the restored runtime is deleted.
	return startPersistentSessionGuardedBoot(ctx, p, id, commandSHA, true, &m, false, beforeSpawn)
}

// Firecracker chooses creation mode for these two newly created outputs. Pin and
// validate the exact owned inode before normalizing it to private 0600.
func openCheckpointOutput(dir int, name string, uid, gid uint32, max int64) (*os.File, retainedDiskSeal, error) {
	var z retainedDiskSeal
	fd, e := unix.Openat2(dir, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, z, e
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uid || st.Gid != gid || st.Nlink != 1 || st.Size <= 0 || st.Size > max || st.Mode&0022 != 0 {
		f.Close()
		return nil, z, ErrRecoveryRequired
	}
	if e = f.Chmod(0600); e != nil {
		f.Close()
		return nil, z, e
	}
	return f, retainedDiskSeal{Device: uint64(st.Dev), Inode: st.Ino, Bytes: st.Size}, nil
}

func checkpointProfileMatches(p Profile, m checkpoint.Manifest) bool {
	if m.Source.KernelSHA256 != p.Kernel.SHA256 || m.Source.RootFSSHA256 != p.RootFS.SHA256 || m.Source.DataDiskSHA256 != p.DataDisk.SHA256 || m.Source.FirecrackerSHA256 != p.Firecracker.SHA256 || m.Source.JailerSHA256 != p.Jailer.SHA256 {
		return false
	}
	if p.Initrd == nil {
		return m.Source.InitrdSHA256 == ""
	}
	return m.Source.InitrdSHA256 == p.Initrd.SHA256
}

// checkpointPauser is the part of the Firecracker client a capture uses after
// its last guest request. It has no Resume: a capture never resumes the guest.
type checkpointPauser interface {
	Pause(context.Context) error
	CreateFullSnapshot(context.Context, firecracker.SnapshotPaths) error
}

// pauseAndSnapshot pauses the guest, proves it paused, checks that the output
// names are absent and writes one full snapshot. Each failure is final: the
// caller retains the intent and never resumes. Pause, the paused check and the
// snapshot create carry host-authored details for the helper's suspend
// failure event (W3″: a cut snapshot create left no helper reason).
//
// Each step also names itself (CheckpointSuspendFailure): pause, paused_check,
// outputs_absent or snapshot_create.
func pauseAndSnapshot(ctx context.Context, client checkpointPauser, paused func(context.Context) error, outputsAbsent func() error, paths firecracker.SnapshotPaths) error {
	timer := suspendTimerFrom(ctx)
	timer.enter(SuspendStagePause)
	if e := client.Pause(ctx); e != nil {
		return checkpointSuspendFailure("pause", withHostDetail("checkpoint pause", e))
	}
	if e := paused(ctx); e != nil {
		return checkpointSuspendFailure("paused_check", withHostDetail("checkpoint paused check", e))
	}
	if e := outputsAbsent(); e != nil {
		return checkpointSuspendFailure("outputs_absent", e)
	}
	timer.enter(SuspendStageSnapshotCreate)
	if e := client.CreateFullSnapshot(ctx, paths); e != nil {
		return checkpointSuspendFailure("snapshot_create", withHostDetail("checkpoint snapshot create", e))
	}
	timer.enter(SuspendStageCaptureCopy)
	return nil
}

type checkpointLoader interface {
	LoadSnapshot(context.Context, firecracker.LoadSnapshot) error
	Resume(context.Context) error
}

func loadCheckpointPaused(ctx context.Context, client checkpointLoader, verify func(context.Context) error) error {
	return loadCheckpointPausedNetwork(ctx, client, verify, nil)
}
func loadCheckpointPausedNetwork(ctx context.Context, client checkpointLoader, verify func(context.Context) error, network []firecracker.NetworkOverride) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := client.LoadSnapshot(ctx, firecracker.LoadSnapshot{MemoryPath: "/checkpoint-memory.bin", StatePath: "/checkpoint-state.bin", ClockRealtime: false, VsockPath: "/vsock.sock", NetworkOverrides: network}); e != nil {
		return e
	}
	if e := verify(ctx); e != nil {
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	return client.Resume(ctx)
}

var checkpointFirecrackerExit = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{9} \[anonymous-instance:main\] Firecracker exiting successfully\. exit_code=0$`)

func checkpointVersionOutput(name, output string) (string, error) {
	expected := name + " v1.16.0"
	text := strings.TrimSpace(output)
	if text == expected {
		return expected, nil
	}
	if name != "Firecracker" {
		return "", ErrRecoveryRequired
	}
	first, tail, ok := strings.Cut(text, "\n")
	if !ok || first != expected || !checkpointFirecrackerExit.MatchString(strings.TrimSpace(tail)) {
		return "", ErrRecoveryRequired
	}
	return expected, nil
}
