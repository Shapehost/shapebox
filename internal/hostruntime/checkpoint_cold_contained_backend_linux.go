//go:build linux

package hostruntime

import (
	"context"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func verifyContainedHelperDead(p PersistentOwnership) error {
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || strings.TrimSpace(string(raw)) != p.BootID {
		return ErrRecoveryRequired
	}
	return recoveryDead(p.Helper)
}
func containedLeaf(fd int, expected ObjectIdentity) error {
	obj, st, e := ownershipObjectFD(fd)
	if e != nil || obj != expected || st.Uid != 0 || st.Mode&0022 != 0 {
		return ErrRecoveryRequired
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return ErrRecoveryRequired
	}
	dup, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(dup), "contained leaf")
	entries, e := f.ReadDir(257)
	f.Close()
	if e != nil && e != io.EOF {
		return e
	}
	if len(entries) > 256 {
		return ErrRecoveryRequired
	}
	for _, v := range entries {
		if v.IsDir() {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func containedPopulated(fd int) (bool, error) {
	f, e := unix.Openat(fd, "cgroup.events", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return false, e
	}
	file := os.NewFile(uintptr(f), "events")
	defer file.Close()
	raw, e := io.ReadAll(io.LimitReader(file, 4097))
	if e != nil || len(raw) > 4096 {
		return false, ErrRecoveryRequired
	}
	found := false
	value := false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "populated" {
			if found || (fields[1] != "0" && fields[1] != "1") {
				return false, ErrRecoveryRequired
			}
			found = true
			value = fields[1] == "1"
		}
	}
	if !found {
		return false, ErrRecoveryRequired
	}
	return value, nil
}
func validateContainedResources(ctx context.Context, p Profile, prepared PersistentOwnership, a PersistentContainment) error {
	if !a.ValidFor(prepared) {
		return ErrRecoveryRequired
	}
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	r, e := inspectRecoveryResourcesMode(ctx, p, prepared, nil, true)
	if r != nil {
		defer r.close()
	}
	if e != nil {
		return e
	}
	return containedLeaf(int(r.cgroup.Fd()), prepared.Cgroup)
}
func terminateContainedResources(ctx context.Context, p Profile, prepared PersistentOwnership, a PersistentContainment, commandSHA string) (coldContainedDrainProof, error) {
	var z coldContainedDrainProof
	if !a.ValidFor(prepared) {
		return z, ErrRecoveryRequired
	}
	lock, e := poolLock(ctx)
	if e != nil {
		return z, e
	}
	defer lock.Close()
	dir := filepath.Join(p.Workspace, "checkpoint-cold-contained-recovery")
	var proof coldContainedDrainProof
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "empty.json"))
	empty := e == nil
	if e != nil && !os.IsNotExist(e) {
		return z, e
	}
	if empty {
		if decode(raw, &proof) != nil || proof.Version != 1 || proof.CommandSHA256 != commandSHA || snapshotHash(proof.Prepared) != snapshotHash(prepared) || proof.Containment != a || !ownershipTime(proof.KillRequestedAt) || !ownershipTime(proof.DrainedAt) || proof.DrainedAt.Before(proof.KillRequestedAt) {
			return z, ErrRecoveryRequired
		}
		if e = verifyContainedProofRecords(p.Workspace, commandSHA, proof); e != nil {
			return z, e
		}
		if e = verifyContainedHelperDead(prepared); e != nil {
			return z, e
		}
	}
	r, e := inspectRecoveryResourcesMode(ctx, p, prepared, nil, !empty)
	if r != nil {
		defer r.close()
	}
	if e != nil {
		return z, e
	}
	if !empty {
		fd := int(r.cgroup.Fd())
		if e = containedLeaf(fd, prepared.Cgroup); e != nil {
			return z, e
		}
		kill := coldContainedKill{1, commandSHA, a.SHA256(), time.Now().UTC()}
		if raw, e = readCheckpointCleanupFile(filepath.Join(dir, "kill-request.json")); e == nil {
			var prior coldContainedKill
			if decode(raw, &prior) != nil || prior.Version != 1 || prior.CommandSHA256 != commandSHA || prior.ContainmentSHA256 != a.SHA256() || !ownershipTime(prior.RequestedAt) {
				return z, ErrRecoveryRequired
			}
			kill = prior
		} else if !os.IsNotExist(e) {
			return z, e
		}
		if e = ctx.Err(); e != nil {
			return z, e
		}
		if e = writeColdRecoveryExact(dir, "kill-request.json", kill); e != nil {
			return z, e
		}
		if e = killContainedLeaf(ctx, r.cgroup, prepared.Cgroup, func() error { return writeColdRecoveryExact(dir, "kill-issued.json", kill) }); e != nil {
			return z, e
		}
		if e = recoveryNamespaceUnused(ctx, prepared.Namespace, int(r.namespace.Fd())); e != nil {
			return z, e
		}
		proof = coldContainedDrainProof{1, commandSHA, prepared, a, kill.RequestedAt, time.Now().UTC()}
		if e = ctx.Err(); e != nil {
			return z, e
		}
		if e = writeColdRecoveryExact(dir, "empty.json", proof); e != nil {
			return z, e
		}
	}
	if e = drainRecoveryResources(ctx, p, prepared, r); e != nil {
		return z, e
	}
	return proof, nil
}

// killContainedLeaf never resolves a PID or writes an ancestor cgroup.
func killContainedLeaf(ctx context.Context, leaf *os.File, expected ObjectIdentity, issued func() error) error {
	if leaf == nil || issued == nil {
		return ErrInvalid
	}
	fd := int(leaf.Fd())
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := containedLeaf(fd, expected); e != nil {
		return e
	}
	k, e := unix.Openat(fd, "cgroup.kill", unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	n, e := unix.Write(k, []byte("1"))
	unix.Close(k)
	if e != nil {
		return e
	}
	if n != 1 {
		return io.ErrShortWrite
	}
	if e = issued(); e != nil {
		return e
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		if e = wait.Err(); e != nil {
			return e
		}
		if e = containedLeaf(fd, expected); e != nil {
			return e
		}
		pop, e := containedPopulated(fd)
		if e != nil {
			return e
		}
		if !pop {
			return recoveryEmptyCgroup(leaf)
		}
		if e = waitTick(wait); e != nil {
			return e
		}
	}
}
