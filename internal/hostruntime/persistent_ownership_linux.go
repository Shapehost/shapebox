//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func ownershipObjectFD(fd int) (ObjectIdentity, unix.Stat_t, error) {
	var st unix.Stat_t
	if e := unix.Fstat(fd, &st); e != nil {
		return ObjectIdentity{}, st, e
	}
	obj := ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}
	if !obj.Valid() {
		return obj, st, ErrRecoveryRequired
	}
	return obj, st, nil
}
func openOwnershipPath(path string, flags int) (int, error) {
	return unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
}
func ownershipDirectory(path string, uid, gid uint32) (ObjectIdentity, error) {
	fd, e := openOwnershipPath(path, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return ObjectIdentity{}, e
	}
	defer unix.Close(fd)
	obj, st, e := ownershipObjectFD(fd)
	if e != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uid || st.Gid != gid || st.Mode&0777 != 0700 {
		return ObjectIdentity{}, ErrRecoveryRequired
	}
	return obj, nil
}
func ownershipDiskAt(dir int, name string, uid, gid uint32, maximum int64) (ObjectIdentity, int64, error) {
	if name != "root.ext4" && name != "data.ext4" {
		return ObjectIdentity{}, 0, ErrInvalid
	}
	fd, e := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return ObjectIdentity{}, 0, e
	}
	defer unix.Close(fd)
	obj, st, e := ownershipObjectFD(fd)
	if e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uid || st.Gid != gid || st.Nlink != 1 || st.Size <= 0 || st.Size > maximum {
		return ObjectIdentity{}, 0, ErrRecoveryRequired
	}
	return obj, st.Size, nil
}
func parseOwnershipProcessStat(raw []byte, pid int) (ProcessIdentity, error) {
	if len(raw) == 0 || len(raw) > 4096 || pid <= 1 {
		return ProcessIdentity{}, ErrRecoveryRequired
	}
	first := bytes.IndexByte(raw, ' ')
	last := bytes.LastIndex(raw, []byte(") "))
	if first < 1 || last <= first+1 || raw[first+1] != '(' {
		return ProcessIdentity{}, ErrRecoveryRequired
	}
	got, e := strconv.Atoi(string(raw[:first]))
	if e != nil || got != pid {
		return ProcessIdentity{}, ErrRecoveryRequired
	}
	fields := strings.Fields(string(raw[last+2:]))
	if len(fields) < 20 || len(fields[0]) != 1 {
		return ProcessIdentity{}, ErrRecoveryRequired
	}
	ticks, e := strconv.ParseUint(fields[19], 10, 64)
	if e != nil || ticks == 0 {
		return ProcessIdentity{}, ErrRecoveryRequired
	}
	return ProcessIdentity{PID: pid, StartTicks: ticks}, nil
}
func ownershipProcess(pid int) (ProcessIdentity, error) {
	file, e := os.OpenFile("/proc/"+strconv.Itoa(pid)+"/stat", os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return ProcessIdentity{}, e
	}
	defer file.Close()
	raw, e := io.ReadAll(io.LimitReader(file, 4097))
	if e != nil {
		return ProcessIdentity{}, e
	}
	return parseOwnershipProcessStat(raw, pid)
}
func ownershipPIDAlive(fd int) error {
	if exited, e := pidfdExited(fd, nil); e != nil || exited {
		return ErrRecoveryRequired
	}
	return nil
}
func ownershipProcObject(path string, flags int) (ObjectIdentity, unix.Stat_t, error) {
	// These are intentional kernel procfs magic links, fenced by a live child
	// pidfd before and after capture; arbitrary filesystem links use openat2.
	fd, e := unix.Open(path, flags|unix.O_CLOEXEC, 0)
	if e != nil {
		return ObjectIdentity{}, unix.Stat_t{}, e
	}
	defer unix.Close(fd)
	return ownershipObjectFD(fd)
}

// ownershipNamespace pins the root-owned network namespace bound at path:
// its nsfs (dev, inode) and its never-reused namespace cookie (LNX-22,
// persistent_namespace_cookie_linux.go), read from the same descriptor.
func ownershipNamespace(path string) (ObjectIdentity, uint64, error) {
	fd, e := openOwnershipPath(path, unix.O_RDONLY)
	if e != nil {
		return ObjectIdentity{}, 0, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	ns, st, e := ownershipObjectFD(fd)
	var fs unix.Statfs_t
	fse := unix.Fstatfs(fd, &fs)
	if e != nil || fse != nil || fs.Type != unix.NSFS_MAGIC || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return ObjectIdentity{}, 0, ErrRecoveryRequired
	}
	cookie, e := namespaceCookie(f)
	if e != nil {
		return ObjectIdentity{}, 0, e
	}
	return ns, cookie, nil
}

func (s *persistentSession) prepareOwnership(ctx context.Context, commandSHA string, cgroupFD *os.File) error {
	if os.Geteuid() != 0 || s.jailfd < 0 || cgroupFD == nil || !digestPattern.MatchString(commandSHA) {
		return ErrRecoveryRequired
	}
	work, e := ownershipDirectory(s.work, 0, uint32(os.Getegid()))
	if e != nil {
		return e
	}
	jail, e := ownershipDirectory(s.jail, 0, uint32(os.Getegid()))
	if e != nil {
		return e
	}
	pinned, jst, e := ownershipObjectFD(s.jailfd)
	if e != nil || pinned != jail || jst.Mode&unix.S_IFMT != unix.S_IFDIR || jst.Uid != 0 || jst.Gid != uint32(os.Getegid()) || jst.Mode&0777 != 0700 {
		return ErrRecoveryRequired
	}
	maximum := s.p.RuntimeShape().DiskMiB << 20
	root, rootSize, e := ownershipDiskAt(s.jailfd, "root.ext4", s.p.UID, s.p.GID, maximum)
	if e != nil {
		return e
	}
	data, dataSize, e := ownershipDiskAt(s.jailfd, "data.ext4", s.p.UID, s.p.GID, maximum)
	if e != nil {
		return e
	}
	if root == data || rootSize > maximum-dataSize {
		return ErrRecoveryRequired
	}
	for _, check := range []struct {
		path string
		size int64
	}{{s.p.RootFS.Path, rootSize}, {s.p.DataDisk.Path, dataSize}} {
		st, e := os.Lstat(check.path)
		if e != nil || !st.Mode().IsRegular() || st.Size() != check.size {
			return ErrRecoveryRequired
		}
	}
	cg, cst, e := ownershipObjectFD(int(cgroupFD.Fd()))
	if e != nil || cst.Mode&unix.S_IFMT != unix.S_IFDIR || cst.Uid != 0 || (cst.Gid != 0 && cst.Gid != uint32(os.Getegid())) || cst.Mode&0022 != 0 {
		return ErrRecoveryRequired
	}
	fd, e := openOwnershipPath(s.cg, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return e
	}
	same, _, e := ownershipObjectFD(fd)
	unix.Close(fd)
	if e != nil || same != cg {
		return ErrRecoveryRequired
	}
	ns, nsCookie, e := ownershipNamespace(s.ns)
	if e != nil {
		return e
	}
	helper, e := ownershipProcess(os.Getpid())
	if e != nil {
		return e
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return e
	}
	networkHash, e := s.ownershipNetworkClaim(ctx)
	if e != nil {
		return e
	}
	r := PersistentOwnership{NetworkMode: persistentNetworkMode(s.p), NetworkClaimSHA256: networkHash, Version: 1, Scope: "persistent_linux_ownership", OperationID: s.id, CommandSHA256: commandSHA, ProfileSHA256: profileHash(s.p), RuntimeProfileSHA256: s.p.RuntimeShape().SHA256(), RuntimeUID: s.p.UID, RuntimeGID: s.p.GID, BootID: strings.TrimSpace(string(boot)), Helper: helper, Work: work, Jail: jail, RootDisk: root, DataDisk: data, Cgroup: cg, Namespace: ns, NamespaceCookie: nsCookie, RootSize: rootSize, DataSize: dataSize, PreparedAtUTC: time.Now().UTC()}
	if e = writePersistentPrepared(s.p.Workspace, r); e != nil {
		return e
	}
	s.ownership = r
	return nil
}

// recordCreateKernelIntent is N3, LNX-18 (a): before its first kernel
// object, a fresh create pins the helper process, the boot and the retained
// work directory it made (interrupted_create_n3.go).
func (s *persistentSession) recordCreateKernelIntent(commandSHA string) error {
	if os.Geteuid() != 0 || !digestPattern.MatchString(commandSHA) {
		return ErrRecoveryRequired
	}
	work, e := ownershipDirectory(s.work, 0, uint32(os.Getegid()))
	if e != nil {
		return e
	}
	helper, e := ownershipProcess(os.Getpid())
	if e != nil {
		return e
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return e
	}
	return writeCreateKernelIntent(s.p.Workspace, CreateKernelIntent{Version: 1, Scope: "persistent_linux_kernel_intent", OperationID: s.id, CommandSHA256: commandSHA, ProfileSHA256: profileHash(s.p), NetworkMode: persistentNetworkMode(s.p), BootID: strings.TrimSpace(string(boot)), Helper: helper, Work: work, IntendedAtUTC: time.Now().UTC()})
}

func (s *persistentSession) recordLaunchedOwnership() error {
	if s.command == nil || s.command.Process == nil || s.ownership.Validate() != nil {
		return ErrRecoveryRequired
	}
	if e := ownershipPIDAlive(s.pidfd); e != nil {
		return e
	}
	pid := s.command.Process.Pid
	proc := "/proc/" + strconv.Itoa(pid)
	if s.proc != proc {
		return ErrRecoveryRequired
	}
	identity, e := ownershipProcess(pid)
	if e != nil {
		return e
	}
	root, _, e := ownershipProcObject(proc+"/root", unix.O_PATH|unix.O_DIRECTORY)
	if e != nil || root != s.ownership.Jail {
		return ErrRecoveryRequired
	}
	jail, _, e := ownershipObjectFD(s.jailfd)
	if e != nil || jail != root {
		return ErrRecoveryRequired
	}
	ns, _, e := ownershipProcObject(proc+"/ns/net", unix.O_RDONLY)
	if e != nil || ns != s.ownership.Namespace {
		return ErrRecoveryRequired
	}
	cgfd, e := openOwnershipPath(s.cg, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return e
	}
	cg, _, e := ownershipObjectFD(cgfd)
	unix.Close(cgfd)
	if e != nil || cg != s.ownership.Cgroup {
		return ErrRecoveryRequired
	}
	raw, e := os.ReadFile(filepath.Join(s.cg, "cgroup.procs"))
	if e != nil || !containsWord(string(raw), strconv.Itoa(pid)) {
		return ErrRecoveryRequired
	}
	fd, e := unix.Openat(s.jailfd, "firecracker", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	executable, st, e := ownershipObjectFD(fd)
	unix.Close(fd)
	if e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0111 == 0 || st.Mode&0022 != 0 || st.Nlink != 1 || (st.Uid != 0 && st.Uid != s.p.UID) {
		return ErrRecoveryRequired
	}
	current, _, e := ownershipProcObject(proc+"/exe", unix.O_PATH)
	if e != nil || current != executable {
		return ErrRecoveryRequired
	}
	again, e := ownershipProcess(pid)
	if e != nil || again != identity {
		return ErrRecoveryRequired
	}
	if e = ownershipPIDAlive(s.pidfd); e != nil {
		return e
	}
	hash, e := s.ownership.SHA256()
	if e != nil {
		return e
	}
	r := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: hash, OperationID: s.id, Process: identity, Executable: executable, LaunchedAt: time.Now().UTC()}
	if e = writePersistentLaunched(s.p.Workspace, s.ownership, r); e != nil {
		return e
	}
	if e = ownershipPIDAlive(s.pidfd); e != nil {
		return e
	}
	// Keep the live observation by value only after durable publication.
	// An exited process cannot supply this identity again.
	s.launched = r
	return nil
}

func (s *persistentSession) ownershipNetworkClaim(ctx context.Context) (string, error) {
	if s.restoreNetworkStage != nil {
		return s.stagedOwnershipNetworkClaim(ctx)
	}
	if persistentNetworkMode(s.p) == "isolated_no_nic" {
		if s.network != nil {
			return "", ErrRecoveryRequired
		}
		return "", nil
	}
	if s.network == nil {
		return "", ErrRecoveryRequired
	}
	s.network.mu.Lock()
	defer s.network.mu.Unlock()
	raw, e := readJournalMode(filepath.Join(s.p.networkWorkspace, "persistent-network", s.id+".active.json"), true)
	if e != nil {
		return "", e
	}
	var claim poolClaim
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&claim) != nil || d.Decode(&struct{}{}) != io.EOF {
		return "", ErrRecoveryRequired
	}
	owner, e := poolOwner()
	if e != nil {
		return "", e
	}
	canonical, e := json.Marshal(claim)
	if e != nil || !bytes.Equal(raw, canonical) || claim.Version != 1 || claim.ID != s.id || claim.Namespace != s.namespace || claim.Owner != owner || claim != s.network.claim || !s.network.active {
		return "", ErrRecoveryRequired
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func (s *persistentSession) recordContainment(cgroupFD *os.File, written *PersistentContainment) error {
	if s.command == nil || s.command.SysProcAttr == nil || cgroupFD == nil || !s.command.SysProcAttr.UseCgroupFD || s.command.SysProcAttr.CgroupFD != int(cgroupFD.Fd()) || s.command.Process != nil {
		return ErrRecoveryRequired
	}
	obj, _, e := ownershipObjectFD(int(cgroupFD.Fd()))
	if e != nil || obj != s.ownership.Cgroup {
		return ErrRecoveryRequired
	}
	if e = containedLeaf(int(cgroupFD.Fd()), obj); e != nil {
		return e
	}
	if e = recoveryEmptyCgroup(cgroupFD); e != nil {
		return e
	}
	hash, e := s.ownership.SHA256()
	if e != nil {
		return e
	}
	a := PersistentContainment{Version: 1, OperationID: s.id, CommandSHA256: s.ownership.CommandSHA256, PreparedSHA256: hash, HostBootID: s.ownership.BootID, Helper: s.ownership.Helper, Cgroup: obj, Policy: "atomic-cgroupfd-v1", RecordedAt: time.Now().UTC()}
	if !a.ValidFor(s.ownership) {
		return ErrRecoveryRequired
	}
	work, dir, e := ownershipDir(s.p.Workspace, false)
	if e != nil {
		return e
	}
	defer work.Close()
	defer dir.Close()
	if e = ownershipWrite(dir, s.id+".containment.json", a); e != nil {
		return e
	}
	*written = a
	return nil
}
