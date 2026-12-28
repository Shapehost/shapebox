//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func delegatedProperties(raw string, pid int) bool {
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || values[k] != "" {
			return false
		}
		values[k] = v
	}
	if values["Delegate"] != "yes" || values["ControlGroup"] != delegatedCgroupRelative || values["MainPID"] != strconv.Itoa(pid) {
		return false
	}
	for _, controller := range []string{"cpu", "memory", "pids"} {
		if !containsWord(values["DelegateControllers"], controller) {
			return false
		}
	}
	return true
}
func delegatedMembership(raw string) bool {
	return strings.TrimSpace(raw) == "0::"+delegatedCgroupRelative || strings.TrimSpace(raw) == "0::"+delegatedCgroupRelative+"/supervisor"
}
func cgroupRead(path string) (string, error) {
	data, e := generationRead(path, 16384)
	return string(data), e
}
func delegatedAuthority(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return ErrInvalid
	}
	member, e := cgroupRead("/proc/self/cgroup")
	if e != nil || !delegatedMembership(member) {
		return errors.New("helper must run inside its delegated systemd unit")
	}
	if e = trusted(DelegatedCgroupRoot, true); e != nil {
		return e
	}
	var fs unix.Statfs_t
	if e = unix.Statfs(DelegatedCgroupRoot, &fs); e != nil || fs.Type != 0x63677270 {
		return ErrRecoveryRequired
	}
	if e = trusted("/usr/bin/systemctl", false); e != nil {
		return e
	}
	query, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	show := exec.CommandContext(query, "/usr/bin/systemctl", "show", "shapebox-helper.service", "--property=Delegate,DelegateControllers,ControlGroup,MainPID")
	// BRW-11: a fixed environment, as for every other helper child. systemctl
	// never sees NOTIFY_SOCKET, so its exit-time EXIT_STATUS= notification
	// cannot reach the helper unit.
	show.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat"}
	raw, e := show.Output()
	if e != nil || len(raw) > 16384 || !delegatedProperties(string(raw), os.Getpid()) {
		return errors.New("systemd helper delegation identity not verified")
	}
	return nil
}
func onlyOwnPID(raw string, pid int) bool {
	for _, value := range strings.Fields(raw) {
		if value != strconv.Itoa(pid) {
			return false
		}
	}
	return true
}
func cgroupEntries(path string) ([]os.DirEntry, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	entries, e := f.ReadDir(257)
	if (e != nil && !errors.Is(e, io.EOF)) || len(entries) > 256 {
		return nil, ErrRecoveryRequired
	}
	return entries, nil
}
func noChildGroups(path string) error {
	entries, e := cgroupEntries(path)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func emptyCgroup(path string) error {
	raw, e := cgroupRead(filepath.Join(path, "cgroup.procs"))
	if e != nil || strings.TrimSpace(raw) != "" {
		return ErrRecoveryRequired
	}
	return noChildGroups(path)
}
func checkCgroupControllers(path string) error {
	raw, e := cgroupRead(filepath.Join(path, "cgroup.subtree_control"))
	if e != nil {
		return e
	}
	for _, controller := range []string{"cpu", "memory", "pids"} {
		if !containsWord(raw, controller) {
			return errors.New("delegated runtime controllers unavailable")
		}
	}
	return nil
}

// PrepareDelegatedCgroups runs before helper handlers start. It moves only this
// process into its supervisor leaf, never changes ancestors, and never removes
// or adopts preexisting runtime children. systemd owns the surrounding hierarchy.
func PrepareDelegatedCgroups(ctx context.Context, p Profile, limits ...FleetLimits) error {
	if len(limits) > 1 {
		return ErrInvalid
	}
	if p.CgroupRoot != DelegatedCgroupRoot {
		return errors.New("explicit delegated cgroup profile required")
	}
	if e := delegatedAuthority(ctx); e != nil {
		return e
	}
	if e := cloneIntoCgroupAvailable(); e != nil {
		return e
	}
	entries, e := cgroupEntries(DelegatedCgroupRoot)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != "supervisor" && entry.Name() != "smoke" && entry.Name() != "persistent" {
			return ErrRecoveryRequired
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return ErrRecoveryRequired
		}
	}
	supervisor := filepath.Join(DelegatedCgroupRoot, "supervisor")
	for _, dir := range []string{supervisor, cgroupParent, persistentCgroup} {
		if e = os.Mkdir(dir, 0755); e != nil && !os.IsExist(e) {
			return e
		}
		if e = trusted(dir, true); e != nil {
			return e
		}
	}
	if e = emptyCgroup(cgroupParent); e != nil {
		return e
	}
	if e = persistentStartupCgroup(ctx, p, limits); e != nil {
		return e
	}
	for _, dir := range []string{DelegatedCgroupRoot, supervisor} {
		raw, e := cgroupRead(filepath.Join(dir, "cgroup.procs"))
		if e != nil || !onlyOwnPID(raw, os.Getpid()) {
			return errors.New("delegated internal group contains foreign process")
		}
	}
	if e = noChildGroups(supervisor); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(supervisor, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0644); e != nil {
		return e
	}
	raw, e := cgroupRead(filepath.Join(DelegatedCgroupRoot, "cgroup.procs"))
	if e != nil || strings.TrimSpace(raw) != "" {
		return ErrRecoveryRequired
	}
	for _, dir := range []string{DelegatedCgroupRoot, cgroupParent, persistentCgroup} {
		if e = os.WriteFile(filepath.Join(dir, "cgroup.subtree_control"), []byte("+cpu +memory +pids"), 0644); e != nil {
			return fmt.Errorf("enable delegated controllers: %w", e)
		}
	}
	_, _, e = verifyDelegatedCgroups(ctx, p)
	return e
}
func verifyDelegatedCgroups(ctx context.Context, p Profile) (uint64, uint64, error) {
	if p.CgroupRoot != DelegatedCgroupRoot {
		return 0, 0, errors.New("explicit delegated cgroup profile required")
	}
	if e := delegatedAuthority(ctx); e != nil {
		return 0, 0, e
	}
	member, e := cgroupRead("/proc/self/cgroup")
	if e != nil || strings.TrimSpace(member) != "0::"+delegatedCgroupRelative+"/supervisor" {
		return 0, 0, ErrRecoveryRequired
	}
	for _, dir := range []string{DelegatedCgroupRoot, cgroupParent, persistentCgroup} {
		if e = trusted(dir, true); e != nil {
			return 0, 0, e
		}
		if e = checkCgroupControllers(dir); e != nil {
			return 0, 0, e
		}
		raw, e := cgroupRead(filepath.Join(dir, "cgroup.procs"))
		if e != nil || strings.TrimSpace(raw) != "" {
			return 0, 0, ErrRecoveryRequired
		}
	}
	var st unix.Stat_t
	if e = unix.Stat(DelegatedCgroupRoot, &st); e != nil {
		return 0, 0, e
	}
	return uint64(st.Dev), st.Ino, nil
}

// clone3 with a zero-sized argument cannot create a process. EINVAL confirms
// syscall availability; ENOSYS/EPERM and every other response fail closed.
func cloneIntoCgroupAvailable() error {
	_, _, errno := unix.RawSyscall(unix.SYS_CLONE3, 0, 0, 0)
	if errno != unix.EINVAL {
		return errors.New("clone3 cgroup placement unavailable")
	}
	return nil
}

// The pinned jailer recursively writes controllers in all ancestors when given
// --cgroup flags. Never pass those flags: helper-owned limits + CLONE_INTO_CGROUP
// place the child atomically without writing outside the delegation.
// https://github.com/firecracker-microvm/firecracker/blob/v1.16.0/src/jailer/src/cgroup.rs#L353-L369
func createRuntimeCgroup(ctx context.Context, parent, id string, shapes ...runtimeprofile.Shape) (file *os.File, created bool, err error) {
	shape := runtimeprofile.Legacy()
	if len(shapes) > 1 {
		return nil, false, ErrInvalid
	}
	if len(shapes) == 1 {
		shape = shapes[0]
	}
	if !shape.Valid() {
		return nil, false, ErrInvalid
	}
	if (parent != cgroupParent && parent != persistentCgroup) || !operationPattern.MatchString(id) {
		return nil, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return nil, false, e
	}
	if e := trusted(parent, true); e != nil {
		return nil, false, e
	}
	parentFD, e := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, false, e
	}
	defer unix.Close(parentFD)
	if e = ctx.Err(); e != nil {
		return nil, false, e
	}
	if e = unix.Mkdirat(parentFD, id, 0755); e != nil {
		return nil, false, e
	}
	// Preserve cleanup responsibility even when mkdir outlasts the budget.
	if e = ctx.Err(); e != nil {
		return nil, true, e
	}
	fd, e := unix.Openat(parentFD, id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, true, e
	}
	file = os.NewFile(uintptr(fd), "owned-runtime-cgroup")
	if e = writeRuntimeCgroupLimits(ctx, fd, shape); e != nil {
		file.Close()
		return nil, true, e
	}
	return file, true, nil
}
func writeRuntimeCgroupLimits(ctx context.Context, fd int, shapes ...runtimeprofile.Shape) error {
	shape := runtimeprofile.Legacy()
	if len(shapes) > 1 {
		return ErrInvalid
	}
	if len(shapes) == 1 {
		shape = shapes[0]
	}
	if !shape.Valid() {
		return ErrInvalid
	}
	limits := runtimeCgroupLimits(shape)
	for _, limit := range []struct{ name, value string }{{"memory.max", limits["memory.max"]}, {"cpu.max", limits["cpu.max"]}, {"pids.max", limits["pids.max"]}} {
		if err := ctx.Err(); err != nil {
			return err
		}
		child, e := unix.Openat(fd, limit.name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		file := os.NewFile(uintptr(child), limit.name)
		if err := ctx.Err(); err != nil {
			file.Close()
			return err
		}
		_, e = file.WriteString(limit.value)
		closeErr := file.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		child, e = unix.Openat(fd, limit.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		file = os.NewFile(uintptr(child), limit.name)
		raw, e := io.ReadAll(io.LimitReader(file, 129))
		file.Close()
		if e != nil || len(raw) > 128 || strings.TrimSpace(string(raw)) != limit.value {
			return ErrRecoveryRequired
		}
	}
	return ctx.Err()
}

func bindRuntimeCgroup(command *exec.Cmd, file *os.File) error {
	if command == nil || file == nil || command.SysProcAttr != nil {
		return ErrInvalid
	}
	for _, arg := range command.Args[1:] {
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "--cgroup") || strings.HasPrefix(arg, "--parent-cgroup") {
			return errors.New("jailer cgroup mutation flags forbidden")
		}
	}
	command.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(file.Fd())}
	return nil
}
