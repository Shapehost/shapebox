//go:build linux

package hostruntime

import (
	"context"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// A stage exists for one guarded contained launch. No staged file is
// adopted by name after interruption. The disk seals and ownership
// records have separate guards.
type damageStage struct {
	p     Profile
	id    string
	dirs  []int
	files map[string]*damageStageFile
}
type damageStageFile struct {
	parent         int
	name           string
	artifact       Artifact
	mode, uid, gid uint32
	reader         *os.File
	stat           unix.Stat_t
}
type damageStageKey struct{}

func (s *damageStage) copyContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, damageStageKey{}, s)
}
func newDamageStage(p Profile, id string) (*damageStage, error) {
	if !operationPattern.MatchString(id) || p.UID == 0 || p.GID == 0 || os.Geteuid() != 0 {
		return nil, ErrRecoveryRequired
	}
	dirs, err := coldOpenDirectories(p, id)
	if err != nil {
		return nil, err
	}
	s := &damageStage{p: p, id: id, dirs: dirs, files: make(map[string]*damageStageFile)}
	work := filepath.Join(p.Workspace, "persistent-disks", id)
	jail := filepath.Join(work, "jails", "firecracker", id, "root")
	for name, a := range map[string]Artifact{"firecracker": p.Firecracker, "jailer": p.Jailer} {
		s.files[filepath.Join(work, name)] = &damageStageFile{parent: dirs[2], name: name, artifact: a, mode: 0555}
	}
	for _, item := range bootArtifacts(p) {
		if item.name == "initrd" || item.name == "vmlinux" {
			s.files[filepath.Join(jail, item.name)] = &damageStageFile{parent: dirs[len(dirs)-1], name: item.name, artifact: item.a, mode: 0600, uid: p.UID, gid: p.GID}
		}
	}
	return s, nil
}
func (s *damageStage) close() {
	for _, f := range s.files {
		if f.reader != nil {
			f.reader.Close()
		}
	}
	coldCloseDirectories(s.dirs)
	s.dirs = nil
}

func (f *damageStageFile) open(flags int) (*os.File, error) {
	fd, e := unix.Openat2(f.parent, f.name, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Resolve: journalResolve | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), f.name), nil
}
func (f *damageStageFile) matches(file *os.File) bool {
	var st unix.Stat_t
	return file != nil && unix.Fstat(int(file.Fd()), &st) == nil && inventorySameStat(f.stat, st)
}
func (f *damageStageFile) named() bool {
	file, err := f.open(unix.O_PATH)
	if err != nil {
		return false
	}
	defer file.Close()
	return f.matches(file)
}

// Keep a read descriptor, never a writable duplicate that would prevent exec.
func (f *damageStageFile) pin(writer *os.File, size int64) error {
	var st unix.Stat_t
	if unix.Fstat(int(writer.Fd()), &st) != nil || st.Mode != unix.S_IFREG|f.mode || st.Nlink != 1 || st.Uid != f.uid || st.Gid != f.gid || st.Size != size || size <= 0 {
		return ErrRecoveryRequired
	}
	f.stat = st
	if !f.named() {
		return ErrRecoveryRequired
	}
	r, e := f.open(unix.O_RDONLY | unix.O_NONBLOCK)
	if e != nil {
		return e
	}
	if !f.matches(r) {
		r.Close()
		return ErrRecoveryRequired
	}
	f.reader = r
	return nil
}

func damageStageNames(fd int, want ...string) error {
	dup, e := deleteOpen(fd, ".")
	if e != nil {
		return e
	}
	dir := os.NewFile(uintptr(dup), "staged launch directory")
	defer dir.Close()
	names, e := dir.Readdirnames(len(want) + 1)
	if e != nil && e != io.EOF {
		return e
	}
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		return ErrRecoveryRequired
	}
	return nil
}
func (s *damageStage) current(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(s.dirs) == 0 {
		return ErrRecoveryRequired
	}
	walk, err := coldOpenDirectories(s.p, s.id)
	if err != nil {
		return err
	}
	defer coldCloseDirectories(walk)
	jail := []string{"root.ext4", "data.ext4", "vmlinux"}
	if s.p.Initrd != nil {
		jail = append(jail, "initrd")
	}
	layout := [][]string{{damageAllocationJournal, "persistent-disks", "persistent-ownership"}, {s.id}, {"firecracker", "jailer", "jails"}, {"firecracker"}, {s.id}, {"root"}, jail}
	if len(walk) != len(layout) || len(walk) != len(s.dirs) {
		return ErrRecoveryRequired
	}
	for i, fd := range walk {
		_, st, e := ownershipObjectFD(fd)
		if e != nil || !journalPrivateDirectory(st) || st.Mode&07777 != 0700 || !sameColdDirectory(fd, s.dirs[i]) || damageStageNames(fd, layout[i]...) != nil {
			return ErrRecoveryRequired
		}
	}
	for _, f := range s.files {
		if !f.matches(f.reader) || !f.named() {
			return ErrRecoveryRequired
		}
	}
	return ctx.Err()
}
func (s *damageStage) check(ctx context.Context) error {
	if err := s.current(ctx); err != nil {
		return err
	}
	for _, f := range s.files {
		digest, n, e := hashGenerationHelper(ctx, io.NewSectionReader(f.reader, 0, f.stat.Size+1), f.stat.Size)
		if e != nil {
			return e
		}
		if n != f.stat.Size || digest != f.artifact.SHA256 {
			return ErrRecoveryRequired
		}
	}
	return s.current(ctx)
}

// A session prepared against a different workspace or disk pair cannot
// borrow this stage. Disk contents remain bound by the recovery seals.
func (s *damageStage) ownedBy(o PersistentOwnership) bool {
	if len(s.dirs) != 7 || o.OperationID != s.id || o.ProfileSHA256 != profileHash(s.p) || o.RuntimeUID != s.p.UID || o.RuntimeGID != s.p.GID {
		return false
	}
	work, _, err := ownershipObjectFD(s.dirs[2])
	if err != nil || work != o.Work {
		return false
	}
	jail, _, err := ownershipObjectFD(s.dirs[6])
	if err != nil || jail != o.Jail {
		return false
	}
	root, n, err := ownershipDiskAt(s.dirs[6], "root.ext4", s.p.UID, s.p.GID, o.RootSize)
	if err != nil || root != o.RootDisk || n != o.RootSize {
		return false
	}
	data, n, err := ownershipDiskAt(s.dirs[6], "data.ext4", s.p.UID, s.p.GID, o.DataSize)
	return err == nil && data == o.DataDisk && n == o.DataSize
}
