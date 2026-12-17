package serviceinstall

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"
)

// The reviewer must pin and protect three independent directories for the
// entire locked review. Backups are an exclusive flat inventory of originals.
// Never use a path supplied by an interrupted journal or enumerate unrelated
// system units and credentials.
type upgradeFormFiles struct {
	backups, units, config *os.File
	forwarding             bool
}

type upgradeFormScan struct {
	dirs   [3]upgradeJournalStamp
	files  [2]map[string]upgradeBackupFile
	stamps [2]map[string]upgradeJournalStamp
}

func (f upgradeFormFiles) observe(ctx context.Context) (map[string]upgradeBackupFile, map[string]upgradeBackupFile, error) {
	first, err := f.scan(ctx)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	return f.confirm(ctx, first)
}

func (f upgradeFormFiles) confirm(ctx context.Context, first upgradeFormScan) (map[string]upgradeBackupFile, map[string]upgradeBackupFile, error) {
	second, err := f.scan(ctx)
	if err != nil || !reflect.DeepEqual(first, second) || upgradeReviewExpired(ctx) {
		return nil, nil, ErrRecoveryRequired
	}
	return first.files[0], first.files[1], nil
}

func (f upgradeFormFiles) scan(ctx context.Context) (upgradeFormScan, error) {
	var s, zero upgradeFormScan
	if upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(f)
	dirs := [3]*os.File{f.backups, f.units, f.config}
	for i, dir := range dirs {
		mode := uint32(0700)
		if i == 1 {
			mode = 0755
		}
		var st, named unix.Stat_t
		if dir == nil || unix.Fstat(int(dir.Fd()), &st) != nil || st.Mode != unix.S_IFDIR|mode || st.Uid != 0 || st.Gid != 0 ||
			unix.Lstat(dir.Name(), &named) != nil || interruptedStamp(named) != interruptedStamp(st) {
			return zero, ErrRecoveryRequired
		}
		s.dirs[i] = interruptedStamp(st)
		if slices.Contains(s.dirs[:i], s.dirs[i]) {
			return zero, ErrRecoveryRequired
		}
	}
	names := []string{nodeUnitName, helperUnitName, "preflight.json"}
	if f.forwarding {
		names = append(names, networkUnitName)
	}
	slices.Sort(names)
	// Reopen rather than consuming the caller's directory offset.
	fd, err := interruptedOpen(int(f.backups.Fd()), ".", unix.O_DIRECTORY)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	inventory := os.NewFile(uintptr(fd), "backups")
	defer inventory.Close()
	actual, err := journalNames(inventory, len(names))
	if err != nil || !slices.Equal(names, actual) {
		return zero, ErrRecoveryRequired
	}
	for i := range s.files {
		s.files[i] = make(map[string]upgradeBackupFile, len(names))
		s.stamps[i] = make(map[string]upgradeJournalStamp, len(names))
		for _, name := range names {
			dir, path, mode := f.units, unitPath(name), uint32(0644)
			if name == "preflight.json" {
				dir, path, mode = f.config, filepath.Join(configRoot, name), 0600
			}
			if i == 0 {
				dir = f.backups
			}
			if upgradeReviewExpired(ctx) {
				return zero, ErrRecoveryRequired
			}
			file, stamp, err := readUpgradeForm(int(dir.Fd()), name, mode)
			if err != nil {
				return zero, ErrRecoveryRequired
			}
			s.files[i][path], s.stamps[i][path] = file, stamp
		}
	}
	for i, dir := range dirs {
		var st unix.Stat_t
		if unix.Lstat(dir.Name(), &st) != nil || interruptedStamp(st) != s.dirs[i] {
			return zero, ErrRecoveryRequired
		}
	}
	return s, nil
}

func readUpgradeForm(parent int, name string, mode uint32) (upgradeBackupFile, upgradeJournalStamp, error) {
	var zero upgradeBackupFile
	var empty upgradeJournalStamp
	var st unix.Stat_t
	if unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode != unix.S_IFREG|mode ||
		st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > maxJSON {
		return zero, empty, ErrRecoveryRequired
	}
	want := interruptedStamp(st)
	fd, err := interruptedOpen(parent, name, 0)
	if err != nil {
		return zero, empty, ErrRecoveryRequired
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	if unix.Fstat(fd, &st) != nil || interruptedStamp(st) != want {
		return zero, empty, ErrRecoveryRequired
	}
	b, err := io.ReadAll(io.LimitReader(file, want.Size+1))
	if err != nil || int64(len(b)) != want.Size || unix.Fstat(fd, &st) != nil || interruptedStamp(st) != want ||
		unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || interruptedStamp(st) != want {
		return zero, empty, ErrRecoveryRequired
	}
	return upgradeBackupFile{body: string(b), mode: mode}, want, nil
}
