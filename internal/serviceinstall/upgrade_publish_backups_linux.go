package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// The caller holds DATA and both service locks, protects the three named
// directories and provides a new, empty backup directory for this attempt.
// Leave every uncertain write in place for recovery.
func publishUpgradeBackups(ctx context.Context, files upgradeFormFiles, proof upgradeHistoricalProof, initial upgradeInitialInstall, check func(context.Context) error, syncFile func(*os.File) error) (upgradeFormScan, error) {
	var zero, expected upgradeFormScan
	if check == nil || syncFile == nil || upgradeReviewExpired(ctx) || files.forwarding != (proof.Installed.Forwarding != nil) {
		return zero, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(files)
	dirs := [3]*os.File{files.backups, files.units, files.config}
	for i, dir := range dirs {
		mode := uint32(0700)
		if i == 1 {
			mode = 0755
		}
		var st unix.Stat_t
		if dir == nil || unix.Fstat(int(dir.Fd()), &st) != nil || st.Mode != unix.S_IFDIR|mode || st.Uid != 0 || st.Gid != 0 {
			return zero, ErrRecoveryRequired
		}
		for _, other := range expected.dirs[:i] {
			if other.Dev == uint64(st.Dev) && other.Ino == st.Ino {
				return zero, ErrRecoveryRequired
			}
		}
		expected.dirs[i] = interruptedStamp(st)
	}
	for i := range expected.files {
		expected.files[i] = make(map[string]upgradeBackupFile)
		expected.stamps[i] = make(map[string]upgradeJournalStamp)
	}
	type item struct {
		dir        *os.File
		name, path string
		mode       uint32
	}
	var items []item
	for _, unit := range installationUnits(proof.Installed) {
		items = append(items, item{files.units, unit, unitPath(unit), 0644})
	}
	items = append(items, item{files.config, "preflight.json", configRoot + "/preflight.json", 0600})
	for _, it := range items {
		body, stamp, err := readUpgradeForm(int(it.dir.Fd()), it.name, it.mode)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		expected.files[1][it.path], expected.stamps[1][it.path] = body, stamp
	}
	// The proposed backup bytes must match the installed plan before the
	// first create. The final scan independently verifies the actual copies.
	if _, err := compareUpgradeFileRecords(proof, nil, initial, expected.files[1], expected.files[1], false); err != nil {
		return zero, ErrRecoveryRequired
	}
	parent := int(files.backups.Fd())
	valid := func() bool {
		if upgradeReviewExpired(ctx) || check(ctx) != nil || upgradeReviewExpired(ctx) {
			return false
		}
		view, err := interruptedOpen(parent, ".", unix.O_DIRECTORY)
		if err != nil {
			return false
		}
		inventory := os.NewFile(uintptr(view), ".")
		n := len(expected.files[0])
		names, err := journalNames(inventory, n)
		if inventory.Close() != nil || err != nil || len(names) != n {
			return false
		}
		// Reading every expected name plus the count excludes extra files.
		for i, it := range items {
			body, stamp, err := readUpgradeForm(int(it.dir.Fd()), it.name, it.mode)
			if err != nil || body != expected.files[1][it.path] || stamp != expected.stamps[1][it.path] {
				return false
			}
			if i < n {
				body, stamp, err = readUpgradeForm(parent, it.name, it.mode)
				if err != nil || body != expected.files[0][it.path] || stamp != expected.stamps[0][it.path] {
					return false
				}
			}
		}
		for i, dir := range dirs {
			var held, named unix.Stat_t
			if unix.Fstat(int(dir.Fd()), &held) != nil || interruptedStamp(held) != expected.dirs[i] ||
				unix.Lstat(dir.Name(), &named) != nil || interruptedStamp(named) != expected.dirs[i] {
				return false
			}
		}
		return !upgradeReviewExpired(ctx)
	}
	if !valid() {
		return zero, ErrRecoveryRequired
	}
	for _, it := range items {
		fd, err := unix.Openat(parent, it.name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		f := os.NewFile(uintptr(fd), filepath.Join(files.backups.Name(), it.name))
		original := expected.files[1][it.path]
		n, err := f.WriteString(original.body)
		var st, dir unix.Stat_t
		if err != nil || n != len(original.body) || f.Chmod(os.FileMode(it.mode)) != nil || unix.Fstat(fd, &st) != nil ||
			unix.Fstat(parent, &dir) != nil || uint64(dir.Dev) != expected.dirs[0].Dev || dir.Ino != expected.dirs[0].Ino ||
			dir.Mode != unix.S_IFDIR|0700 || dir.Uid != 0 || dir.Gid != 0 {
			f.Close()
			return zero, ErrRecoveryRequired
		}
		expected.dirs[0] = interruptedStamp(dir)
		expected.files[0][it.path], expected.stamps[0][it.path] = original, interruptedStamp(st)
		synced := valid() && syncFile(f) == nil
		if f.Close() != nil || !synced || !valid() {
			return zero, ErrRecoveryRequired
		}
	}
	if syncFile(files.backups) != nil || !valid() {
		return zero, ErrRecoveryRequired
	}
	if _, _, err := files.confirm(ctx, expected); err != nil {
		return zero, ErrRecoveryRequired
	}
	return expected, nil
}
