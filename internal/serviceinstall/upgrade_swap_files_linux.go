package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Only our exclusive create and rename can advance the affected directory
// stamp. Neither operation permits a new lock, mount, directory or DATA pin.
func (r *upgradeServiceRoots) afterSwapWrite(lock *rollbackDirectoryLock) bool {
	stamp, err := lockedUpgradeDirectoryStamp(lock.held, lock.systemUnits)
	if err != nil || stamp.Dev != lock.stamp.Dev || stamp.Ino != lock.stamp.Ino {
		r.lost = true
		return false
	}
	lock.stamp = stamp
	return r.intact()
}

// The active writer excludes other service and namespace changes. A failed
// write retains the staged file or the live prefix for independent review.
func swapUpgradeFiles(ctx context.Context, roots *upgradeServiceRoots, files upgradeFormFiles, before upgradeFormScan, replacements map[string]upgradeBackupFile, digest string, check func(context.Context) error, syncFile func(*os.File) error) (upgradeFormScan, error) {
	return replaceUpgradeForms(ctx, roots, files, before, replacements, false, digest, check, syncFile)
}

// The caller authenticates rollback intent and both permitted live forms.
// Stage a fresh copy of every original, even if its live bytes still match.
// The shared checks retain and reverify the backup files throughout.
func restoreUpgradeFiles(ctx context.Context, roots *upgradeServiceRoots, files upgradeFormFiles, before upgradeFormScan, digest string, check func(context.Context) error, syncFile func(*os.File) error) (upgradeFormScan, error) {
	return replaceUpgradeForms(ctx, roots, files, before, before.files[0], true, digest, check, syncFile)
}

func replaceUpgradeForms(ctx context.Context, roots *upgradeServiceRoots, files upgradeFormFiles, before upgradeFormScan, replacements map[string]upgradeBackupFile, restoring bool, digest string, check func(context.Context) error, syncFile func(*os.File) error) (upgradeFormScan, error) {
	var zero upgradeFormScan
	if roots == nil || files.units != roots.units.pin || files.config != roots.config.pin || check == nil || syncFile == nil || !validHash(digest) || len(replacements) != len(before.files[1]) {
		return zero, ErrRecoveryRequired
	}
	originals := before.files[1]
	if restoring {
		originals = replacements
	}
	if !maps.Equal(before.files[0], originals) {
		return zero, ErrRecoveryRequired
	}
	expected := before
	expected.files[1] = maps.Clone(before.files[1])
	expected.stamps[1] = maps.Clone(before.stamps[1])
	valid := func() bool {
		if upgradeReviewExpired(ctx) || !roots.intact() || check(ctx) != nil || !roots.intact() {
			return false
		}
		_, _, err := files.confirm(ctx, expected)
		return err == nil && !upgradeReviewExpired(ctx)
	}
	if !valid() {
		return zero, ErrRecoveryRequired
	}
	type item struct {
		path  string
		lock  *rollbackDirectoryLock
		index int
	}
	items := []item{{unitPath(helperUnitName), &roots.units, 1}, {unitPath(nodeUnitName), &roots.units, 1}}
	if files.forwarding {
		items = append(items, item{unitPath(networkUnitName), &roots.units, 1})
	}
	items = append(items, item{configRoot + "/preflight.json", &roots.config, 2})
	suffix := ".upgrade-" + digest
	for _, i := range items {
		old, next := before.files[1][i.path], replacements[i.path]
		var st unix.Stat_t
		if next.mode != old.mode || next.uid != 0 || next.gid != 0 || len(next.body) == 0 || len(next.body) > maxJSON || (!restoring && old == next) ||
			unix.Fstatat(int(i.lock.pin.Fd()), filepath.Base(i.path)+suffix, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return zero, ErrRecoveryRequired
		}
	}
	replace := func(i item) (result error) {
		next := replacements[i.path]
		name := filepath.Base(i.path)
		tmp := name + suffix
		dir := int(i.lock.pin.Fd())
		if !valid() {
			return ErrRecoveryRequired
		}
		fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			return ErrRecoveryRequired
		}
		f := os.NewFile(uintptr(fd), filepath.Join(i.lock.pin.Name(), tmp))
		defer func() {
			if f.Close() != nil {
				result = ErrRecoveryRequired
			}
		}()
		if !roots.afterSwapWrite(i.lock) {
			return ErrRecoveryRequired
		}
		expected.dirs[i.index] = i.lock.stamp
		if !valid() {
			return ErrRecoveryRequired
		}
		n, err := f.WriteString(next.body)
		var staged unix.Stat_t
		if err != nil || n != len(next.body) || f.Chmod(os.FileMode(next.mode)) != nil || unix.Fstat(fd, &staged) != nil || syncFile(f) != nil || !valid() {
			return ErrRecoveryRequired
		}
		body, pin, err := readUpgradeForm(dir, tmp, next.mode)
		if err != nil || body != next || pin != interruptedStamp(staged) || upgradeReviewExpired(ctx) || unix.Renameat(dir, tmp, dir, name) != nil || !roots.afterSwapWrite(i.lock) {
			return ErrRecoveryRequired
		}
		var live unix.Stat_t
		if unix.Fstat(fd, &live) != nil || live.Dev != staged.Dev || live.Ino != staged.Ino {
			return ErrRecoveryRequired
		}
		expected.dirs[i.index] = i.lock.stamp
		expected.files[1][i.path] = next
		expected.stamps[1][i.path] = interruptedStamp(live)
		if !valid() {
			return ErrRecoveryRequired
		}
		return nil
	}
	for _, i := range items {
		if replace(i) != nil {
			return zero, ErrRecoveryRequired
		}
	}
	if syncFile(files.units) != nil || !valid() || syncFile(files.config) != nil || !valid() {
		return zero, ErrRecoveryRequired
	}
	return expected, nil
}
