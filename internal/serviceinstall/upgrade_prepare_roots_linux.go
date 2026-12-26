package serviceinstall

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

const upgradeBackupRootName = "service-upgrade-backups"

// Prepare both private directories before taking the settled journal snapshot.
// The caller holds DATA and excludes other namespace writers. Leave partial
// creations and all older backups in place, even on a failed sync.
func prepareUpgradeRoots(ctx context.Context, data *os.File, check func(context.Context) error, syncFile func(*os.File) error) (*os.File, *os.File, error) {
	if data == nil || check == nil || syncFile == nil || upgradeReviewExpired(ctx) {
		return nil, nil, ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	names := [...]string{terminalStageName, upgradeBackupRootName}
	var dirs [len(names)]*os.File
	fail := func() (*os.File, *os.File, error) {
		for _, dir := range dirs {
			if dir != nil {
				dir.Close()
			}
		}
		return nil, nil, ErrRecoveryRequired
	}
	pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	// Inspect both names before creating either one. Only a missing name
	// permits mkdir, never an unsafe existing directory or a dangling link.
	for i, name := range names {
		dirs[i], err = pins.open(data, name, true)
		if err != nil && err != unix.ENOENT {
			return fail()
		}
	}
	valid := func() bool {
		if upgradeReviewExpired(ctx) || check(ctx) != nil || upgradeReviewExpired(ctx) {
			return false
		}
		fresh := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
		for i, name := range names {
			view, e := fresh.open(data, name, true)
			dir := dirs[i]
			if e == unix.ENOENT && dir == nil {
				continue
			}
			if e != nil || view.Close() != nil || dir == nil {
				return false
			}
			var held unix.Stat_t
			want := pins.stamps[dir.Name()]
			if fresh.stamps[dir.Name()] != want || unix.Fstat(int(dir.Fd()), &held) != nil || interruptedStamp(held) != want {
				return false
			}
		}
		if dirs[0] != nil {
			if _, e := pinTerminalStage(data, dirs[0]); e != nil {
				return false
			}
		}
		current, e := lockedUpgradeDataStamp(data)
		return e == nil && current == root && !upgradeReviewExpired(ctx)
	}
	if !valid() {
		return fail()
	}
	for i, name := range names {
		if dirs[i] != nil {
			continue
		}
		if unix.Mkdirat(int(data.Fd()), name, 0700) != nil {
			return fail()
		}
		dirs[i], err = pins.open(data, name, true)
		if err != nil {
			return fail()
		}
		// Our mkdir changes DATA metadata but never its identity or lock.
		current, e := lockedUpgradeDataStamp(data)
		if e != nil || current.Dev != root.Dev || current.Ino != root.Ino {
			return fail()
		}
		root = current
		if !valid() {
			return fail()
		}
	}
	for _, dir := range []*os.File{dirs[0], dirs[1], data} {
		if syncFile(dir) != nil || !valid() {
			return fail()
		}
	}
	return dirs[0], dirs[1], nil
}
