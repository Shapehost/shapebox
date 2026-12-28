package serviceinstall

import (
	"context"
	"io"
	"maps"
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

// Preserve only file identities across the handoff. The reader obtains
// file contents independently. Fixed positions keep copies free of aliases.
type observedFilePins struct {
	backups, live [5]upgradeJournalStamp
	config        upgradeJournalStamp
	releases      interruptedReleaseStamps
	swapped       bool
	restored      bool
}

func (p *observedFilePins) accept(stage string, forms upgradeFormScan, release interruptedReleaseStamps) bool {
	var pins [2][5]upgradeJournalStamp
	for i := range pins {
		pins[i][0] = forms.dirs[i]
		for j, path := range [...]string{unitPath(nodeUnitName), unitPath(helperUnitName), configRoot + "/preflight.json", unitPath(networkUnitName)} {
			stamp, ok := forms.stamps[i][path]
			if j == 3 && !ok && len(forms.files[i]) == 3 {
				continue
			}
			if !ok || stamp.Ino == 0 || stamp.Size <= 0 {
				return false
			}
			pins[i][j+1] = stamp
		}
	}
	if stage == "plan" {
		if *p != (observedFilePins{}) || pins[0][0].Ino == 0 || !maps.Equal(forms.files[0], forms.files[1]) {
			return false
		}
		p.backups, p.live, p.config = pins[0], pins[1], forms.dirs[2]
		return true
	}
	if p.backups[0].Ino == 0 || pins[0] != p.backups {
		return false
	}
	same := pins[1] == p.live && forms.dirs[2] == p.config
	original := maps.Equal(forms.files[0], forms.files[1])
	switch stage {
	case "intent":
		return same && original && !p.releases.targetPresent
	case "staged":
		if p.releases.targetPresent || !same || !original || !release.targetPresent {
			return false
		}
		for _, agent := range []upgradeJournalStamp{release.installed[1], release.target[1]} {
			if agent.Dev == 0 || agent.Ino == 0 || agent.Size <= 0 {
				return false
			}
		}
		p.releases = release
		return true
	}
	if !p.releases.targetPresent || release != p.releases {
		return false
	}
	switch stage {
	case "admission_closed", "helper_quiescent", "helper_stopped", "swap_intent":
		return !p.swapped && !p.restored && same && original
	case "swapped":
		// The observer has checked the complete replacement inventory.
		// A later rewrite of the same bytes must still break continuity.
		if p.swapped || p.restored || original {
			return false
		}
		p.live, p.config, p.swapped = pins[1], forms.dirs[2], true
		return true
	case "candidate", "helper_started", "helper_verified":
		return p.swapped && !p.restored && same
	case "rollback_intent":
		// A failed swap can leave mixed forms before the swapped append.
		// After helper start the candidate must still be intact at intent.
		return !p.restored && (!p.swapped || same)
	case "boundary":
		if !original || p.restored {
			return false
		}
		p.live, p.config, p.restored = pins[1], forms.dirs[2], true
		return true
	case "release", "capture":
		return p.restored && same && original
	}
	return false
}

// The observer retains all three pins throughout stopped review. Recheck
// the installed names under the supervisor guard around each scan.
type observationRoots struct {
	opt, units, config *os.File
}

func (r observationRoots) intact() bool {
	return rollbackRootMatches(r.opt, "/opt") && rollbackRootMatches(r.units, TeardownUnitDir) && rollbackRootMatches(r.config, configRoot)
}

// Only the returned backup descriptor belongs to the caller. Never take
// the backup name from a file in the interrupted installation.
func (r observationRoots) openForms(data *os.File, reviewed string, forwarding bool) (upgradeFormFiles, error) {
	var zero upgradeFormFiles
	if data == nil || r.units == nil || r.config == nil || !validHash(reviewed) {
		return zero, ErrRecoveryRequired
	}
	pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	parent, err := pins.open(data, upgradeBackupRootName, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	backups, err := pins.open(parent, reviewed, true)
	if parent.Close() != nil || err != nil {
		if backups != nil {
			backups.Close()
		}
		return zero, ErrRecoveryRequired
	}
	return upgradeFormFiles{backups: backups, units: r.units, config: r.config, forwarding: forwarding}, nil
}

// scanUpgradeRecords already checked the sequence of attempt directories.
// Require the reviewed tail and a complete staging boundary even when
// both executables happen to exist on disk.
func (r observationRoots) scanRelease(ctx context.Context, old, reviewed string, journal *upgradeJournalSnapshot, verify bool) (interruptedReleaseStamps, error) {
	var zero interruptedReleaseStamps
	if upgradeReviewExpired(ctx) || !validHash(old) || !validHash(reviewed) || journal == nil || len(journal.attempts) == 0 || len(journal.attempts) > 1024 {
		return zero, ErrRecoveryRequired
	}
	dir := journal.attempts[len(journal.attempts)-1]
	records := journal.records[dir]
	if len(dir) != 5+len(reviewed) || dir[4] != '-' || dir[5:] != reviewed || records["staged.json"] == "" {
		return zero, ErrRecoveryRequired
	}
	releases := interruptedReleases{opt: r.opt}
	got, err := releases.scanRecords(ctx, old, reviewed, records, verify)
	if err != nil || !got.targetPresent || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return got, nil
}
