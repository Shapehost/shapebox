package serviceinstall

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const restoreExitMode = "owner-restore-exit"
const restoreExitReady = "helper renamed while restoring fixture\n"

func openOwnerForms(t *testing.T, data *os.File, reviewed string) upgradeFormFiles {
	t.Helper()
	pin := func(path string) *os.File {
		f, err := os.Open(path)
		journalOK(t, err)
		t.Cleanup(func() { journalOK(t, f.Close()) })
		return f
	}
	roots := observationRoots{units: pin(TeardownUnitDir), config: pin(configRoot)}
	files, err := roots.openForms(data, reviewed, false)
	journalOK(t, err)
	t.Cleanup(func() { journalOK(t, files.backups.Close()) })
	return files
}

// The separate writer must find the same disposable DATA, backup files
// and replacement inodes. Never accept path names from its caller.
func restoreExitPin(t *testing.T, data *os.File, scan upgradeFormScan) string {
	t.Helper()
	root, err := lockedUpgradeDataStamp(data)
	journalOK(t, err)
	return hash(upgradeJSON(t, struct {
		Root  upgradeJournalStamp
		Dirs  [3]upgradeJournalStamp
		Files [2]map[string]upgradeJournalStamp
	}{root, scan.dirs, scan.stamps}))
}

// Only selected inside TestInstalledStageTransport's isolated tmpfs
// mounts. Exit while the restore routine still owns all three locks.
func runInterruptedRestore(t *testing.T, ctx context.Context, reviewed, pin string) {
	t.Helper()
	path, err := os.Getwd()
	if err != nil || !strings.HasPrefix(path, "/tmp/TestInstalledStageTransport") || rootPath(path, true) != nil ||
		os.Getppid() <= 1 || !validHash(reviewed) || !validHash(pin) {
		t.Fatal("wrong disposable restore scope")
	}
	data, err := lockData(path)
	journalOK(t, err)
	defer data.Close()
	files := openOwnerForms(t, data, reviewed)
	roots, err := lockUpgradeServiceRoots(data, files.units, files.config, TeardownUnitDir, configRoot)
	journalOK(t, err)
	defer roots.close()
	scan, err := files.scan(ctx)
	journalOK(t, err)
	if restoreExitPin(t, data, scan) != pin {
		t.Fatal("replacement identities changed")
	}
	helper := unitPath(helperUnitName)
	staged := helper + ".upgrade-" + reviewed
	var synced bool
	syncFile := func(f *os.File) error {
		if synced || f.Name() != staged {
			t.Fatal("expected only the first restore file")
		}
		journalOK(t, f.Sync())
		synced = true
		return nil
	}
	check := func(step context.Context) error {
		if synced {
			if _, err := os.Lstat(staged); os.IsNotExist(err) {
				after, err := files.scan(step)
				if err != nil || !roots.intact() || after.files[1][helper] != scan.files[0][helper] ||
					!maps.Equal(scan.stamps[0], after.stamps[0]) || step.Err() != nil {
					t.Fatal("helper rename did not retain the backups")
				}
				_, err = fmt.Fprint(os.Stdout, restoreExitReady)
				journalOK(t, err)
				journalOK(t, unix.Kill(os.Getpid(), unix.SIGKILL))
				t.Fatal("fixture writer survived")
			} else {
				journalOK(t, err)
			}
		}
		return step.Err()
	}
	_, err = restoreUpgradeFiles(ctx, roots, files, scan, reviewed, check, syncFile)
	t.Fatal("restore returned before the interruption", err)
}

func interruptOwnerRestore(t *testing.T, ctx context.Context, data *os.File, reviewed string, scan upgradeFormScan) {
	t.Helper()
	pin := restoreExitPin(t, data, scan)
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(child, "/proc/self/exe", "-test.run=^TestInstalledStageTransport$/^signed_owner_rollback$", "--", restoreExitMode, reviewed, pin)
	cmd.Dir = data.Name()
	cmd.Env = []string{"PATH=/usr/bin:/bin", "SHAPEBOX_TEST_STAGE_TRANSPORT=1", "SHAPEBOX_TEST_STAGE_OWNER=1"}
	var result, diagnostics boundedOutput
	cmd.Stdout, cmd.Stderr = &result, &diagnostics
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if err == nil || cmd.ProcessState == nil || child.Err() != nil ||
		cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL ||
		result.buf.String() != restoreExitReady || diagnostics.buf.Len() != 0 {
		t.Fatalf("restore writer did not reach the interruption (%v), %q %q", err, result.buf.String(), diagnostics.buf.String())
	}
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
}

// Preserve the original signed fixture, owner slot, pinned time, releases
// and writer-created backups. Service transitions between the real staged
// prefix and the real file operations are simulated journal entries.
func stageOwnerRollback(t *testing.T, ctx context.Context, data *os.File, c lockedCatalogFixture, reviewed string, before *interruptedJournal, files upgradeFormFiles) upgradeFormScan {
	t.Helper()
	_, tail := interruptedUpgradeFixture(t, c.f, 7)
	addRollbackIntent(t, tail, "swapped")
	return stageOwnerSwap(t, ctx, data, c, reviewed, before, files, tail, "rollback_intent")
}

func stageOwnerSwap(t *testing.T, ctx context.Context, data *os.File, c lockedCatalogFixture, reviewed string, before *interruptedJournal, files upgradeFormFiles, tail upgradeInterruptedTail, after ...string) upgradeFormScan {
	t.Helper()
	if tail.Reviewed != reviewed || len(before.records[tail.Directory]) != 3 {
		t.Fatal("wrong signed attempt")
	}
	for name, raw := range before.records[tail.Directory] {
		if tail.Records[name] != raw {
			t.Fatal("staged prefix differs", name)
		}
	}
	attempt := filepath.Join(data.Name(), "service-upgrade", tail.Directory)
	appendStages := func(names ...string) {
		t.Helper()
		for _, n := range names {
			raw := tail.Records[n+".json"]
			if raw == "" {
				t.Fatal("missing record", n)
			}
			journalOK(t, exclusive(filepath.Join(attempt, n+".json"), []byte(raw), 0600))
		}
		d, err := os.Open(attempt)
		journalOK(t, err)
		journalOK(t, d.Sync())
		journalOK(t, d.Close())
	}
	from := c.f.e.Installed
	target, ok := upgradedPlan(from, c.f.e.Manifest)
	if !ok || target.Forwarding != nil {
		t.Fatal("wrong replacement plan")
	}
	_, pre, ok := upgradedPreflights(from, target, c.s.Initial)
	if !ok {
		t.Fatal("missing preflight")
	}
	replacements := map[string]upgradeBackupFile{configRoot + "/preflight.json": {body: string(pre), mode: 0600}}
	for _, unit := range installationUnits(target) {
		path := unitPath(unit)
		b, ok := InstalledFileBytes(target, path)
		if !ok {
			t.Fatal("missing unit", unit)
		}
		replacements[path] = upgradeBackupFile{body: string(b), mode: 0644}
	}
	roots, err := lockUpgradeServiceRoots(data, files.units, files.config, TeardownUnitDir, configRoot)
	journalOK(t, err)
	defer roots.close()
	first, err := files.scan(ctx)
	journalOK(t, err)
	if !maps.Equal(first.files[0], first.files[1]) {
		t.Fatal("backups differ before swap")
	}
	appendStages("admission_closed", "helper_quiescent", "helper_stopped", "swap_intent")
	switched, err := swapUpgradeFiles(ctx, roots, files, first, replacements, reviewed, func(step context.Context) error { return step.Err() }, (*os.File).Sync)
	journalOK(t, err)
	if !maps.Equal(first.stamps[0], switched.stamps[0]) || !maps.Equal(switched.files[1], replacements) {
		t.Fatal("incomplete swap")
	}
	appendStages(append([]string{"swapped"}, after...)...)
	return switched
}

func checkOccupiedRollback(t *testing.T, ctx context.Context, r occupiedUpgradeReview, a upgradeIntentArchive, data, opt *os.File, c lockedCatalogFixture, observation string, before *interruptedJournal) {
	t.Helper()
	scope := r.scope
	raw := scope.ownerRecord(r.trust, r.pin.dir, r.pin.file, r.pin.empty)
	slot, ok := readOwnerAttempt(r.root, string(raw))
	if len(raw) == 0 || !ok {
		t.Fatal("lost original owner slot")
	}
	files := openOwnerForms(t, data, scope.reviewed)
	switched := stageOwnerRollback(t, ctx, data, c, scope.reviewed, before, files)
	interrupted, err := scanInterruptedJournal(data)
	journalOK(t, err)
	interruptOwnerRestore(t, ctx, data, scope.reviewed, switched)
	// Reopen the backup directory using the retained scope after writer death.
	files = openOwnerForms(t, data, scope.reviewed)
	mixed, err := files.scan(ctx)
	journalOK(t, err)
	helper := unitPath(helperUnitName)
	want := map[string]bool{helper: false, unitPath(nodeUnitName): true, configRoot + "/preflight.json": true}
	if !maps.Equal(switched.stamps[0], mixed.stamps[0]) || len(mixed.files[1]) != len(want) {
		t.Fatal("backup or live inventory changed")
	}
	for path, replaced := range want {
		which := 0
		if replaced {
			which = 1
		}
		if mixed.files[1][path] != switched.files[which][path] || (mixed.stamps[1][path] == switched.stamps[1][path]) != replaced {
			t.Fatal("unexpected file after interrupted restore", path)
		}
		trackBridgePath(t, path)
	}
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
	groups, err := os.Open("/sys/fs/cgroup")
	journalOK(t, err)
	defer groups.Close()
	if d, p, err := r.review(ctx, opt, c.w, c.s, c.prior, c.rows, observation, a); err != ErrRecoveryRequired || d != upgradeRetainUnknown || p {
		t.Fatal("forward diagnosis admitted a rollback intent")
	}
	if got, err := r.reviewRollback(ctx, opt, groups, files.units, files.config, c.w, c.s, c.prior, c.rows, observation, a); got != nil || err != ErrRecoveryRequired {
		t.Fatal("installed diagnosis needs a service manager")
	}
	calls := 0
	rb := occupiedRollback{cgroups: groups, units: files.units, config: files.config, services: rollbackServices{
		units: func(step context.Context, p Plan) (rollbackUnits, error) {
			if p.Digest != c.f.e.Installed.Digest || step.Err() != nil {
				t.Fatal("wrong stopped installation")
			}
			calls++
			return rollbackUnits{bootID: scope.boot, nodeChanged: 1, helperChanged: 2}, nil
		},
		groups: func(dev uint64, u rollbackUnits, managed bool) ([5]uint64, error) {
			if dev != c.f.e.Generation.CgroupDevice || managed || u.bootID != scope.boot {
				t.Fatal("wrong groups")
			}
			return [5]uint64{1, 2, 3, 4, 5}, nil
		},
	}}
	reads := *c.reads
	out, err := r.inspect(ctx, opt, c.w, c.s, c.prior, c.rows, observation, a, &rb)
	if err != nil || calls != 4 || *c.reads != reads+4 || !maps.Equal(out.replacements, want) || out.present || out.disposition != upgradeRetainUnknown {
		t.Fatal("wrong occupied rollback diagnosis", out, err, calls, *c.reads-reads)
	}
	// A competing service operation must keep both file observations
	// and signed history private, even with a valid owner reservation.
	for _, root := range []*os.File{files.units, files.config} {
		calls, reads = 0, *c.reads
		journalOK(t, unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		out, err = r.inspect(ctx, opt, c.w, c.s, c.prior, c.rows, observation, a, &rb)
		journalOK(t, unix.Flock(int(root.Fd()), unix.LOCK_UN))
		if err != ErrRecoveryRequired || out.replacements != nil || calls != 0 || *c.reads != reads {
			t.Fatal("busy service root yielded a diagnosis", root.Name(), err)
		}
	}
	// Withhold only the last of the two pairs of custody challenges.
	// A successful first read cannot justify exposing the comparison.
	withheld := a
	opens := 0
	withheld.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
		opens++
		if opens == 4 {
			return nil, ErrRecoveryRequired
		}
		return a.pin.Open(step)
	}
	out, err = r.inspect(ctx, opt, c.w, c.s, c.prior, c.rows, observation, withheld, &rb)
	if err != ErrRecoveryRequired || out.replacements != nil || calls != 2 || opens != 4 {
		t.Fatal("last custody failure yielded forms", out, calls, opens, err)
	}
	// Lose ownership during the independent confirmation after both
	// initial service observations. No partial comparison can escape.
	changed := r
	lost := make(chan struct{})
	changed.lost = lost
	calls = 0
	changed.check = func(context.Context) error {
		if calls == 2 {
			close(lost)
		}
		return nil
	}
	out, err = changed.inspect(ctx, opt, c.w, c.s, c.prior, c.rows, observation, a, &rb)
	if err != ErrRecoveryRequired || out.replacements != nil || calls != 2 {
		t.Fatal("late loss yielded forms", out, calls, err)
	}
	if now, ok := readOwnerAttempt(r.root, string(raw)); !ok || now != slot {
		t.Fatal("occupied slot changed")
	}
	if _, err := pinUpgradeOwner(r.root); err != ErrRecoveryRequired {
		t.Fatal("review released the reservation")
	}
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	final, err := scanInterruptedJournal(data)
	if err != nil || !reflect.DeepEqual(interrupted, final) {
		t.Fatal("rollback journal changed", err)
	}
	_, _, err = files.confirm(ctx, mixed)
	journalOK(t, err)
}
